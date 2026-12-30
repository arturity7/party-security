import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { mask, redact } from '../skills/bouncer/scripts/lib/secrets.mjs';
import { cli, fake, project, run, write } from './helpers.mjs';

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

test('finds secrets in config files and in lower-case names', (t) => {
  const pw = ['correct', 'horse', '9'].join('-');
  const root = project(t, {
    'a.yml': `db:\n  password: ${pw}\n  - api_key: "${pw}" # x`, 'b.properties': `spring.datasource.password=${pw}`, 'c.ini': `token = ${pw}`, '.env.shared': `export ENCRYPTION_KEY=${pw}`,
    '.npmrc': `//registry.example.com/:_authToken=${pw}`, 'd.js': `const o = { token: '${pw}', jwt_key: "${pw}2" };`,
    'e.js': `const jwtSecret = process.env.X || '${pw}';\nconst s = cfg.sessionKey ?? "${pw}";\nconst API_SECRET = process.env.API_SECRET || '${pw}';`,
  });
  const result = scan(root);
  const found = Object.fromEntries(['a.yml', 'b.properties', 'c.ini', '.env.shared', '.npmrc', 'd.js', 'e.js'].map((f) => [f, rules(result, f)]));
  const plain = 'secret:hardcoded-value';
  assert.deepEqual(found, { 'a.yml': [plain, plain], 'b.properties': [plain], 'c.ini': [plain], '.env.shared': [plain], '.npmrc': ['secret:npm-login'], 'd.js': [plain, plain], 'e.js': ['secret-fallback', 'secret-fallback', 'secret-fallback'] });
  assert.ok(!JSON.stringify(result).includes(pw));
});

test('settings that only look like secrets stay quiet', (t) => {
  const root = project(t, {
    'a.yml': ['token: ${{ secrets.TOKEN }}', 'password: ${DB_PASSWORD}', 'secret: {{ vault }}', 'password: string', 'password: Contraseña', 'secretName: my-secret-1', 'token_url: https://x.example/1', 'secret: /run/secrets/db1', 'password: !Ref Db1', 'password: your-password-1', 'credentials: https://x.example/1'].join('\n'),
    '.npmrc': 'save-exact=true\n//r.example/:_authToken=${NPM_TOKEN}',
    'b.js': ["const token = req.query.token || 'none';", "const f = { passwordField: 'password', token: 'auth_token', tokenUrl: 'https://x.example/1' };", "const tokenType = x || 'Bearer';", "const secret = a || b;", "if (token === 'abc12345') x();"].join('\n'),
  });
  assert.deepEqual(scan(root).leads, []);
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

test('an example that something starts is part of the app', (t) => {
  const bad = Object.fromEntries(['install.js', 'deeper.js', 'image.py', 'ci.js', 'shell.js', 'bin.js', 'win.js', 'readme.js', 'unused.js'].map((n) => [`examples/${n}`, 'eval(x)']));
  const { leads } = scan(project(t, {
    ...bad, 'examples/install.js': "import './deeper.js';\neval(x)", 'tests/run.js': 'eval(x)', 'tests/hook.js': 'eval(x)', 'packages/a/x.js': 'x',
    'package.json': JSON.stringify({ bin: { x: './examples/bin.js' }, scripts: { postinstall: 'node examples/install.js', prepare: 'node ./tests/hook', build: 'node examples\\win.js', test: 'node tests/run.js && node examples/unused.js' } }),
    Dockerfile: 'USER app\nCMD ["python", "examples/image.py"]', '.github/workflows/ci.yml': 'run: node examples/ci.js && node tests/run.js',
    'packages/a/go.sh': 'node ../../examples/shell.js', 'README.md': 'node examples/readme.js',
  }));
  const app = leads.filter((l) => l.rule === 'dynamic-code' && !l.likely_not_production).map((l) => l.file);
  assert.deepEqual(app, ['examples/bin.js', 'examples/ci.js', 'examples/deeper.js', 'examples/image.py', 'examples/install.js', 'examples/shell.js', 'examples/win.js', 'tests/hook.js']);
});

test('says which folders were left out', (t) => {
  const places = (result) => result.not_scanned.map((n) => [n.file, Boolean(n.likely_not_production)]).sort();
  const files = {
    '.gitignore': 'node_modules\n', 'node_modules/b/b.js': 'x', 'src/a.js': "import '../vendor/x.js';\nimport '../examples/used/vendor/y.js';",
    'vendor/x.js': 'eval(x)', 'vendor/deep/vendor/z.js': 'x', 'src/target/own.js': 'x', 'src/coverage': 'a file, not a folder',
    'examples/used/vendor/y.js': 'x', 'examples/demo/vendor/y.js': 'x',
  };
  const expected = [['examples/demo/vendor/', true], ['examples/used/vendor/', false], ['src/target/', false], ['vendor/', false]];
  const root = project(t, files, { git: true });
  assert.deepEqual(places(scan(root)), expected);
  assert.match(scan(root).not_scanned.find((n) => n.file === 'vendor/').reason, /2 file\(s\)/);
  assert.deepEqual(places(scan(project(t, files))), expected, 'without git');

  run(root, 'checkout', '-qb', 'feature');
  write(root, { 'vendor/x.js': 'changed' });
  assert.deepEqual(places(scan(root, { diffBase: 'main' })), [['vendor/', false]]);
});

test('says when a rule was capped or a file was too big', (t) => {
  const root = project(t, { 'a.js': 'eval(x)\n'.repeat(40), 'big.js': ' '.repeat(1_600_000) });
  const result = scan(root);
  assert.deepEqual(result.capped, [{ rule: 'dynamic-code', checkpoint: 'pat-down', shown: 25, total: 40, serious_not_shown: 15 }]);
  assert.equal(result.not_scanned[0].file, 'big.js');
  const hidden = scan(project(t, { 'a.js': '// \0\neval(x)', 'a.unknown': 'x\0', 'package-lock.json': ' '.repeat(1_600_000), 'docs/b.sql': '\0' })).not_scanned;
  assert.deepEqual(hidden.map((n) => [n.file, Boolean(n.likely_not_production)]).sort(), [['a.js', false], ['docs/b.sql', true]]);
});

test('finishes quickly on a hostile line', (t) => {
  const root = project(t, {
    'a.js': `${'SELECT a FROM '.repeat(70)}\n${'password'.repeat(20_000)}\n${'a'.repeat(200_000)}://\n`,
    'b.js': `${'{role '.repeat(160)}\n${'SECRET'.repeat(160)}\n`.repeat(300),
    'c.sql': 'create table a(b int);\n'.repeat(60_000),
  });
  const start = Date.now();
  scan(root);
  assert.ok(Date.now() - start < 5_000, `took ${Date.now() - start} ms`);
});

test('finishes quickly on hostile files of every kind', (t) => {
  const fill = (unit) => unit.repeat(Math.floor(300_000 / unit.length));
  const units = ['eyJ-', 'eyJabcdefgh.', 'supabase ', 'supabase\n', 'SG.aaaaaaaaaaaaaaaaa-', 'Bearer ', 'Bearer a.', 'sk-', 'a://b:', 'password ', 'password="', 'secret: ', 'token||', 'import ', "from './", '-----BEGIN A ', 'A '];
  const files = Object.fromEntries(units.map((unit, i) => [`f${i}.js`, fill(unit)]));
  const root = project(t, { ...files, Dockerfile: fill('\n'), 'x/Dockerfile': fill(' '), 'a.sql': fill('create table '), 'b.sql': fill('alter table '), 'c.yml': fill('token: '), '.npmrc': fill(':_auth') });
  const start = Date.now();
  scan(root);
  assert.ok(Date.now() - start < 10_000, `took ${Date.now() - start} ms`); // one bad pattern takes that long alone
});

test('finishes quickly on hostile imports', (t) => {
  const fill = (unit) => unit.repeat(Math.floor(300_000 / unit.length));
  const units = { py: ['import a,', 'from . import (', 'from a import b,'], go: ['"a/b/c/d"\n', 'import '], rb: ["require 'a"], php: ['include '], js: ['from "a/'] };
  const many = Array.from({ length: 40_000 }, (_, i) => `a${i}`).join(',');
  const files = Object.fromEntries(Object.entries(units).flatMap(([ext, list]) => list.map((unit, i) => [`f${i}.${ext}`, fill(unit)])));
  const root = project(t, { ...files, 'many.py': `from x import (${many})\nimport ${many}`, 'examples/a.py': 'x' });
  const start = Date.now();
  scan(root);
  assert.ok(Date.now() - start < 10_000, `took ${Date.now() - start} ms`);
});

test('still finds what the faster patterns look for', (t) => {
  const root = project(t, { 'a.js': `x = "${fake.jwt('service_role')}"`, 'b.js': "const supabase = createClient(url, key)", 'm.sql': 'create table a (id int);', Dockerfile: 'FROM x\n  USER app\n', 'x/Dockerfile': 'FROM x\nUSER root\n' });
  assert.deepEqual(scan(root).leads.map((l) => `${l.rule} ${l.file}`).sort(), ['docker-root x/Dockerfile', 'secret:jwt a.js', 'supabase-no-rls m.sql']);
});

test('demo app: the planted holes show up', () => {
  const root = fileURLToPath(new URL('../examples/leaky-lounge/', import.meta.url));
  const found = new Set(rules(scan(root)));
  for (const rule of ['sql-string-building', 'role-from-visitor', 'secret-fallback', 'cors-reflected', 'supabase-no-rls', 'gha-injection', 'spf-allow-all', 'weak-hash']) {
    assert.ok(found.has(rule), rule);
  }
});

test('mask and redact', () => {
  assert.equal(mask('abc'), '…[masked, under 8 chars]');
  assert.equal(mask('hunter2299'), '…[masked, 8-15 chars]', 'no letter and no exact length of a password');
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

test('hides secrets in every common shape', () => {
  const pw = ['correct', 'horse', '9'].join('-');
  const word = ['correct', 'horse'].join('');
  const keyLine = createHash('sha512').update('party').digest('base64').slice(0, 64);
  const hidden = {
    [pw]: [
      `DB_PASSWORD=${pw}`, `export SECRET_KEY=${pw}`, `GITHUB_TOKEN=${pw} npm publish`, `password: ${pw}`, `  db_password: ${pw} # main`, `password = ${pw}`,
      `Server=db;User=sa;Password=${pw};Encrypt=true`, `redis://:${pw}@cache:6379`, `Authorization: Bearer ${pw}-abcdef`, `https://api.example.com/?api_key=${pw}&page=2`,
      `dbPass: "${pw}"`, `pwd = "${pw}"`, `Server=x;Pwd=${pw};`, `api-key: ${pw}`, `x-api-key: ${pw}`, `ENCRYPTION_KEY=${pw}`, `MASTER_KEY: ${pw}`, `auth = '${pw}'`,
      `Error: password=${pw}`, `user.setPassword("${pw}")`, `setApiKey('${pw}')`, `auth.key = "${pw}"`, `setDbPwd("${pw}")`, `config["password"] = "${pw}"`, `os.getenv("DB_PASSWORD", "${pw}")`, `machine h login u password ${pw}`, `curl -u bob:${pw} https://x`, `mysql --password ${pw} db`,
      `CREATE USER a IDENTIFIED BY '${pw}'`, `<password>${pw}</password>`, `<add key="DbPassword" value="${pw}" />`, `- name: DB_PASSWORD\n  value: ${pw}`, `The password is ${pw}`, `Authorization: Token ${pw}`,
      `password: |\n  ${pw}`, `  db_password: >-\n\n    ${pw}\n  host: db`, `- secret: |2-  # main\r\n    first\r\n    ${pw}\r\n`, `token: !!binary |\n  ${pw}`, `"apiKey":\n    ${pw}`, `password:\n  "${pw}"  # main`,
      `PASSWORD = """\n${pw}\n"""`, `secret = '''${pw}`,
      `const jwtSecret = process.env.JWT || "x"; const password = "${pw}"`, `JWT_SECRET || '${pw}'`, `"password": "${pw}"`,
    ],
    [word]: [`DB_PASSWORD=${word}`, `user: bob\npassword: ${word}\nhost: db`, `Server=db;Password=${word};`],
    'cor/rect@9': ['postgres://u:cor/rect@9@h/db'],
    bGVuZGFyeTpwYXNz: ['Authorization: Basic bGVuZGFyeTpwYXNz'],
    lQOYBGabc123: [`${fake.pem('BEGIN', 'PGP ')}\nlQOYBGabc123\n${fake.pem('END', 'PGP ')}`, `${fake.pem('BEGIN', 'PGP ')}\nlQOYBGabc123`],
    [keyLine]: [`a line of a key file: ${keyLine}`, keyLine],
    'my real pass 1': ["password = 'my real pass 1'"],
    test1234: ['password: "test1234"'],
    abc: ['password = "abc"'],
    'pa,ss;1': ['API_KEY=pa,ss;1'],
    [['sk', 'test', 'a1B2c3D4'.repeat(3)].join('_')]: [`x ${['sk', 'test', 'a1B2c3D4'.repeat(3)].join('_')}`],
    [`hf_${'aB3'.repeat(11)}`]: [`x hf_${'aB3'.repeat(11)}`],
    ['Ab1+'.repeat(20)]: [`AccountName=a;AccountKey=${'Ab1+'.repeat(20)}==;`],
  };
  for (const [value, texts] of Object.entries(hidden)) for (const text of texts) {
    const once = redact(text);
    assert.ok(!once.includes(value), `${text} -> ${once}`);
    assert.equal(redact(once), once, 'redacting twice changes nothing');
  }
});

test('hides a secret for every name in every syntax', () => {
  const values = [['correct', 'horse', '9'].join('-'), ['Hunter', 22].join(''), 'p@ss/w0rd#1'];
  const names = ['password', 'PASSWORD', 'DB_PASSWORD', 'Db_Password', 'dbPassword', 'app.SECRET', 'jwt_secret', 'jwtSecret', 'JWT_SECRET', 'spring.datasource.password', 'api-key', 'apiKey', 'API_KEY', 'x-api-key', 'dbPass', 'DB_PASS', 'pwd', 'Pwd', 'authToken', 'auth_token', 'ENCRYPTION_KEY', 'clientSecret', 'secretKey', 'SECRET_KEY_BASE', 'credentials'];
  const syntaxes = [
    'NAME="VALUE"', "NAME = 'VALUE'", 'NAME: "VALUE"', '"NAME": "VALUE"', "'NAME' => 'VALUE'", 'NAME := "VALUE"',
    'NAME=VALUE', 'NAME: VALUE', '- NAME: VALUE', 'export NAME="VALUE"', 'const NAME = `VALUE`;', 'get("NAME", "VALUE")',
    "config.get('NAME', 'VALUE')", 'f(a, "NAME", "VALUE")', 'define("NAME", "VALUE");', 'env("NAME") ?? "VALUE"', 'env.NAME || "VALUE"', 'env["NAME"] || "VALUE"',
    'getenv("NAME") or "VALUE"', 'os.environ.get("NAME", default="VALUE")', '<NAME>VALUE</NAME>', '<add key="NAME" value="VALUE"/>', 'name: NAME\n  value: VALUE', '{"name": "NAME", "value": "VALUE"}',
    '--NAME VALUE', '--NAME=VALUE', 'a;NAME=VALUE;b', 'https://x.example/?NAME=VALUE&a=1', 'NAME is "VALUE"', 'if (NAME === "VALUE")',
    'if (NAME == "VALUE")', 'NAME.equals("VALUE")', 'ENV NAME VALUE', 'NAME "VALUE"',
    'NAME != "VALUE"', 'connect(user, NAME="VALUE")', '{ "NAME" : "VALUE" }', '$NAME = "VALUE";', '$config["NAME"] = "VALUE";',
  ];
  const leaks = [];
  for (const syntax of syntaxes) for (const name of names) for (const value of values) {
    const text = syntax.replaceAll('NAME', name).replace('VALUE', () => value);
    if (redact(text).includes(value)) leaks.push(text);
  }
  assert.deepEqual(leaks, []);
});

test('leaves code and sentences readable', () => {
  for (const text of [
    'const password = req.body.password;', 'const token = await createToken(user.id, 30);', 'password: string;', 'interface A {\n  password: string\n}',
    'Password: the owner picks it.', 'The token: it never expires.', 'DB_PASSWORD=${DB_PASSWORD}', 'API_KEY=<your key>', 'password: $DB_PASSWORD', 'if (password === input) return;',
    'WHERE email = $1 AND password_hash = $2', '"jsonwebtoken": "^9.0.2",', 'Leads that start with `secret:` and `file` come first.', 'It misses `DB_PASSWORD=...` in `.env`.',
    'login({ email, password: hash })', 'token: crypto.randomBytes(32)', 'const secret = process.env.SECRET;', 'Uses `verify(token, secret)` in `src/auth.js:12`.',
    'author: Bob2', 'bypass = check1', 'Reviewed commit 053ca31c57ccb0a05c33d58cc0ca7e0be5a87f5f.', 'src/components/UserProfile2/getServerSidePropsForUserProfile.js', 'http://localhost:3000/pkg@1.2.3',
    'docker run -u 1000:1000 app', 'The password is stored in plain text.', 'Hash the password with argon2 first.', 'run_id 3f0c6a52-7f0e-4f53-9f0b-2d8f5a1c9e77', '--auth none', 'key: value1', "createHash('md5').update(password).digest('hex')", "auth.post('/signup', handler)", "const { password, role = 'guest' } = req.body;", 'Names such as `app.SECRET`, `jwt_secret` or `Db_Password`.',
    'To pass `--untracked-files=normal`, change `snapshot`.', "setHeader('Allow-Credentials', 'true')", 'Use `curl -u user:pass`, not this.', 'primary key = id1',
    'auth:\n  user: bob\n  port: 1', 'credentials:\n  - name: a', 'secret:\n  nested:\n    a: 1', 'password:\r\n    req.body.password,\r\n', 'description: |\n  Two words\n', 'password: |\n  ${DB_PASSWORD}\n', 'doc = """\nHow it works.\n"""',
  ]) assert.equal(redact(text), text);
  for (const text of ['See `secrets.mjs:20-24`.', 'secrets.mjs:1-20,30-32', 'lib/token.js:10,12']) assert.equal(redact(text), text);
  for (const text of ['db.secret:1234-5678', 'password: 1234-5678', 'secrets.mjs:123456-7890']) assert.notEqual(redact(text), text, text);
});

test('masking stays fast on a hostile text', () => {
  const start = Date.now();
  for (const piece of ['password', 'password=', 'password: ', 'a:', 'Bearer ', 'token"  ', 'x://:', 'secret || ', '://a:b', 'login a password ', '<a>', 'name: a value: ', '--a ', '-u a:', 'aA1', 'password: |\n', 'password:\n ', 'password:\n\n', 'password = """', "a='''b",  fake.pem('BEGIN')]) redact(piece.repeat(20_000));
  assert.ok(Date.now() - start < 5_000, `took ${Date.now() - start} ms`);
});

test('finds a role taken from the request, and the right line of each table', (t) => {
  const root = project(t, { 'a.js': 'const { email, role } = req.body;', 'supabase/migrations/1.sql': '\ncreate table a (id int);\n\ncreate table b (id int);\n' });
  assert.deepEqual(scan(root).leads.map((l) => [l.rule, l.line]), [['role-from-visitor', 1], ['supabase-no-rls', 2], ['supabase-no-rls', 4]]);
});

test('code at the end of a very long line is found, without showing the line', (t) => {
  const value = ['correct', 'horse', '9'].join('-');
  const long = `const password = "${value}";${' '.repeat(5_000)}eval(x)`;
  const { leads } = scan(project(t, { 'a.js': long, 'b.min.js': long, 'c.js': `${' '.repeat(996)}eval(x)` }));
  assert.deepEqual(leads.filter((l) => l.rule === 'dynamic-code').map((l) => l.file), ['a.js', 'c.js']);
  assert.match(leads.find((l) => l.rule === 'dynamic-code').snippet, /near column/);
  assert.ok(!JSON.stringify(leads).includes(value));
});

test('an example that the app imports is part of the app, in every language', (t) => {
  const used = (files, bad) => {
    const demo = Object.fromEntries(bad.flatMap((name) => [name, name.replace(/(\w+)(\.\w+)$/, 'unused$2')]).map((name) => [name, 'x = eval(y)']));
    return scan(project(t, { ...demo, ...files })).leads.filter((l) => l.rule === 'dynamic-code' && !l.likely_not_production).map((l) => l.file).sort();
  };
  const cases = [
    [{ 'app.py': 'from examples.handlers import run\n' }, ['examples/handlers.py']],
    [{ 'app.py': 'from examples import (\n  one,  # first\n  two as t,\n)\nimport os, docs.three as d\n' }, ['docs/three.py', 'examples/one.py', 'examples/two.py']],
    [{ 'src/app.py': 'from ..examples import one\nm = importlib.import_module("examples.two")\n' }, ['examples/one.py', 'examples/two.py']],
    [{ Procfile: 'web: gunicorn docs.app:app\nworker: python -m examples.job' }, ['docs/app.py', 'examples/job.py']],
    [{ 'src/app.ts': "import a from '@/examples/a';\nimport b from 'examples/b';\n" }, ['examples/a.ts', 'examples/b.ts']],
    [{ 'app.rb': "require_relative 'examples/a'\nrequire './docs/b'\n" }, ['docs/b.rb', 'examples/a.rb']],
    [{ 'index.php': "<?php require_once __DIR__ . '/examples/a.php';\ninclude('docs/b.php');" }, ['docs/b.php', 'examples/a.php']],
  ];
  for (const [files, bad] of cases) assert.deepEqual(used(files, bad), bad, Object.keys(files)[0]);
  for (const name of ['test_app.py', 'conftest.py', 'README.md']) assert.deepEqual(used({ [name]: 'from examples import a\n' }, ['examples/a.py']), [], name);

  const code = 'package x\nvar c = &tls.Config{InsecureSkipVerify: true}\n';
  const { leads } = scan(project(t, { 'main.go': 'package main\nimport (\n\t"fmt"\n\tdemo "example.com/app/examples/demo"\n)\n', 'examples/demo/a.go': code, 'examples/other/a.go': code, 'main_test.go': 'import "example.com/app/examples/other"' }));
  assert.deepEqual(leads.filter((l) => l.rule === 'tls-verify-off').map((l) => [l.file, Boolean(l.likely_not_production)]).sort(), [['examples/demo/a.go', false], ['examples/other/a.go', true]]);
});

test('an example that the app imports is part of the app', (t) => {
  const { leads } = scan(project(t, {
    'src/server.js': "import { h } from '../examples/handler.js';\nconst x = require('../docs/util');",
    'examples/handler.js': "import './deeper';\neval(x)", 'examples/deeper.ts': 'eval(x)', 'docs/util/index.js': 'eval(x)',
    'examples/unused.js': 'eval(x)', 'tests/a.js': "import '../src/server.js';\nimport '../examples/unused.js';\neval(x)",
  }));
  const app = leads.filter((l) => l.rule === 'dynamic-code' && !l.likely_not_production).map((l) => l.file);
  assert.deepEqual(app, ['docs/util/index.js', 'examples/deeper.ts', 'examples/handler.js']);
});
