import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { cli, commit, nest, project, run, write } from './helpers.mjs';

const rules = (result) => result.leads.map((l) => l.rule);

test('tracked .env is a lead; ignored .env and .env.example are not', (t) => {
  const root = project(t, { '.env': 'A=1', '.env.example': 'A=' }, { git: true });
  assert.deepEqual(rules(scan(root)), ['sensitive-file-tracked']);
  run(root, 'rm', '-q', '--cached', '.env');
  write(root, { '.gitignore': '.env\n' });
  commit(root);
  assert.deepEqual(rules(scan(root)), ['sensitive-file-in-history']);
});

test('files with logins are leads when git tracks them', (t) => {
  const root = project(t, { '.netrc': 'x', 'a/.pgpass': 'x', '.htpasswd': 'x', 'prod.tfvars': 'x', 'example.tfvars': 'x', '.npmrc': 'save-exact=true' }, { git: true });
  assert.deepEqual(scan(root).leads.map((l) => l.file).sort(), ['.htpasswd', '.netrc', 'a/.pgpass', 'prod.tfvars']);
});

test('diff mode looks only at changed files, committed or not', (t) => {
  const root = project(t, { 'old.js': 'eval(x)' }, { git: true });
  run(root, 'checkout', '-qb', 'feature');
  write(root, { 'new.js': 'eval(x)' });
  commit(root);
  write(root, { 'later.js': 'eval(x)' });
  assert.deepEqual(scan(root, { diffBase: 'main' }).leads.map((l) => l.file), ['later.js', 'new.js']);
  assert.throws(() => scan(root, { diffBase: '--output=/tmp/x' }), /valid git ref/);
  assert.throws(() => scan(root, { diffBase: 'nope' }), /common commit/);
});

test('command line: exit codes and output file', (t) => {
  const root = project(t, { 'a.js': 'eval(x)', 'tests/b.js': 'eval(x)' }, { git: true });
  const out = join(root, '.party-security', 'leads.json');
  assert.equal(cli('door-scan.mjs', root, '--prepare').code, 0);
  assert.match(readFileSync(join(root, '.party-security/playbook/house-rules.md'), 'utf8'), /House rules/);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).leads.length, 2);
  assert.equal(run(root, 'status', '--porcelain'), '', 'report folder must ignore itself');
  assert.equal(cli('door-scan.mjs', root, '--fail-on', 'high').code, 1);
  assert.equal(cli('door-scan.mjs', root, '--fail-on', 'critical').code, 0);
  assert.equal(cli('door-scan.mjs', root, '--nope').code, 2);
});

test('writes only inside a .party-security folder', (t) => {
  const root = project(t, { 'a.js': 'x', 'mine.txt': 'keep me' });
  const mine = join(root, 'mine.txt');
  assert.equal(cli('door-scan.mjs', root, '--out', mine).code, 2);
  assert.equal(cli('door-scan.mjs', root, '--out', join(root, '.party-security', '..', 'mine.txt')).code, 2);
  assert.equal(cli('door-scan.mjs', root, '--prepare', '--out', mine).code, 2);
  assert.equal(readFileSync(mine, 'utf8'), 'keep me');
  assert.equal(cli('door-scan.mjs', root, '--out', join(root, '.party-security', 'other.json')).code, 0);
});

test('does not write through a linked .party-security folder', (t) => {
  const root = project(t, { 'a.js': 'x', 'elsewhere/leads.json': 'keep me' });
  symlinkSync(join(root, 'elsewhere'), join(root, '.party-security'), 'junction'); // a junction needs no rights on Windows
  assert.equal(cli('door-scan.mjs', root, '--prepare').code, 2);
  assert.equal(cli('door-scan.mjs', root, '--out', join(root, '.party-security', 'deeper', 'leads.json')).code, 2);
  assert.deepEqual(readdirSync(join(root, 'elsewhere')), ['leads.json']);
  assert.equal(readFileSync(join(root, 'elsewhere/leads.json'), 'utf8'), 'keep me');
});

test('the lead list is printed without terminal codes', (t) => {
  if (process.platform === 'win32') return t.skip('Windows does not allow such a file name');
  const root = project(t, { 'a\x1b[2J\nb.js': 'eval(x)' });
  const { out } = cli('door-scan.mjs', root);
  assert.ok(!out.includes('\x1b'));
  assert.match(out, /a\?\[2J\?b\.js:1/);
});

test('does not read files behind a linked folder', (t) => {
  const outside = project(t, { 'k.js': 'eval(secretOfAnotherProject)' });
  const root = project(t, { 'cfg/k.js': 'eval(x)', 'a.js': 'eval(x)' }, { git: true });
  rmSync(join(root, 'cfg'), { recursive: true });
  symlinkSync(outside, join(root, 'cfg'), 'junction');
  assert.deepEqual(scan(root).leads.map((l) => l.file), ['a.js']);
});

test('says that a repository inside the project was not scanned', (t) => {
  const root = project(t, { 'a.js': 'x' }, { git: true });
  const places = (result) => result.not_scanned.map((n) => [n.file, Boolean(n.likely_not_production)]).sort();
  run(root, 'checkout', '-qb', 'feature');
  for (const path of ['sub', 'libs/own', 'vendor/lib', 'examples/demo']) nest(root, path, { 'evil.js': 'eval(x)' });
  const expected = [['examples/demo/', true], ['libs/own/', false], ['sub/', false], ['vendor/', false]];
  assert.deepEqual(places(scan(root)), expected, 'untracked');
  commit(root);
  assert.match(run(root, 'ls-files', '-s', 'sub'), /^160000 /);
  assert.deepEqual(places(scan(root)), expected, 'like a submodule');
  assert.deepEqual(places(scan(root, { diffBase: 'main' })), expected);
  assert.deepEqual(places(scan(root, { diffBase: 'feature' })), []);
  rmSync(join(root, 'sub'), { recursive: true });
  assert.deepEqual(places(scan(root)), expected, 'not downloaded');
});

test('looks at one folder only', (t) => {
  const root = project(t, { 'a.js': 'x' }, { git: true });
  const other = project(t, { '.party-security/findings.json': 'keep me' });
  assert.equal(cli('door-scan.mjs', root, '--prepare', '--diff', 'main', other).code, 2);
  assert.deepEqual(readdirSync(join(other, '.party-security')), ['findings.json']);
  assert.equal(existsSync(join(root, '.party-security')), false);
});
