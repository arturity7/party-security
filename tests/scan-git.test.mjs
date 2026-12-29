import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { cli, commit, project, run, write } from './helpers.mjs';

const rules = (result) => result.leads.map((l) => l.rule);

test('tracked .env is a lead; ignored .env and .env.example are not', (t) => {
  const root = project(t, { '.env': 'A=1', '.env.example': 'A=' }, { git: true });
  assert.deepEqual(rules(scan(root)), ['sensitive-file-tracked']);
  run(root, 'rm', '-q', '--cached', '.env');
  write(root, { '.gitignore': '.env\n' });
  commit(root);
  assert.deepEqual(rules(scan(root)), ['sensitive-file-in-history']);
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
