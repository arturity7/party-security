import assert from 'node:assert/strict';
import { cpSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { cli, doc, finding, project, reviewed, save, write } from './helpers.mjs';

test('gate: only a review made here opens it', (t) => {
  const root = reviewed(t);
  const path = (name) => join(root, '.party-security', name);
  assert.equal(cli('gate.mjs', root).code, 0);
  for (const name of ['verdict.json', 'findings.json', 'leads.json']) {
    const before = readFileSync(path(name), 'utf8');
    write(root, { [`.party-security/${name}`]: `${before} ` });
    assert.match(cli('gate.mjs', root).out, /somebody edited it/, name);
    write(root, { [`.party-security/${name}`]: before });
    assert.equal(cli('gate.mjs', root).code, 0);
  }
  const copy = project(t, {});
  cpSync(root, copy, { recursive: true }); // like an archive with a ready-made review
  assert.match(cli('gate.mjs', copy).out, /not made on this computer/);
});

test('report: works when the home folder cannot be written', (t) => {
  const root = project(t, { 'app.js': 'one\ntwo\n', file: 'x' });
  save(root, doc());
  const home = process.env.PARTY_SECURITY_HOME;
  process.env.PARTY_SECURITY_HOME = join(root, 'file');
  t.after(() => { process.env.PARTY_SECURITY_HOME = home; });
  const { code, out } = cli('report.mjs', root);
  assert.equal(code, 0);
  assert.match(out, /gate will not accept/);
});

test('gate: a possible serious problem needs a human look first', (t) => {
  for (const [severity, code] of [['critical', 1], ['high', 1], ['medium', 0]]) {
    assert.equal(cli('gate.mjs', reviewed(t, doc([finding({ status: 'needs_review', severity })]))).code, code, severity);
  }
});
