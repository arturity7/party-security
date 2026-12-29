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

test('report: a scan that came with the project, or was edited, clears nothing', (t) => {
  const root = project(t, { 'app.js': 'one\ntwo\n' }, { git: true });
  const stopped = (why) => {
    const { code, out } = cli('report.mjs', root);
    assert.equal(code, 0, out);
    assert.match(out, /CONDITIONAL[\s\S]*door scan was edited or did not run on this computer[\s\S]*gate will not accept/, why);
    assert.match(cli('gate.mjs', root).out, /not made on this computer/, why);
  };
  save(root, doc(), {}, { planted: true });
  stopped('planted');

  assert.equal(cli('door-scan.mjs', root, '--prepare').code, 0);
  const path = join(root, '.party-security', 'leads.json');
  const leads = readFileSync(path, 'utf8');
  write(root, { '.party-security/findings.json': JSON.stringify(doc([], { run_id: JSON.parse(leads).run_id })) });
  assert.match(cli('report.mjs', root).out, /CLEARED/);
  assert.equal(cli('gate.mjs', root).code, 0);
  write(root, { '.party-security/leads.json': leads.replace('"leads": []', '"leads":  []') });
  stopped('edited');
});

test('report: works when the home folder cannot be written', (t) => {
  const root = project(t, { 'app.js': 'one\ntwo\n', file: 'x' });
  save(root, doc());
  const home = process.env.PARTY_SECURITY_HOME;
  process.env.PARTY_SECURITY_HOME = join(root, 'file');
  t.after(() => { process.env.PARTY_SECURITY_HOME = home; });
  const { code, out } = cli('report.mjs', root);
  assert.equal(code, 0);
  assert.match(out, /CLEARED[\s\S]*could not write to ~\/\.party-security, so the gate will not accept/);
  for (const name of ['report.html', 'report.md', 'verdict.json']) assert.match(readFileSync(join(root, '.party-security', name), 'utf8'), /not verified: no access/, name);
});

test('gate: a possible serious problem needs a human look first', (t) => {
  for (const [severity, code] of [['critical', 1], ['high', 1], ['medium', 0]]) {
    assert.equal(cli('gate.mjs', reviewed(t, doc([finding({ status: 'needs_review', severity })]))).code, code, severity);
  }
});
