import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cli, commit, doc, finding, project, write } from './helpers.mjs';

test('gate: opens only for the reviewed commit', (t) => {
  const root = project(t, { 'app.js': 'one\ntwo\n' }, { git: true });
  const review = (d) => { write(root, { '.party-security/findings.json': JSON.stringify(d) }); assert.equal(cli('report.mjs', root).code, 0); };
  assert.match(cli('gate.mjs', root).out, /No review found/);
  review(doc());
  assert.equal(cli('gate.mjs', root).code, 0);
  review(doc([finding()]));
  assert.equal(cli('gate.mjs', root).code, 1);
  review(doc([finding({ severity: 'medium' })]));
  assert.equal(cli('gate.mjs', root).code, 0);
  assert.equal(cli('gate.mjs', root, '--strict').code, 1);

  write(root, { 'app.js': 'one\ntwo\nthree\n' });
  review(doc());
  assert.match(cli('gate.mjs', root).out, /uncommitted/);
  commit(root);
  assert.match(cli('gate.mjs', root).out, /changed since/);
});
