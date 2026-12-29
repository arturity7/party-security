import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cli, commit, doc, finding, project, save, write } from './helpers.mjs';

test('gate: opens only for the reviewed commit', (t) => {
  const root = project(t, { 'app.js': 'one\ntwo\n' }, { git: true });
  const review = (d, scan) => { save(root, d, scan); assert.equal(cli('report.mjs', root).code, 0); };
  assert.match(cli('gate.mjs', root).out, /No review found/);
  review(doc());
  assert.equal(cli('gate.mjs', root).code, 0);
  review(doc([finding()]));
  assert.equal(cli('gate.mjs', root).code, 1);
  review(doc([finding({ severity: 'medium' })]));
  assert.equal(cli('gate.mjs', root).code, 0);
  assert.equal(cli('gate.mjs', root, '--strict').code, 1);
  review(doc(), { scope: 'changes since main' });
  assert.match(cli('gate.mjs', root).out, /not a full one \(changes since main\)/);
  assert.equal(cli('gate.mjs', root, '--allow-diff').code, 0);
  review(doc([finding()]), { scope: 'changes since main' });
  assert.equal(cli('gate.mjs', root, '--allow-diff').code, 1);

  write(root, { 'app.js': 'one\ntwo\nthree\n' });
  review(doc());
  assert.match(cli('gate.mjs', root).out, /review included uncommitted/);
  commit(root);
  assert.match(cli('gate.mjs', root).out, /changed since/);
});
