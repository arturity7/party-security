import assert from 'node:assert/strict';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { cli, cliWith, commit, doc, finding, project, run, save, write } from './helpers.mjs';

const reviewed = (t, d = doc()) => {
  const root = project(t, { 'app.js': 'one\ntwo\n' }, { git: true });
  save(root, d);
  assert.equal(cli('report.mjs', root).code, 0);
  return root;
};

test('gate: every pushed commit must be the reviewed one', (t) => {
  const root = reviewed(t);
  const sha = (ref) => run(root, 'rev-parse', ref).trim();
  const push = (...shas) => cliWith(shas.map((s) => `refs/heads/x ${s} refs/heads/x ${'0'.repeat(40)}\n`).join(''), 'gate.mjs', root, '--pre-push').code;
  const good = sha('HEAD');
  run(root, 'tag', '-a', 'v1', '-m', 'x');
  run(root, 'checkout', '-qb', 'other');
  write(root, { 'app.js': 'eval(x)\n' });
  commit(root);
  const bad = sha('HEAD');
  run(root, 'checkout', '-q', 'main');
  assert.notEqual(sha('v1'), good);
  assert.deepEqual([push(good), push(sha('v1')), push('0'.repeat(40)), push()], [0, 0, 0, 0], 'reviewed, tag on it, deleted branch, nothing');
  assert.deepEqual([push(bad), push(good, bad), push('--help')], [1, 1, 1]);
});

test('gate: a deploy needs a clean folder', (t) => {
  const root = reviewed(t);
  assert.equal(cli('gate.mjs', root).code, 0);
  write(root, { 'app.js': 'eval(x)\n' });
  assert.match(cli('gate.mjs', root).out, /nobody reviewed/);
});

test('gate: a verdict written by hand does not open it', (t) => {
  const root = reviewed(t, doc([finding()]));
  const path = join(root, '.party-security', 'verdict.json');
  const real = JSON.parse(readFileSync(path, 'utf8'));
  assert.match(cli('gate.mjs', root).out, /BLOCKED/);
  for (const forged of [{ ...real, verdict: 'CLEARED' }, { ...real, verdict: 'CLEARED', run_id: undefined }, { ...real, scope: 'full project', run_id: 'x', verdict: 'CLEARED' }]) {
    write(root, { '.party-security/verdict.json': JSON.stringify(forged) });
    assert.match(cli('gate.mjs', root).out, /does not match/);
  }
});

test('gate: the verdict belongs to the code that was scanned', (t) => {
  const root = project(t, { 'app.js': 'one\n' }, { git: true });
  save(root, doc());
  write(root, { 'app.js': 'eval(x)\n' });
  commit(root); // while the review was running
  assert.equal(cli('report.mjs', root).code, 0);
  assert.match(readFileSync(join(root, '.party-security', 'report.md'), 'utf8'), /changed during the review/);
  assert.match(cli('gate.mjs', root).out, /changed while/);
});

test('gate: git settings cannot hide a change', (t) => {
  const root = reviewed(t);
  const code = () => cli('gate.mjs', root).code;
  run(root, 'config', 'status.showUntrackedFiles', 'no');
  assert.equal(code(), 0);
  write(root, { 'evil.js': 'eval(x)' });
  assert.equal(code(), 1, 'a new file');
  rmSync(join(root, 'evil.js'));
  for (const flag of ['assume-unchanged', 'skip-worktree']) {
    run(root, 'update-index', `--${flag}`, 'app.js');
    write(root, { 'app.js': 'eval(x)\n' });
    assert.equal(code(), 1, flag);
    run(root, 'update-index', `--no-${flag}`, 'app.js');
    run(root, 'checkout', '-q', '--', 'app.js');
    assert.equal(code(), 0);
  }
});
