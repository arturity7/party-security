// A reviewed project can arrive with its own .git folder. Its filters may not run.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { snapshot } from '../skills/bouncer/scripts/lib/repo.mjs';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { cli, filterTrap, run, survives, trap, write } from './helpers.mjs';

const TRAPS = {
  'filter in .git/config': filterTrap,
  'filter in an included file': (root, command) => {
    write(root, { '.git/more': `[filter "evil"]\n\tclean = "${command.replaceAll('"', '\\"')}"\n` });
    run(root, 'config', 'include.path', 'more');
  },
  'filter in the worktree config': (root, command) => {
    run(root, 'config', 'extensions.worktreeConfig', 'true');
    run(root, 'config', '--worktree', 'filter.evil.clean', command);
  },
};

const review = (root) => {
  snapshot(root);
  scan(root);
  try { scan(root, { diffBase: 'main' }); } catch (error) { assert.match(error.message, /run programs/); }
};
for (const [name, configure] of Object.entries(TRAPS)) test(`does not run a ${name}`, (t) => survives(t, configure, review));

test('says "unknown" instead of "clean" when it cannot look safely', (t) => {
  const { root } = trap(t, filterTrap);
  assert.equal(snapshot(root).dirty, null);
  assert.throws(() => scan(root, { diffBase: 'main' }), /run programs/);
});

test('the gate stays closed when it is not known if the review saw the committed code', (t) => {
  const { root } = trap(t, filterTrap);
  write(root, { '.party-security/verdict.json': JSON.stringify({ verdict: 'CLEARED', reasons: [], ...snapshot(root) }) });
  const { code, out } = cli('gate.mjs', root);
  assert.equal(code, 1);
  assert.match(out, /could not tell/);
});
