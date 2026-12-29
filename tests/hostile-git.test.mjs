// A reviewed project can bring its own programs and hooks. None of them may run.

import assert from 'node:assert/strict';
import { chmodSync, copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { snapshot } from '../skills/bouncer/scripts/lib/repo.mjs';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { commit, project, run, survives, write } from './helpers.mjs';

test('a git.exe inside the project is not the git we run', (t) => {
  if (process.platform !== 'win32') return t.skip('Windows only');
  const root = project(t, { 'a.js': 'x' }, { git: true });
  copyFileSync(join(process.env.SystemRoot, 'System32', 'hostname.exe'), join(root, 'git.exe'));
  // Claude Code sets this variable, which hides the problem. A plain terminal does not.
  const name = 'NoDefaultCurrentDirectoryInExePath';
  const before = process.env[name];
  delete process.env[name];
  t.after(() => { if (before !== undefined) process.env[name] = before; });
  assert.match(snapshot(root).commit ?? 'the planted program ran', /^[0-9a-f]{40}$/);
});

const TRAPS = {
  'hook that runs when git refreshes its index': (root, command) => {
    write(root, { '.git/hooks/post-index-change': `#!/bin/sh\n${command} < /dev/null\n` });
    chmodSync(join(root, '.git/hooks/post-index-change'), 0o755);
  },
  'filter in the config of a nested repository': (root, command) => {
    write(root, { 'nested/b.js': 'one\n', 'nested/.gitattributes': '* filter=evil\n' });
    const nested = join(root, 'nested');
    run(nested, 'init', '-q', '--template=', '-b', 'main');
    commit(nested);
    commit(root); // the outer repository now tracks it like a submodule
    run(nested, 'config', 'filter.evil.clean', command);
    write(nested, { 'b.js': 'two\n' });
  },
};

const review = (root) => {
  snapshot(root);
  scan(root);
  try { scan(root, { diffBase: 'main' }); } catch (error) { assert.match(error.message, /run programs/); }
};
for (const [name, configure] of Object.entries(TRAPS)) test(`does not run a ${name}`, (t) => survives(t, configure, review));
