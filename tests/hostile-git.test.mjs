// A reviewed project can arrive with its own .git folder and its own programs.
// None of them may run.

import assert from 'node:assert/strict';
import { copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { snapshot } from '../skills/bouncer/scripts/lib/repo.mjs';
import { project } from './helpers.mjs';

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
