// A reviewed project can arrive with its own .git folder and its own programs.
// None of them may run.

import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, utimesSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { snapshot } from '../skills/bouncer/scripts/lib/repo.mjs';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { cli, commit, project, run, write } from './helpers.mjs';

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

/** A project whose git settings start a program that leaves a file named "ran". */
function trap(t, configure) {
  const root = project(t, { 'a.js': 'one\n', '.gitattributes': '* filter=evil\n' }, { git: true });
  const marker = join(root, '.git', 'ran');
  configure(root, `sh -c 'touch "${marker.replaceAll('\\', '/')}"; cat'`);
  write(root, { 'a.js': 'two\n' });
  utimesSync(join(root, '.gitattributes'), 1, 1); // same text, other date: git wants to refresh its index
  return { root, ran: () => existsSync(marker) };
}

const TRAPS = {
  'filter in .git/config': (root, command) => run(root, 'config', 'filter.evil.clean', command),
  'filter in an included file': (root, command) => {
    write(root, { '.git/more': `[filter "evil"]\n\tclean = "${command.replaceAll('"', '\\"')}"\n` });
    run(root, 'config', 'include.path', 'more');
  },
  'filter in the worktree config': (root, command) => {
    run(root, 'config', 'extensions.worktreeConfig', 'true');
    run(root, 'config', '--worktree', 'filter.evil.clean', command);
  },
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

for (const [name, configure] of Object.entries(TRAPS)) {
  test(`does not run a ${name}`, (t) => {
    const control = trap(t, configure);
    run(control.root, 'status');
    assert.ok(control.ran(), 'the trap itself must work, or this test proves nothing');

    const { root, ran } = trap(t, configure);
    snapshot(root);
    scan(root);
    try { scan(root, { diffBase: 'main' }); } catch (error) { assert.match(error.message, /run programs/); }
    assert.ok(!ran());
  });
}

test('says "unknown" instead of "clean" when it cannot look safely', (t) => {
  const { root } = trap(t, TRAPS['filter in .git/config']);
  assert.equal(snapshot(root).dirty, null);
  assert.throws(() => scan(root, { diffBase: 'main' }), /run programs/);
});

test('the gate stays closed when it is not known if the review saw the committed code', (t) => {
  const { root } = trap(t, TRAPS['filter in .git/config']);
  write(root, { '.party-security/verdict.json': JSON.stringify({ verdict: 'CLEARED', reasons: [], ...snapshot(root) }) });
  const { code, out } = cli('gate.mjs', root);
  assert.equal(code, 1);
  assert.match(out, /could not tell/);
});
