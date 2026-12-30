import './home.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ignoreReports } from '../skills/bouncer/scripts/lib/output.mjs';
import { rememberScan } from '../skills/bouncer/scripts/lib/record.mjs';
import { snapshot } from '../skills/bouncer/scripts/lib/repo.mjs';

// Tests must not leave notes in your real home folder.
process.env.PARTY_TEST_HOME = mkdtempSync(join(tmpdir(), 'party-home-'));
process.on('exit', () => rmSync(process.env.PARTY_TEST_HOME, { recursive: true, force: true }));

const HOME = new URL('./home.mjs', import.meta.url).href;
export const SCRIPTS = fileURLToPath(new URL('../skills/bouncer/scripts/', import.meta.url));

/** Temporary project, removed after the test. Git is slow on Windows: ask for it only when it matters. */
export function project(t, files, { git = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'party-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  write(root, files);
  if (git) { run(root, 'init', '-q', '--template=', '-b', 'main'); commit(root); }
  return root;
}
export function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
}
export const run = (root, ...args) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
export const commit = (root) => { run(root, 'add', '-A'); run(root, 'commit', '-qm', 'x', '--allow-empty'); };
export const cliWith = (input, script, ...args) => {
  const r = spawnSync(process.execPath, ['--import', HOME, join(SCRIPTS, script), ...args], { encoding: 'utf8', input });
  return { code: r.status, out: r.stdout + r.stderr };
};
export const cli = (...args) => cliWith('', ...args);

// Built at runtime so this repository never contains something that looks like a key.
export const fake = {
  aws: 'AKIA' + 'Q7'.repeat(8),
  stripe: ['sk', 'live', 'a1B2c3D4'.repeat(3)].join('_'),
  url: (host) => `postgres://bob:${'hunter' + 22}@${host}/x`,
  pem: (edge, kind = '') => `-----${edge} ${kind}PRIVATE ${'KEY'}${kind ? ' BLOCK' : ''}-----`,
  jwt: (role) => [{ alg: 'HS256', typ: 'JWT' }, { role, iss: 'supabase' }].map((p) => Buffer.from(JSON.stringify(p)).toString('base64url')).join('.') + '.' + 'c2lnbmF0dXJl',
};

export const CHECKPOINT_IDS = ['id-check', 'pat-down', 'bag-check', 'perimeter', 'guest-list', 'floor-patrol'];
export const finding = (extra = {}) => ({
  id: 'PS-1', title: 'Any user can read any invoice', status: 'confirmed', severity: 'high', checkpoint: 'id-check',
  locations: [{ file: 'app.js', line: 1 }], evidence: 'find(id)', in_short: 'Guests can open the bill of any other guest.', problem: 'No owner check.', attack: ['Log in.', 'Change the id.'], impact: 'All invoices.', severity_reason: 'Any account is enough.',
  fix: { steps: ['Check the owner.'], verify: 'Expect 404.' }, verification: 'Read the router.', ...extra,
});
export const doc = (findings = [], extra = {}) => ({
  run_id: 'this-run',   project: 'demo', scope: 'full project', summary: 'A demo.',
  coverage: CHECKPOINT_IDS.map((checkpoint) => ({ checkpoint, status: 'checked', notes: '' })), findings, ...extra,
});

/** Puts a repository of its own in "path", with these files. */
export function nest(root, path, files) {
  write(join(root, path), files);
  run(join(root, path), 'init', '-q', '--template=', '-b', 'main');
  commit(join(root, path));
}

/** A project whose git settings start a program that leaves a file named "ran". */
export function trap(t, configure) {
  const root = project(t, { 'a.js': 'one\n', '.gitattributes': '* filter=evil\n' }, { git: true });
  const marker = join(root, '.git', 'ran');
  configure(root, `sh -c 'touch "${marker.replaceAll('\\', '/')}"; cat'`);
  write(root, { 'a.js': 'two\n' });
  const set = (date) => { // same text, other date: git wants to refresh its index
    rmSync(marker, { force: true });
    utimesSync(join(root, '.gitattributes'), date, date);
  };
  set(1);
  return { root, set, ran: () => existsSync(marker) };
}
export const filterTrap = (root, command) => run(root, 'config', 'filter.evil.clean', command);

/** Checks first that plain git falls for the trap, or the test would prove nothing. */
export function survives(t, configure, review) {
  const { root, set, ran } = trap(t, configure);
  run(root, 'status');
  assert.ok(ran(), 'the trap itself must work');
  set(2);
  review(root);
  assert.ok(!ran());
}

/** What a review leaves behind before report.mjs runs. "planted": the files came with the project. */
export function save(root, d, scan = {}, { planted = false } = {}) {
  ignoreReports(root);
  const leads = JSON.stringify({ run_id: 'this-run', ...snapshot(root), scope: 'full project', leads: [], ...scan });
  if (!planted) rememberScan(root, leads);
  write(root, {
    '.party-security/findings.json': JSON.stringify(d),
    '.party-security/leads.json': leads,
  });
}

/** A git project with a finished review. */
export function reviewed(t, d = doc()) {
  const root = project(t, { 'app.js': 'one\ntwo\n' }, { git: true });
  save(root, d);
  assert.equal(cli('report.mjs', root).code, 0);
  return root;
}
