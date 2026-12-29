#!/usr/bin/env node
// The metal detector: a fast, offline pattern sweep. It produces LEADS for the
// agents to look into, not findings. It reads files and writes one JSON file.
//
//   node door-scan.mjs [root] [--diff <base>] [--prepare | --out <file>] [--fail-on critical|high|medium]
//
// --prepare writes <root>/.party-security/leads.json and puts a copy of the
// checklists next to it. Agents may only read inside the project, so that is
// where the checklists have to be. It also removes an old findings.json, and
// keeps a hash of leads.json in ~/.party-security/scans for report.mjs.
// --out only accepts a file inside a .party-security folder.
//
// Exit codes: 0 done, 1 --fail-on threshold reached, 2 usage or runtime error.

import { randomUUID } from 'node:crypto';
import { readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPORT_DIR, ignoreReports, safeWrite } from './lib/output.mjs';
import { rememberScan } from './lib/record.mjs';
import { snapshot } from './lib/repo.mjs';
import { RANK, scan } from './lib/scan.mjs';
import { complain, say } from './lib/text.mjs';

function main(argv) {
  const opts = { root: null, diff: null, out: null, failOn: null, prepare: false };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = { '--diff': 'diff', '--out': 'out', '--fail-on': 'failOn' }[argv[i]];
    if (flag) {
      if (argv[i + 1] === undefined) throw new Error(`${argv[i]} needs a value`);
      opts[flag] = argv[(i += 1)];
    } else if (argv[i] === '--prepare') opts.prepare = true;
    else if (argv[i].startsWith('-')) throw new Error(`Unknown option ${argv[i]}`);
    else if (opts.root !== null) throw new Error(`Only one folder at a time: ${opts.root} or ${argv[i]}`); // "--diff main other-folder" is pre-approved text
    else opts.root = argv[i];
  }
  if (opts.prepare && opts.out) throw new Error('--prepare already chooses the output file, so --out cannot be used with it');
  if (opts.failOn && !(opts.failOn in RANK)) throw new Error('--fail-on must be critical, high, medium or low');

  const root = resolve(opts.root ?? '.');
  if (!statSync(root).isDirectory()) throw new Error(`Not a directory: ${root}`);
  // report.mjs only accepts findings that carry this id, so an old or planted file does not count.
  // It also notes which code this is, because a review takes minutes and the code can move on.
  if (opts.prepare) ignoreReports(root); // first, or the folder itself counts as an uncommitted change
  const result = { run_id: randomUUID(), ...(opts.prepare ? snapshot(root) : {}), ...scan(root, { diffBase: opts.diff }) };
  if (opts.prepare) opts.out = join(root, REPORT_DIR, 'leads.json');
  const text = `${JSON.stringify(result, null, 2)}\n`;
  if (opts.out) safeWrite(opts.out, text);

  if (opts.prepare) {
    try { rememberScan(root, text); } catch { /* a sandbox may not allow it; report.mjs says what that means */ }
    // From an older review, or shipped by the project. The new review writes its own.
    rmSync(join(root, REPORT_DIR, 'findings.json'), { force: true });
    const references = fileURLToPath(new URL('../references/', import.meta.url));
    for (const name of readdirSync(references)) safeWrite(join(root, REPORT_DIR, 'playbook', name), readFileSync(join(references, name), 'utf8'));
    say(`Checklists: ${join(root, REPORT_DIR, 'playbook')}`);
  }

  say(`Door scan: ${result.files_scanned} files, ${result.leads.length} leads (${result.scope})`);
  for (const lead of result.leads.slice(0, 60)) {
    say(`  ${lead.severity.padEnd(8)} ${lead.rule.padEnd(26)} ${lead.file}${lead.line ? `:${lead.line}` : ''}${lead.likely_not_production ? ' (test/docs)' : ''}`);
  }
  if (result.leads.length > 60) say(`  … ${result.leads.length - 60} more in the JSON output (--out)`);
  for (const c of result.capped) say(`  note: ${c.rule} matched ${c.total} times, the ${c.shown} most serious are listed`);
  if (result.not_scanned.length) say(`  note: ${result.not_scanned.length} file(s) or folder(s) not scanned: ${result.not_scanned.slice(0, 5).map((n) => `${n.file} (${n.reason})`).join(', ')}`);
  say('Leads are places to look, not confirmed problems.');

  const failing = opts.failOn && result.leads.some((l) => !l.likely_not_production && RANK[l.severity] >= RANK[opts.failOn]);
  return failing ? 1 : 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  complain(`door-scan: ${error.message}`);
  process.exitCode = 2;
}
