#!/usr/bin/env node
// The rope. Optional: call it from a git pre-push hook or a deploy script.
//
//   node gate.mjs [root] [--strict] [--allow-diff]
//
// Exit 0: come in. Exit 1: blocked, no review yet, or the review is out of date.
// --strict also stops a CONDITIONAL verdict. --allow-diff accepts a review that
// only looked at changes (--diff), which says nothing about older problems.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { snapshot } from './lib/repo.mjs';
import { complain, say } from './lib/text.mjs';

const args = process.argv.slice(2);
const strict = args.includes('--strict');
const root = resolve(args.find((a) => !a.startsWith('--')) ?? '.');
const stop = (why) => { complain(`party-security: STOP. ${why}`); process.exit(1); };

let verdict;
try {
  verdict = JSON.parse(readFileSync(join(root, '.party-security', 'verdict.json'), 'utf8'));
} catch {
  stop('No review found. Run the bouncer first.');
}
if (!verdict.commit || verdict.commit !== snapshot(root).commit) stop('The code changed since the last review. Run the bouncer again.');
if (verdict.dirty === null) stop('The last review could not tell if there were uncommitted changes. The project has git filters in its own .git/config.');
if (verdict.dirty !== false) stop('The last review included uncommitted changes. Commit them and run the bouncer again.');
if (verdict.scope !== 'full project' && !args.includes('--allow-diff')) stop(`The last review was not a full one (${verdict.scope ?? 'scope unknown'}). Run the bouncer without --diff, or call the gate with --allow-diff.`);
if (verdict.verdict === 'BLOCKED') stop(`Verdict is BLOCKED (${verdict.reasons.join('; ')}). See .party-security/report.html`);
if (verdict.verdict === 'CONDITIONAL' && strict) stop(`Verdict is CONDITIONAL (${verdict.reasons.join('; ')}).`);
if (!['CONDITIONAL', 'CLEARED'].includes(verdict.verdict)) stop('verdict.json is not valid. Run the bouncer again.');
say(`party-security: ${verdict.verdict}. Come on in.`);
