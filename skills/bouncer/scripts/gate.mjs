#!/usr/bin/env node
// The rope. Optional: call it from a git pre-push hook or a deploy script.
//
//   node gate.mjs [root] [--pre-push] [--strict] [--allow-diff]
//
// Exit 0: come in. Exit 1: blocked, no review yet, or the review is out of date.
//
// --pre-push    every commit that git is about to push must be the reviewed one.
//               git gives the list on standard input. Without this option the
//               gate looks at the current folder, which must have no changes.
// --strict      also stops a CONDITIONAL verdict.
// --allow-diff  accepts a review that only looked at changes (--diff), which
//               says nothing about older problems.
//
// The gate works out the verdict again from the findings, so editing
// verdict.json is not enough. It is a reminder, not a lock: whoever can write
// all the files in .party-security can still fool it.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decide, unansweredLeads } from './lib/findings.mjs';
import { git, snapshot } from './lib/repo.mjs';
import { complain, say } from './lib/text.mjs';

const args = process.argv.slice(2);
const root = resolve(args.find((a) => !a.startsWith('--')) ?? '.');
const load = (name) => JSON.parse(readFileSync(join(root, '.party-security', name), 'utf8'));

/** The commits in "<local ref> <local sha> <remote ref> <remote sha>" lines. A sha of zeros deletes a branch. */
function pushed() {
  const shas = readFileSync(0, 'utf8').split('\n').map((line) => line.split(' ')[1]).filter((sha) => sha && !/^0+$/.test(sha));
  return shas.map((sha) => (/^[0-9a-f]{40,64}$/.test(sha) ? git(root, ['rev-parse', '--verify', `${sha}^{commit}`])?.trim() : null)); // a tag points to a commit
}

/** The reason to stop, or null. */
function problem() {
  let verdict;
  try {
    verdict = load('verdict.json');
  } catch {
    return 'No review found. Run the bouncer first.';
  }
  const again = 'Run the bouncer again.';
  if (verdict.changed_during_review) return `The code changed while the last review was running. ${again}`;
  const prePush = args.includes('--pre-push');
  const now = snapshot(root);
  if (!verdict.commit) return `The last review was not tied to a commit. ${again}`;
  if (prePush && pushed().some((commit) => commit !== verdict.commit)) return `This push has commits that the last review did not look at. ${again}`;
  if (!prePush && verdict.commit !== now.commit) return `The code changed since the last review. ${again}`;
  if (verdict.dirty === null) return 'The last review could not tell if there were uncommitted changes. Git filters in .git/config, or files marked assume-unchanged or skip-worktree, hide them.';
  if (verdict.dirty !== false) return 'The last review included uncommitted changes. Commit them and run the bouncer again.';
  if (!prePush && now.dirty === null) return 'It is not clear if there are uncommitted changes. Git filters in .git/config, or files marked assume-unchanged or skip-worktree, hide them.';
  if (!prePush && now.dirty !== false) return 'There are uncommitted changes that nobody reviewed. Commit them and run the bouncer again.';
  if (verdict.scope !== 'full project' && !args.includes('--allow-diff')) return `The last review was not a full one (${verdict.scope ?? 'scope unknown'}). Run the bouncer without --diff, or call the gate with --allow-diff.`;

  try {
    const scan = load('leads.json');
    const doc = load('findings.json');
    const same = verdict.run_id && scan.run_id === verdict.run_id && doc.run_id === verdict.run_id && scan.commit === verdict.commit && scan.scope === verdict.scope;
    if (!same || unansweredLeads(doc, scan).length || decide(doc).verdict !== verdict.verdict) return `verdict.json does not match the findings. ${again}`;
  } catch {
    return `The files of the last review are missing or damaged. ${again}`;
  }
  if (verdict.verdict === 'BLOCKED') return `Verdict is BLOCKED (${verdict.reasons.join('; ')}). See .party-security/report.html`;
  if (verdict.verdict === 'CONDITIONAL' && args.includes('--strict')) return `Verdict is CONDITIONAL (${verdict.reasons.join('; ')}).`;
  say(`party-security: ${verdict.verdict}. Come on in.`);
  return null;
}

const why = problem();
if (why) {
  complain(`party-security: STOP. ${why}`);
  process.exitCode = 1;
}
