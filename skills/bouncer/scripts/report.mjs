#!/usr/bin/env node
// Checks findings.json, decides the verdict and writes the report files.
//
//   node report.mjs [root]
//
// Reads  <root>/.party-security/findings.json and leads.json, from the same review.
// Writes report.html, report.md, FIX-PLAN.md and verdict.json next to it, and a
// fingerprint of the review in ~/.party-security/reviews for the gate.
// Exit codes: 0 written (whatever the verdict), 2 findings.json has problems.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decide, unansweredLeads, validate } from './lib/findings.mjs';
import { REPORT_DIR, safeWrite } from './lib/output.mjs';
import { card, fixPlan, html, markdown } from './lib/render.mjs';
import { knowsScan, remember } from './lib/record.mjs';
import { snapshot } from './lib/repo.mjs';
import { redact } from './lib/secrets.mjs';
import { complain, printable, say } from './lib/text.mjs';

function load(dir, name, hint) {
  let text;
  try {
    text = readFileSync(join(dir, name), 'utf8');
  } catch (error) {
    throw new Error(error.code === 'ENOENT' ? `${name} is missing. ${hint}` : `${name} cannot be read (${error.code}).`);
  }
  try {
    return { text, data: JSON.parse(text) };
  } catch (error) {
    // The message of JSON.parse quotes the text, and nothing has masked the secrets in it yet.
    const at = /at position (\d+)/.exec(error.message)?.[1];
    throw new Error(`${name} is not valid JSON${at ? `. Look near line ${text.slice(0, Number(at)).split('\n').length}` : ''}.`);
  }
}

const redactAll = (value) => {
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map(redactAll);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactAll(v)]));
  return value;
};

try {
  const root = resolve(process.argv[2] ?? '.');
  const dir = join(root, REPORT_DIR);
  const { text: scanText, data: scan } = load(dir, 'leads.json', 'Run door-scan.mjs with --prepare first.');
  const { data: input } = load(dir, 'findings.json', 'Write the findings of this review first.');
  const errors = validate(input, root);
  if (!scan.run_id || input?.run_id !== scan.run_id) errors.unshift('"run_id" is not the one in leads.json. Copy it only if these findings come from this review.');
  if (!errors.length) errors.push(...unansweredLeads(input, scan));
  if (errors.length) throw new Error(`findings.json has ${errors.length} problem(s):\n${errors.map((e) => `  - ${printable(e)}`).join('\n')}`);

  const doc = redactAll(input);
  // "secret:jwt" is the name of a rule and looks like a secret. The next run needs these names.
  const rules = new Set(scan.leads.map((l) => l.rule));
  doc.findings.forEach((f, i) => { if (f.leads) f.leads = input.findings[i].leads.map((name) => (rules.has(name) ? name : redact(name))); });
  const ours = knowsScan(root, scanText);
  // The first write makes the folder ignore itself, so do it before looking at git status.
  safeWrite(join(dir, 'findings.json'), `${JSON.stringify(doc, null, 2)}\n`);
  // The scan knows what was looked at and which commit it was; "scope" in findings.json is free text.
  const now = snapshot(root);
  const moved = now.commit !== scan.commit || now.dirty !== scan.dirty;
  const meta = { run_id: scan.run_id, ...decide(doc, { leads: scan.leads, ours: ours !== false }), scope: scan.scope, commit: scan.commit, dirty: moved ? true : scan.dirty, changed_during_review: moved, generated_at: new Date().toISOString() };
  safeWrite(join(dir, 'report.html'), html(doc, meta));
  safeWrite(join(dir, 'report.md'), markdown(doc, meta));
  safeWrite(join(dir, 'FIX-PLAN.md'), fixPlan(doc, meta));
  safeWrite(join(dir, 'verdict.json'), `${JSON.stringify(meta, null, 2)}\n`);
  let known = ours === true;
  if (known) try { remember(root); } catch { known = false; } // a sandbox may not allow it

  console.log(card(doc, meta));
  say(`  Report:   ${join(dir, 'report.html')}`);
  say(`  Fix plan: ${join(dir, 'FIX-PLAN.md')}`);
  if (!known) say(`  Note: ${ours === false ? 'this computer did not write this leads.json (run door-scan.mjs with --prepare for a new review)' : 'could not write to ~/.party-security'}, so the gate will not accept this review.`);
} catch (error) {
  complain(`report: ${error.message}`);
  process.exitCode = 2;
}
