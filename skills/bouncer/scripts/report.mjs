#!/usr/bin/env node
// Checks findings.json, decides the verdict and writes the report files.
//
//   node report.mjs [root]
//
// Reads  <root>/.party-security/findings.json
// Writes report.html, report.md, FIX-PLAN.md and verdict.json next to it.
// Exit codes: 0 written (whatever the verdict), 2 findings.json has problems.

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decide, unansweredLeads, validate } from './lib/findings.mjs';
import { REPORT_DIR, safeWrite } from './lib/output.mjs';
import { card, fixPlan, html, markdown } from './lib/render.mjs';
import { snapshot } from './lib/repo.mjs';
import { redact } from './lib/secrets.mjs';
import { complain, printable, say } from './lib/text.mjs';

const redactAll = (value) => {
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map(redactAll);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactAll(v)]));
  return value;
};

try {
  const root = resolve(process.argv[2] ?? '.');
  const dir = join(root, REPORT_DIR);
  const input = JSON.parse(readFileSync(join(dir, 'findings.json'), 'utf8'));
  const errors = validate(input, root);
  const leads = join(dir, 'leads.json');
  if (!errors.length && existsSync(leads)) errors.push(...unansweredLeads(input, JSON.parse(readFileSync(leads, 'utf8')).leads));
  if (errors.length) throw new Error(`findings.json has ${errors.length} problem(s):\n${errors.map((e) => `  - ${printable(e)}`).join('\n')}`);

  const doc = redactAll(input);
  // The first write makes the folder ignore itself, so do it before looking at git status.
  safeWrite(join(dir, 'findings.json'), `${JSON.stringify(doc, null, 2)}\n`);
  const meta = { ...decide(doc), ...snapshot(root), generated_at: new Date().toISOString() };
  safeWrite(join(dir, 'report.html'), html(doc, meta));
  safeWrite(join(dir, 'report.md'), markdown(doc, meta));
  safeWrite(join(dir, 'FIX-PLAN.md'), fixPlan(doc, meta));
  safeWrite(join(dir, 'verdict.json'), `${JSON.stringify(meta, null, 2)}\n`);

  console.log(card(doc, meta));
  say(`  Report:   ${join(dir, 'report.html')}`);
  say(`  Fix plan: ${join(dir, 'FIX-PLAN.md')}`);
} catch (error) {
  complain(`report: ${error.message}`);
  process.exitCode = 2;
}
