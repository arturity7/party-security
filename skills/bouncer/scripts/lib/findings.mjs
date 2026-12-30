// The door policy. The model writes findings; this file checks them and decides
// the verdict, so the same findings always get the same answer.

import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { isSerious } from './scan.mjs';

export const CHECKPOINTS = {
  'id-check': { name: 'ID Check', about: 'Login, sessions, admin access, who can see what' },
  'pat-down': { name: 'Pat-Down', about: 'Injection, XSS, uploads, untrusted input' },
  'bag-check': { name: 'Bag Check', about: 'Secrets, encryption, leaked personal data' },
  perimeter: { name: 'Perimeter', about: 'Config, headers, CORS, DNS, TLS, containers' },
  'guest-list': { name: 'Guest List', about: 'Dependencies, install scripts, CI/CD' },
  'floor-patrol': { name: 'Floor Patrol', about: 'Business logic, rate limits, error handling, bugs' },
};

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const STATUSES = ['confirmed', 'needs_review', 'rejected'];
const COVERAGE = ['checked', 'partial', 'skipped', 'not_applicable'];
const ALWAYS_APPLY = ['bag-check', 'floor-patrol']; // any project can leak a key or have a bug

export const VERDICTS = {
  BLOCKED: { headline: 'Not tonight.', meaning: 'At least one confirmed critical or high problem. Fix it before you ship.' },
  CONDITIONAL: { headline: 'Wait by the rope.', meaning: 'Nothing confirmed that stops you at the door, but some points are open.' },
  CLEARED: { headline: 'Come on in.', meaning: 'Every checkpoint that applies was checked and nothing serious was found.' },
};

const isText = (value) => typeof value === 'string' && value.trim() !== '';
const isTextList = (value) => Array.isArray(value) && value.length > 0 && value.every(isText);

function locationProblem(root, loc) {
  if (!isText(loc?.file)) return 'has a location without a file';
  const path = join(root, loc.file);
  const rel = relative(root, path);
  if (isAbsolute(loc.file) || rel.startsWith('..')) return `points outside the project: ${loc.file}`;
  try {
    if (!lstatSync(path).isFile()) return `points to something that is not a file: ${loc.file}`;
    if (relative(realpathSync(root), realpathSync(path)).startsWith('..')) return `points outside the project: ${loc.file}`;
  } catch {
    return `points to a file that does not exist: ${loc.file}`;
  }
  if (loc.line === undefined || loc.line === null) return null;
  const total = readFileSync(path, 'utf8').split('\n').length;
  if (!Number.isInteger(loc.line) || loc.line < 1 || loc.line > total) return `points to line ${loc.line}, but ${loc.file} has ${total} lines`;
  return null;
}

/** Returns a list of problems. Empty means the document can be trusted by the report. */
export function validate(doc, root) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return ['The document must be a JSON object.'];
  if (!isText(doc.project)) errors.push('"project" is missing.');
  if (!isText(doc.summary)) errors.push('"summary" is missing.');
  if (!isText(doc.scope)) errors.push('"scope" is missing.');

  const coverage = Array.isArray(doc.coverage) ? doc.coverage : [];
  for (const id of Object.keys(CHECKPOINTS)) {
    const rows = coverage.filter((c) => c?.checkpoint === id);
    if (rows.length !== 1) errors.push(`coverage needs exactly one entry for "${id}" (found ${rows.length}).`);
    else if (!COVERAGE.includes(rows[0].status)) errors.push(`coverage "${id}": status must be ${COVERAGE.join(', ')}.`);
    else if (rows[0].status !== 'checked' && !isText(rows[0].notes)) errors.push(`coverage "${id}": say in "notes" why it is ${rows[0].status}.`);
    else if (rows[0].status === 'not_applicable' && ALWAYS_APPLY.includes(id)) errors.push(`coverage "${id}": this checkpoint applies to every project. Use checked, partial or skipped.`);
  }

  if (!Array.isArray(doc.findings)) return [...errors, '"findings" must be a list (it can be empty).'];
  const seen = new Set();
  doc.findings.forEach((f, i) => {
    const tag = `finding ${isText(f?.id) ? f.id : `#${i + 1}`}`;
    if (!f || typeof f !== 'object') { errors.push(`${tag} is not an object.`); return; }
    if (!isText(f.id) || !/^[A-Za-z0-9-]{1,20}$/.test(f.id)) errors.push(`${tag}: "id" must be short, letters, digits and dashes (PS-1).`);
    else if (seen.has(f.id)) errors.push(`${tag}: duplicate id.`);
    seen.add(f.id);
    if (!isText(f.title)) errors.push(`${tag}: "title" is missing.`);
    if (!STATUSES.includes(f.status)) errors.push(`${tag}: status must be ${STATUSES.join(', ')}.`);
    if (!(f.checkpoint in CHECKPOINTS)) errors.push(`${tag}: unknown checkpoint "${f.checkpoint}".`);
    if (!isText(f.verification)) errors.push(`${tag}: "verification" is missing. Say what the head bouncer checked.`);
    if (f.leads !== undefined && !(Array.isArray(f.leads) && f.leads.every(isText))) errors.push(`${tag}: "leads" must be a list of rule names from leads.json.`);
    if (f.status === 'rejected') return;

    if (!SEVERITIES.includes(f.severity)) errors.push(`${tag}: severity must be ${SEVERITIES.join(', ')}.`);
    for (const key of ['in_short', 'problem', 'impact', 'severity_reason']) if (!isText(f[key])) errors.push(`${tag}: "${key}" is missing.`);
    if (!isText(f.attack) && !isTextList(f.attack)) errors.push(`${tag}: "attack" is missing. Give a list of steps.`);
    if (f.terms !== undefined && !(Array.isArray(f.terms) && f.terms.every((t) => isText(t?.term) && isText(t?.meaning)))) errors.push(`${tag}: "terms" must be a list of { "term", "meaning" }.`);
    for (const key of ['example', 'careful']) if (f.fix?.[key] !== undefined && !isText(f.fix[key])) errors.push(`${tag}: "fix.${key}" must be text. Leave it out when there is nothing to say.`);
    const isOther = (id) => id !== f.id && doc.findings.some((o) => o?.id === id && o.status !== 'rejected');
    if (f.worse_with !== undefined && !(Array.isArray(f.worse_with) && f.worse_with.every((w) => isOther(w?.id) && isText(w.how)))) errors.push(`${tag}: "worse_with" must be a list of { "id", "how" }, with ids of other findings in this report.`);
    if (f.fix_first !== undefined && !(Array.isArray(f.fix_first) && f.fix_first.every(isOther))) errors.push(`${tag}: "fix_first" must be a list of ids of other findings in this report.`);
    if (!isTextList(f.fix?.steps)) errors.push(`${tag}: "fix.steps" needs at least one step.`);
    if (!isText(f.fix?.verify)) errors.push(`${tag}: "fix.verify" is missing. Say how to prove it is fixed.`);
    if (!Array.isArray(f.locations) || !f.locations.length) errors.push(`${tag}: needs at least one location.`);
    else for (const loc of f.locations) {
      const problem = locationProblem(root, loc);
      if (problem) errors.push(`${tag} ${problem}.`);
    }
  });
  return errors;
}

const allText = (value) => (value && typeof value === 'object' ? Object.values(value).map(allText).join('\n') : String(value ?? ''));

/** True when the text names this exact path, and not config/.env.local for config/.env. */
function namesPath(text, path) {
  const exact = path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![\\w./-])${exact}(?![\\w/-]|\\.\\w)`).test(text);
}

/** Does this entry of the report talk about this lead? Only the exact line counts, or one note could answer for its neighbours. */
const answers = (f, lead) => (f.leads ?? []).includes(lead.rule) && (
  (f.locations ?? []).some((l) => l.file === lead.file && (!lead.line || l.line === lead.line)) ||
  (!lead.line && namesPath(allText(f), lead.file))); // a file that only exists in git history cannot be a location

/**
 * Every serious lead needs an answer: a finding, or a rejected entry that says
 * why it is harmless. Otherwise the model could forget one without anyone noticing.
 * The entry has to name the rule: a note about something else on the next line is
 * not an answer. Skipping a checkpoint does not answer its leads: the scan already
 * found them. Takes the whole result of the door scan.
 */
export function unansweredLeads(doc, { leads, capped = [], not_scanned: notScanned = [] }) {
  const status = Object.fromEntries(doc.coverage.map((c) => [c.checkpoint, c.status]));
  const open = leads
    .filter(isSerious)
    .filter((l) => !doc.findings.some((f) => answers(f, l)))
    .map((l) => `lead "${l.rule}" at ${l.file}${l.line ? `:${l.line}` : ''} has no answer. Read the code there first. Then add this file${l.line ? ' and line' : ''} to a finding and "${l.rule}" to its "leads", or add a rejected finding with both that says why it is harmless.`);
  const tooMany = capped
    .filter((c) => c.serious_not_shown > 0 && !['partial', 'skipped'].includes(status[c.checkpoint]))
    .map((c) => `the door scan found "${c.rule}" ${c.total} times and lists only ${c.shown}. Set the coverage of "${c.checkpoint}" to "partial" and say so in "notes".`);
  const notHere = Object.keys(CHECKPOINTS)
    .filter((id) => status[id] === 'not_applicable')
    .map((id) => leads.find((l) => l.checkpoint === id && !l.likely_not_production))
    .filter(Boolean)
    .map((l) => `coverage "${l.checkpoint}" is "not_applicable", but the door scan has a lead for it: "${l.rule}" at ${l.file}. Check it and use another status.`);
  // A file that nobody scanned could hide anything, so somebody has to look at it.
  // A name that ends in "/" is a folder that was left out: any file in it will do.
  const isIn = (file, place) => file === place || (place.endsWith('/') && Boolean(file?.startsWith(place)));
  const unseen = ['partial', 'skipped'].includes(status['bag-check']) ? [] : notScanned
    .filter((n) => !n.likely_not_production && !doc.findings.some((f) => (f.locations ?? []).some((l) => isIn(l.file, n.file))))
    .map((n) => `the door scan did not read ${n.file} (${n.reason}). Look at it and add a finding or a rejected finding with ${n.file.endsWith('/') ? 'a file in it' : 'this file'}, or set the coverage of "bag-check" to "partial" and name it in "notes".`);
  return [...open, ...tooMany, ...notHere, ...unseen];
}

/**
 * Takes the result of the door scan too, to say how many serious leads were let go.
 * "ours" is false when this computer did not make that scan: then nobody knows
 * what was looked at, and the project cannot be cleared. It is null when that
 * cannot be known, which is normal in a sandbox: the report says so.
 */
export function decide(doc, { leads = [], ours = true } = {}) {
  const reasons = [];
  const by = (status, severities) => doc.findings.filter((f) => f.status === status && severities.includes(f.severity)).length;
  const say = (n, text) => { if (n) reasons.push(`${n} ${text}`); return n > 0; };

  const blocked = say(by('confirmed', ['critical', 'high']), 'confirmed critical or high');
  const open = [
    say(by('confirmed', ['medium']), 'confirmed medium'),
    say(by('needs_review', ['critical', 'high', 'medium']), 'waiting for a human look'),
    say(doc.coverage.filter((c) => ['partial', 'skipped'].includes(c.status)).length, 'checkpoint(s) not fully checked'),
    ours === false && reasons.push('the door scan was edited or did not run on this computer') > 0,
  ].some(Boolean);

  if (ours === null) reasons.push('not verified: no access to ~/.party-security, so nobody can tell if the door scan was edited');

  const without = doc.coverage.filter((c) => c.status === 'not_applicable').map((c) => CHECKPOINTS[c.checkpoint].name);
  if (without.length) reasons.push(`marked as not applicable: ${without.join(', ')}`);

  // The level of a lead is only a guess of a pattern, so a lower answer is allowed. It is not hidden.
  const answered = leads.filter(isSerious).map((lead) => doc.findings.filter((f) => answers(f, lead))).filter((entries) => entries.length);
  const letGo = answered.filter((entries) => entries.every((f) => f.status === 'rejected'));
  const lowered = answered.filter((entries) => !letGo.includes(entries) && !entries.some((f) => f.status !== 'rejected' && ['critical', 'high'].includes(f.severity)));
  say(letGo.length, 'critical or high lead(s) of the door scan let go as harmless');
  say(lowered.length, 'critical or high lead(s) of the door scan rated medium or low');

  const verdict = blocked ? 'BLOCKED' : open ? 'CONDITIONAL' : 'CLEARED';
  return { verdict, reasons };
}

export const bySeverity = (a, b) =>
  (a.status === 'confirmed' ? 0 : 1) - (b.status === 'confirmed' ? 0 : 1) ||
  SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
  a.id.localeCompare(b.id, 'en', { numeric: true });
