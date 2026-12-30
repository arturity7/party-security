// Notes in your home folder that say "this machine made this scan" and "this
// machine made this review". A project can arrive with a .party-security folder
// of its own, and a tool that works in the project can edit it, but neither
// writes here.

import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, rmSync } from 'node:fs';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { REPORT_DIR, safeWrite } from './output.mjs';

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
// The home folder of your account, and not $HOME: a project can bring settings that
// change environment variables, and move the notes to a place where it can write.
const place = (kind, name) => join(userInfo().homedir, REPORT_DIR, kind, `${name}.txt`);
const nameOf = (root) => sha256(realpathSync.native(root));
const fingerprint = (root) => sha256(['leads.json', 'findings.json', 'verdict.json'].map((name) => sha256(readFileSync(join(root, REPORT_DIR, name)))).join());

export const remember = (root) => safeWrite(place('reviews', nameOf(root)), fingerprint(root));

export function isRemembered(root) {
  try {
    return readFileSync(place('reviews', nameOf(root)), 'utf8') === fingerprint(root);
  } catch {
    return false;
  }
}

/** Door scan: remember the exact text of leads.json. */
export const rememberScan = (root, text) => safeWrite(place('scans', nameOf(root)), sha256(text));

/**
 * Did a door scan on this computer write this text? true, false, or null when
 * that cannot be known, because a sandbox keeps us out of the home folder.
 */
export function knowsScan(root, text) {
  try {
    if (readFileSync(place('scans', nameOf(root)), 'utf8') === sha256(text)) return true;
  } catch { /* no note */ }
  try {
    const probe = place('scans', 'probe');
    safeWrite(probe, '');
    rmSync(probe);
    return false;
  } catch {
    return null;
  }
}
