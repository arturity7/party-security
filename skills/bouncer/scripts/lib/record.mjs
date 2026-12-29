// A note in your home folder that says "this machine made this review". A project
// can arrive with a .party-security folder of its own, and a tool that works in
// the project can edit it, but neither writes here.

import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { REPORT_DIR, safeWrite } from './output.mjs';

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const place = (root) => join(process.env.PARTY_SECURITY_HOME || homedir(), REPORT_DIR, 'reviews', `${sha256(realpathSync.native(root))}.txt`);
const fingerprint = (root) => sha256(['leads.json', 'findings.json', 'verdict.json'].map((name) => sha256(readFileSync(join(root, REPORT_DIR, name)))).join());

export const remember = (root) => safeWrite(place(root), fingerprint(root));

export function isRemembered(root) {
  try {
    return readFileSync(place(root), 'utf8') === fingerprint(root);
  } catch {
    return false;
  }
}
