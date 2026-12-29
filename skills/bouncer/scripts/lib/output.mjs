import { existsSync, lstatSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

export const REPORT_DIR = '.party-security';

/**
 * Write a file without following a symlink. An audited repo could ship
 * ".party-security/report.html" as a link to a file elsewhere on your machine.
 */
export function safeWrite(path, text) {
  const target = resolve(path);
  const dir = dirname(target);
  if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) throw new Error(`Refusing to write through a symlink: ${dir}`);
  mkdirSync(dir, { recursive: true });
  // Reports describe open holes, so the folder ignores itself in git.
  if (basename(dir) === REPORT_DIR && basename(target) !== '.gitignore') {
    safeWrite(join(dir, '.gitignore'), '# Security reports: keep out of git.\n*\n');
  }
  rmSync(target, { force: true });
  writeFileSync(target, text, { flag: 'wx' });
}
