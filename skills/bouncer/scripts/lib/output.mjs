import { lstatSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';

export const REPORT_DIR = '.party-security';

const isLink = (path) => lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink() ?? false;

/**
 * The only way these scripts write a file. The target must be inside a
 * .party-security folder, so a prompt injection that picks the path cannot
 * overwrite anything else. Links are refused, because an audited repo could
 * ship ".party-security" as a link to a folder elsewhere on your machine.
 */
export function safeWrite(path, text) {
  const target = resolve(path);
  const dir = dirname(target);
  if (!dir.split(sep).includes(REPORT_DIR)) throw new Error(`Refusing to write outside a ${REPORT_DIR} folder: ${target}`);
  for (let folder = dir; ; folder = dirname(folder)) {
    if (isLink(folder)) throw new Error(`Refusing to write through a symlink: ${folder}`);
    if (basename(folder) === REPORT_DIR) break;
  }
  mkdirSync(dir, { recursive: true });
  if (basename(dir) === REPORT_DIR && basename(target) !== '.gitignore') ignoreReports(dirname(dir));
  rmSync(target, { force: true });
  writeFileSync(target, text, { flag: 'wx' });
}

/** Reports describe open holes, so the folder ignores itself in git. */
export function ignoreReports(root) {
  safeWrite(join(root, REPORT_DIR, '.gitignore'), '# Security reports: keep out of git.\n*\n');
}
