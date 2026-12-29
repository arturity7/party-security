import { execFileSync } from 'node:child_process';
import { lstatSync, readdirSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'vendor', 'venv', '.venv', '__pycache__', '.next', '.nuxt', '.svelte-kit',
  '.party-security', '.turbo', '.cache', 'coverage', 'target', '.terraform', 'Pods',
]);

// Windows looks for "git" in the working folder before PATH, and the reviewed
// project may ship its own git.exe. So git starts next to Node and gets the
// project through -C.
const TRUSTED_DIR = dirname(process.execPath);

/** Run git without a shell. Returns null when git fails or this is not a repository. */
export function git(root, args) {
  try {
    // fsmonitor can be set in a repo's config to run a program, so turn it off.
    return execFileSync('git', ['-C', root, '-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false', ...args], {
      cwd: TRUSTED_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024, timeout: 30_000,
    });
  } catch {
    return null;
  }
}

const skipped = (path) => path.split('/').some((part) => SKIP_DIRS.has(part));
const isRealFile = (path) => {
  try { return lstatSync(path).isFile(); } catch { return false; } // lstat: never follow symlinks
};

function walk(root, dir = root, found = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(root, join(dir, entry.name), found);
    } else if (entry.isFile()) {
      found.push(relative(root, join(dir, entry.name)).split(sep).join('/'));
    }
  }
  return found;
}

/** Project files (tracked + untracked, minus gitignored), and which of them git tracks. */
export function listFiles(root) {
  const tracked = git(root, ['ls-files', '-z']);
  if (tracked === null) return { files: walk(root), tracked: null };
  const all = git(root, ['ls-files', '-z', '-c', '-o', '--exclude-standard']) ?? tracked;
  const files = [...new Set(all.split('\0').filter(Boolean))].filter((f) => !skipped(f) && isRealFile(join(root, f)));
  return { files, tracked: new Set(tracked.split('\0').filter(Boolean)) };
}

/** Files changed since a base ref, including uncommitted and untracked ones. */
export function changedFiles(root, base) {
  if (!/^[\w][\w./@{}~^-]*$/.test(base)) throw new Error(`Not a valid git ref: ${base}`);
  const mergeBase = git(root, ['merge-base', base, 'HEAD'])?.trim();
  if (!mergeBase) throw new Error(`Cannot find a common commit with "${base}"`);
  const diff = git(root, ['diff', '-z', '--name-only', '--relative', '--diff-filter=d', mergeBase]) ?? '';
  const untracked = git(root, ['ls-files', '-z', '-o', '--exclude-standard']) ?? '';
  return new Set((diff + untracked).split('\0').filter(Boolean));
}

export function snapshot(root) {
  const commit = git(root, ['rev-parse', 'HEAD'])?.trim() || null;
  const status = git(root, ['status', '--porcelain']);
  return { commit, dirty: status === null ? null : status.trim() !== '' };
}
