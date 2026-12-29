import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'vendor', 'venv', '.venv', '__pycache__', '.next', '.nuxt', '.svelte-kit',
  '.party-security', '.turbo', '.cache', 'coverage', 'target', '.terraform', 'Pods',
]);

// Windows looks for "git" in the working folder before PATH, and the reviewed
// project may ship its own git.exe. So git starts next to Node and gets the
// project through -C.
const TRUSTED_DIR = dirname(process.execPath);

// A project that comes as an archive can bring its own .git folder, and settings
// or hooks in there can start programs. These win over the project's settings.
const SAFE_SETTINGS = [
  'core.fsmonitor=false', 'core.hooksPath=/dev/null', 'log.showSignature=false', 'diff.autoRefreshIndex=false', 'core.quotepath=false',
  'core.ignoreStat=false', 'core.checkStat=default', // compare files properly
].flatMap((setting) => ['-c', setting]);
const SAFE_ENV = {
  GIT_OPTIONAL_LOCKS: '0', // do not write to the index
  GIT_ALLOW_PROTOCOL: 'none', GIT_NO_LAZY_FETCH: '1', // do not contact a remote for missing objects
};

/** Run git without a shell. Returns null when git fails or this is not a repository. */
export function git(root, args) {
  try {
    return execFileSync('git', ['-C', resolve(root), ...SAFE_SETTINGS, ...args], {
      cwd: TRUSTED_DIR, env: { ...process.env, ...SAFE_ENV }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024, timeout: 30_000,
    });
  } catch {
    return null;
  }
}

/**
 * Filters cannot be switched off without knowing their names, and git runs them
 * whenever it compares file contents. Listing the settings runs nothing.
 */
function canCompareFiles(root) {
  const settings = ['--local', '--worktree'].map((source) => git(root, ['config', source, '--includes', '--name-only', '--list', '-z']));
  // --worktree fails when there are several worktrees without a config of their own.
  return settings[0] !== null && !settings.join('\0').split('\0').some((key) => /^filter\./i.test(key));
}

const skipped = (path) => path.split('/').some((part) => SKIP_DIRS.has(part));

/** Accepts normal files only. No links, and no file behind a linked folder: that could be anywhere on your machine. */
function realFiles(root) {
  const top = realpathSync(root);
  const folders = new Map(); // folder -> is it really inside the project?
  const inside = (folder) => {
    if (!folders.has(folder)) {
      const place = relative(join(top, folder), realpathSync(join(root, folder)));
      folders.set(folder, place === '');
    }
    return folders.get(folder);
  };
  return (file) => {
    if (isAbsolute(file)) return false;
    try { return lstatSync(join(root, file)).isFile() && inside(dirname(file)); } catch { return false; }
  };
}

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
  const isReal = realFiles(root);
  const all = git(root, ['ls-files', '-z', '-c', '-o', '--exclude-standard']) ?? tracked;
  const files = [...new Set(all.split('\0').filter(Boolean))].filter((f) => !skipped(f) && isReal(f));
  return { files, tracked: new Set(tracked.split('\0').filter(Boolean)) };
}

/** Files changed since a base ref, including uncommitted and untracked ones. */
export function changedFiles(root, base) {
  if (!/^[\w][\w./@{}~^-]*$/.test(base)) throw new Error(`Not a valid git ref: ${base}`);
  const mergeBase = git(root, ['merge-base', base, 'HEAD'])?.trim();
  if (!mergeBase) throw new Error(`Cannot find a common commit with "${base}"`);
  if (!canCompareFiles(root)) throw new Error('This project has git filters in its own .git/config. They can run programs, so --diff is off. Review the full project instead.');
  const diff = git(root, ['diff', '-z', '--name-only', '--relative', '--diff-filter=d', '--no-ext-diff', '--no-textconv', '--ignore-submodules=dirty', mergeBase]) ?? '';
  const untracked = git(root, ['ls-files', '-z', '-o', '--exclude-standard']) ?? '';
  return new Set((diff + untracked).split('\0').filter(Boolean));
}

/** Files that git was told not to compare (assume-unchanged, or skip-worktree while the file is there). */
function hasHiddenFiles(root) {
  const list = git(root, ['ls-files', '-v', '-z']);
  return list === null || list.split('\0').some((line) => /^[a-z]/.test(line) || (line[0] === 'S' && existsSync(join(root, line.slice(2)))));
}

/** dirty: true, false, or null when it is not known. */
export function snapshot(root) {
  const commit = git(root, ['rev-parse', 'HEAD'])?.trim() || null;
  const status = canCompareFiles(root) && !hasHiddenFiles(root) ? git(root, ['status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=dirty']) : null;
  return { commit, dirty: status === null ? null : status.trim() !== '' };
}
