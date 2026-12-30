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

/** The outermost folder of this path that the scan leaves out, such as "lib/vendor/", or null. */
function leftOutFolder(path) {
  const folders = path.split('/').slice(0, -1);
  const at = folders.findIndex((name) => SKIP_DIRS.has(name));
  return at < 0 ? null : `${folders.slice(0, at + 1).join('/')}/`;
}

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

// Without git nobody can say if a folder belongs to the project. These names are
// also used for own code; the others only hold what a tool can make again.
const MAYBE_OWN = new Set(['vendor', 'target', 'coverage']);

function walk(root, dir = root, found = { files: [], leftOut: [] }) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = relative(root, join(dir, entry.name)).split(sep).join('/');
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(root, join(dir, entry.name), found);
      else if (MAYBE_OWN.has(entry.name)) found.leftOut.push(`${path}/`);
    } else if (entry.isFile()) {
      found.files.push(path);
    }
  }
  return found;
}

/** Folders that this repository records as a submodule. Git lists only their name, never what is in them. */
const submodules = (root) => (git(root, ['ls-files', '-s', '-z']) ?? '').split('\0').filter((line) => line.startsWith('160000 ')).map((line) => line.slice(line.indexOf('\t') + 1));

/**
 * Project files (tracked + untracked, minus gitignored), which of them git tracks,
 * and the files in folders that the scan leaves out. Without git, "leftOut" has
 * only the names of those folders. "nested" has the folders that are a repository
 * of their own, such as a submodule.
 */
export function listFiles(root) {
  const tracked = git(root, ['ls-files', '-z']);
  if (tracked === null) return { ...walk(root), nested: [], tracked: null };
  const isReal = realFiles(root);
  const all = git(root, ['ls-files', '-z', '-c', '-o', '--exclude-standard']) ?? tracked;
  const modules = new Set(submodules(root));
  const paths = [...new Set(all.split('\0').filter(Boolean).map((path) => (modules.has(path) ? `${path}/` : path)))]; // an untracked repository already ends in "/"
  const files = paths.filter((f) => !leftOutFolder(f) && isReal(f));
  return { files, leftOut: paths.filter(leftOutFolder), nested: paths.filter((f) => f.endsWith('/') && !leftOutFolder(f)), tracked: new Set(tracked.split('\0').filter(Boolean)) };
}

/** Groups the paths that listFiles() left out: folder -> number of files. */
export function byFolder(paths) {
  const count = new Map();
  for (const path of paths) count.set(leftOutFolder(path), (count.get(leftOutFolder(path)) ?? 0) + (path.endsWith('/') ? 0 : 1));
  return count;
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

/**
 * The status of the project says when a submodule is on another commit, but not
 * when its files changed: for that git would start programs named in the settings
 * of the submodule. So each one gets the same careful look as the project.
 */
function submoduleDirty(root, path) {
  const folder = join(root, path);
  try {
    if (!existsSync(folder) || !readdirSync(folder).length) return false; // not downloaded
    const real = realpathSync.native(folder);
    if (relative(join(realpathSync.native(root), path), real) !== '') return null; // a link
    const top = git(folder, ['rev-parse', '--show-toplevel'])?.trim();
    return top && relative(realpathSync.native(top), real) === '' ? snapshot(folder).dirty : null;
  } catch {
    return null;
  }
}

/** dirty: true, false, or null when it is not known. */
export function snapshot(root) {
  const commit = git(root, ['rev-parse', 'HEAD'])?.trim() || null;
  const status = canCompareFiles(root) && !hasHiddenFiles(root) ? git(root, ['status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=dirty']) : null;
  if (status === null || status.trim()) return { commit, dirty: status && true };
  const inside = submodules(root).map((path) => submoduleDirty(root, path));
  return { commit, dirty: inside.includes(true) || (inside.includes(null) ? null : false) };
}
