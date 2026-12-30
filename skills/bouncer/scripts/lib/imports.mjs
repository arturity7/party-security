// Which project files does a source file load? Good enough to notice that the app
// uses something in examples/. It gives possible paths; the caller knows which exist.

import { posix } from 'node:path';

const { dirname, join, normalize } = posix;

const JS = /(?:\bfrom|\bimport|\brequire\(|\bimport\()\s{0,5}["'`]([^"'`\n]{1,300})["'`]/g;
const PY_FROM = /^[ \t]{0,100}from[ \t]{1,10}(\.{0,10})([\w.]{0,200})[ \t]{1,10}import[ \t]{1,10}(\([^)]{0,2000}|[^\n]{1,500})/gm;
const PY_IMPORT = /^[ \t]{0,100}import[ \t]{1,10}(\w[\w., \t]{0,500})/gm;
const PY_CALL = /\bimport_module\(\s{0,5}["']([\w.]{1,200})["']/g;
const RUBY = /\b(?:require|require_relative|load)\b[ \t(]{1,5}["']([^"'\n]{1,300})["']/g;
const PHP = /\b(?:include|require)(?:_once)?\b[^"'\n;]{0,80}["']([^"'\n]{1,300})["']/g;
const GO = /^[ \t]{0,20}(?:import[ \t]{1,5})?(?:[\w.]{1,50}[ \t]{1,5})?"([\w.~/-]{1,300})"/gm;

const all = (text, re) => [...text.matchAll(re)].map((m) => m[1]);
/** Next to the file, or counted from the top of the project. */
const both = (file, path) => [join(dirname(file), path), normalize(path.replace(/^\/+/, ''))];
const dotted = (name) => name.replace(/\./g, '/');

function python(file, text) {
  const found = [...all(text, PY_IMPORT).flatMap((list) => list.split(',').map((part) => part.trim().split(/\s/)[0])), ...all(text, PY_CALL)].flatMap((name) => both(file, dotted(name)));
  for (const [, dots, name, list] of text.matchAll(PY_FROM)) {
    const folder = dots ? [join(dirname(file), '../'.repeat(dots.length - 1), dotted(name))] : both(file, dotted(name));
    const names = list.replace(/#[^\n]*/g, '').split(/[(),]/).map((part) => part.trim().split(/\s/)[0]).filter((part) => /^\w+$/.test(part));
    found.push(...folder, ...folder.flatMap((path) => names.map((part) => join(path, part))));
  }
  return found;
}

/** A Go import names a folder, with the name of the module in front. A path that ends in "/" stands for the files in it. */
const go = (text) => all(text, GO).flatMap((path) => path.split('/').slice(-10).map((_, i, parts) => `${parts.slice(i).join('/')}/`));

export const importedPaths = (file, text) => [...new Set(paths(file, text))];

function paths(file, text) {
  if (/\.py$/i.test(file)) return python(file, text);
  if (/\.go$/i.test(file)) return go(text);
  if (/\.rb$/i.test(file)) return all(text, RUBY).flatMap((path) => both(file, path));
  if (/\.php$/i.test(file)) return all(text, PHP).flatMap((path) => both(file, path.replace(/^\/+/, '')));
  // "@/x" and "~/x" are the usual short names for the top of the project.
  return all(text, JS).map((path) => (path.startsWith('.') ? join(dirname(file), path) : normalize(path.replace(/^[@~]?\//, ''))));
}
