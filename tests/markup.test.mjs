// The door scan leaves out innerHTML that is escaped. Leaving out too much hides a real hole.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assignments, escapers } from '../skills/bouncer/scripts/lib/markup.mjs';
import { scan } from '../skills/bouncer/scripts/lib/scan.mjs';
import { project } from './helpers.mjs';

const ESC = 'const esc = (s) => String(s ?? "").replace(/[&<>"\']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", \'"\': "&quot;", "\'": "&#39;" }[c]));\n';
const leads = (t, files, rule = 'raw-html') => scan(project(t, files)).leads.filter((l) => l.rule === rule);
/** One file per piece of code, so one scan checks them all. */
const check = (t, codes) => {
  const found = leads(t, Object.fromEntries(codes.map((code, i) => [`f${i}.js`, `${ESC}el.innerHTML = ${code}`])));
  return codes.map((code, i) => [code, found.find((l) => l.file === `f${i}.js`)?.hint ?? null]);
};

test('innerHTML with fixed or escaped text is not a lead', (t) => {
  const codes = [
    '"";', "'<p>Loading</p>';", '`<p>Loading</p>`', '`<p>${esc(name)}</p>`;', '`<a title="${esc(name)}">x</a>`;', '`<a href="/u/${esc(id)}">x</a>`;', "'<b>' + esc(name) + '</b>';",
    '`<p>${esc(a || "?")}${ok ? "<b>yes</b>" : ""}</p>`;', '`<input ${on ? "checked" : ""}>`;', 'list.length ? list.map((x) => `<li>${esc(x)}</li>`).join("") : "<p>None</p>";',
    'list.filter((x) => x.ok).map((x) => { const y = 1; return `<li>${esc(x.name)}</li>`; }).join("");', 'names.map(esc).join(", ");', '`<p>${list.length} of ${Number(total)}</p>`;', 'DOMPurify.sanitize(html);',
    '`<p>${esc(`${a} and ${b}`)}</p>`;', '`<p>${\n  esc(a)\n}</p>`\nnext(a)', 'on\n  ? `<p>${esc(a)}</p>`\n  : "";', '(x && `<p>${esc(x)}</p>`) || "";', '["<b>", esc(a), "</b>"].join("");',
  ];
  for (const [code, hint] of check(t, codes)) assert.equal(hint, null, code);
});

test('innerHTML stays a lead when a value gets in as it is', (t) => {
  const open = {
    'name;': 'name', '`<p>${name}</p>`;': 'name', '`<p>${esc(a)}${b.html}</p>`;': 'b.html', "'<b>' + name;": 'name', '`${ok ? esc(a) : a}`;': 'a', '`${a || esc(b)}`;': 'a', '`${esc(a) + b}`;': 'b',
    'list.map((x) => `<li>${x}</li>`).join("");': 'x', 'list.map((x) => { if (x.a) return `${esc(x.a)}`; return x.b; }).join("");': 'x.b', 'names.join("");': 'names', 'names.map(esc).join(sep);': 'sep', 'names.map(bold).join("");': 'bold',
    'render(esc(a));': 'render(esc(a))', '`${escape(a)}`;': 'escape(a)', 'await load();': 'await load()', 'marked.parse(text);': 'marked.parse(text)', '`<p>${`<b>${name}</b>`}</p>`;': 'name', 'esc(a), b;': null, '`<p>${/* esc(a) */ a}</p>`;': '/* esc(a) */ a',
    'on\n  ? esc(a)\n  : a;': 'a', '"<b>"\n  + name;': 'name', 'x.esc.y;': 'x.esc.y', 'esc(a).html;': 'esc(a).html', 'esc(a)(b);': 'esc(a)(b)',
  };
  for (const [code, hint] of check(t, Object.keys(open))) {
    if (open[code] === null) continue; // the browser runs only the first part of this one
    assert.ok(hint?.startsWith(`Goes into the page without escaping: ${open[code]}`), `${code} -> ${hint}`);
  }
});

test('escaping does not help everywhere', (t) => {
  const places = ['`<a href="${esc(u)}">x</a>`', "'<a href=\"' + esc(u) + '\">x</a>'", '`<iframe src=\'${esc(u)}\'></iframe>`', '`<b onclick="go(\'${esc(u)}\')">x</b>`', '`<p class=${esc(u)}>x</p>`', '`<p ${esc(u)}>x</p>`', '`<script>let a = "${esc(u)}"</script>`', '`<p style="${esc(u)}">x</p>`', '`<a href="${ok ? esc(u) : ""}">x</a>`'];
  for (const [code, hint] of check(t, places)) assert.match(hint ?? 'nothing', /esc\(u\) \(escaped, but /, code);
});

test('a name is not enough: the function has to escape', (t) => {
  const page = 'el.innerHTML = `<p>${esc(name)}</p>`;';
  const helper = (code) => leads(t, { 'a.js': `${code}\n${page}` }).length;
  assert.equal(helper(ESC), 0);
  assert.equal(helper('const MAP = { "<": "&lt;", \'"\': "&quot;" };\nfunction esc(s) { return s.replace(/[<>"&]/g, (c) => MAP[c]); }'), 0);
  assert.equal(helper(`${ESC}function other() { const esc = (s) => s; }`), 1, 'two meanings');
  for (const fake of ['', 'const esc = (s) => s;', 'const esc = (s) => s.trim(); // .replace( &lt; &quot;', 'const esc = (s) => { /* .replace( &lt; &quot; */ return s; };', 'const esc = (s) => s.replace(/</g, "&lt;");', 'const esc = (s) => s;\nconst other = (s) => s.replace(/</g, "&lt;").replace(/"/g, "&quot;");']) {
    assert.equal(helper(fake), 1, fake);
  }
  assert.equal(leads(t, { 'util.js': `export ${ESC}`, 'a.js': `import { esc } from './util.js';\n${page}` }).length, 0, 'from another file');
  assert.equal(leads(t, { 'util.js': `export ${ESC}`, 'a.js': `const esc = (s) => s;\n${page}` }).length, 1, 'same name, other function');
});

test('says which function it trusted', (t) => {
  const files = { 'a.js': `\n${ESC}a.innerHTML = esc(x);\nb.innerHTML = \`\${esc(x)}\${y}\`;\nc.innerHTML = "";` };
  const [trusted, ...rest] = leads(t, files, 'html-escaping');
  assert.deepEqual([trusted.file, trusted.line, trusted.severity, rest.length], ['a.js', 2, 'low', 0]);
  assert.match(trusted.hint, /^2 place\(s\).*rely on esc\(\)/);
  assert.deepEqual(leads(t, files).map((l) => l.line), [4]);
});

test('other ways to write HTML, and code that cannot be read, stay a lead', (t) => {
  for (const code of ['document.write(esc(a))', '<div dangerouslySetInnerHTML={{ __html: a }} />', 'a.innerHTML = esc(b); document.write(c)', 'a.innerHTML = `<p>${esc(b)}', 'a.innerHTML = "open', 'a.innerHTML = esc(b); c.innerHTML = `open']) {
    assert.equal(leads(t, { 'a.jsx': `${ESC}${code}` }).length, 1, code);
  }
  assert.equal(leads(t, { 'a.html': `<script>\n${ESC}x.innerHTML = name;\ny.innerHTML = esc(name);\n</script>` }).length, 1);
});

test('reading the code stays fast on a hostile text', () => {
  const fill = (unit, n = 400_000) => unit.repeat(Math.floor(n / unit.length));
  const texts = [
    fill('a.innerHTML=`'), fill('a.innerHTML=('), `${ESC}a.innerHTML = \`${fill('${esc(a)}')}\``, `a.innerHTML = ${fill('a+')}a`, `a.innerHTML = ${fill('a?')}`, `a.innerHTML = ${fill('`${')}`,
    fill('const a=(x)=>x.replace(&lt;'), fill('a.innerHTML=a.map(b=>\n'), `a.innerHTML = ${fill('a.b')}`, `a.innerHTML = a${fill(' ')}`, fill('a.innerHTML=a\n'), `${ESC}a.innerHTML = ${fill('esc(a)+')}""`,
  ];
  const start = Date.now();
  for (const text of texts) {
    const names = escapers(text);
    assignments(text, (name) => names.has(name));
  }
  assert.ok(Date.now() - start < 10_000, `took ${Date.now() - start} ms`);
});
