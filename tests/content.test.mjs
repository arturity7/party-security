import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { CHECKPOINTS, validate } from '../skills/bouncer/scripts/lib/findings.mjs';
import { project } from './helpers.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (path) => readFileSync(join(root, path), 'utf8');

test('every agent can only read', () => {
  const agents = readdirSync(join(root, 'agents'));
  assert.equal(agents.length, 7);
  for (const file of agents) assert.match(read(`agents/${file}`), /^tools: Read, Grep, Glob$/m, file);
});

test('the skill points to files that exist', () => {
  const skill = read('skills/bouncer/SKILL.md');
  const paths = [...skill.matchAll(/\$\{CLAUDE_SKILL_DIR\}\/([\w./-]+\w)/g)].map((m) => m[1]);
  assert.ok(paths.length >= 5);
  for (const path of paths) assert.ok(existsSync(join(root, 'skills/bouncer', path)), path);
  const playbook = [...skill.matchAll(/\.party-security\/playbook\/([\w-]+\.md)/g)].map((m) => m[1]);
  for (const id of Object.keys(CHECKPOINTS)) assert.ok(playbook.includes(`${id}.md`), id);
  for (const name of playbook) assert.ok(existsSync(join(root, 'skills/bouncer/references', name)), name);
});

test('the skill pre-approves exact commands, not any argument', () => {
  const skill = read('skills/bouncer/SKILL.md');
  const commands = [...skill.match(/^allowed-tools: (.*)$/m)[1].matchAll(/(?:Bash|PowerShell)\(([^)]*)\)/g)].map((m) => m[1]);
  assert.equal(commands.length, 6);
  for (const command of commands) assert.match(command, /(?:door-scan\.mjs" \. --prepare(?: --diff \*)?|report\.mjs" \.)$/);
  for (const [, block] of skill.matchAll(/```\n(node [^\n]*)\n```/g)) assert.ok(commands.includes(block), `not pre-approved: ${block}`);
});

test('the gate guide copies one exact version', () => {
  const guide = read('docs/gate.md');
  assert.match(guide, /git clone [^\n]*\ngit -C "\$dir" checkout -q [0-9a-f]{40} &&\n/);
  assert.match(guide, /That commit is version \d+\.\d+\.\d+\./);
});

test('links between the guides lead somewhere', () => {
  for (const [file, folder] of [['README.md', ''], ['docs/first-review.md', 'docs'], ['docs/gate.md', 'docs']]) {
    for (const [, path, anchor] of read(file).matchAll(/\]\((?!https?:|#)([^)#\s]+)(?:#([\w-]+))?\)/g)) {
      assert.ok(existsSync(join(root, folder, path)), `${file}: ${path}`);
      if (anchor) assert.ok([...read(join(folder, path)).matchAll(/^#+ (.+)$/gm)].some(([, title]) => title.toLowerCase().replace(/[^\w\s-]/g, '').replace(/\s/g, '-') === anchor), `${file}: #${anchor}`);
    }
  }
});

test('the documented findings example is valid', (t) => {
  const example = JSON.parse(read('skills/bouncer/references/findings-format.md').match(/```json\n([\s\S]*?)\n```/)[1]);
  const dir = project(t, { 'src/routes/invoices.js': '\n'.repeat(30) });
  assert.deepEqual(validate(example, dir), []);
});

test('plugin and marketplace agree', () => {
  const plugin = JSON.parse(read('.claude-plugin/plugin.json'));
  const market = JSON.parse(read('.claude-plugin/marketplace.json'));
  assert.equal(market.plugins[0].name, plugin.name);
});
