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
  assert.ok(paths.length >= 10);
  for (const path of paths) assert.ok(existsSync(join(root, 'skills/bouncer', path)), path);
  for (const id of Object.keys(CHECKPOINTS)) assert.ok(paths.includes(`references/${id}.md`), id);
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
