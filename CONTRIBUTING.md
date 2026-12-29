# Contributing

Every contribution counts: a false alarm you hit, a hole we missed, a clearer sentence, a translation of an idea into a check. You do not need to be a security expert.

## Good first contributions

- **Report a false alarm.** A bouncer who stops everyone is useless. These reports help the most.
- **Report something we missed**, with a small made-up example.
- **Add a framework trap** to a checklist in `skills/bouncer/references/`.
- **Add a pattern** to `skills/bouncer/scripts/lib/scan.mjs`.

## How it is built

| Path | What it is |
| --- | --- |
| `skills/bouncer/SKILL.md` | The process: scan, team, second opinion, report |
| `skills/bouncer/references/` | House rules, one checklist per checkpoint, the findings format |
| `agents/` | Six checkpoint agents and the head bouncer |
| `skills/bouncer/scripts/` | Door scan, perimeter check, report, gate |
| `examples/leaky-lounge/` | Demo app with holes left in on purpose |
| `tests/` | Tests for the scripts and for the consistency of the skill |

## Rules of the house

1. **The bouncer never changes the reviewed project.** Agents keep `Read, Grep, Glob` and nothing else.
2. **No dependencies.** The scripts use only Node.js itself. A security tool should not bring strangers to the party.
3. **No network by default.** Anything that goes online needs its own flag.
4. **Common problems first.** If it needs a specialist to understand it, it probably belongs in another tool.
5. **Write your own words.** Do not paste text from sources with another license. Link to them.

## Try your change

```bash
node --test
claude plugin validate .
claude --plugin-dir /path/to/party-security   # from a copy of examples/leaky-lounge
```

A new pattern needs two tests: one that finds the problem, and one that stays quiet on safe code. Build fake keys at runtime, as in `tests/helpers.mjs`, so that GitHub does not take them for real ones.

After a release that changes the scripts, put its commit and version in `docs/gate.md`, in a commit of its own.

Commits follow [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`, `docs:`, `test:`.
