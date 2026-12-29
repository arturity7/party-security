# The rope: stop a push when the verdict is BLOCKED

By default Party Security only gives an opinion. If you want it to really stop you, add the gate to a Git hook. The gate does not use AI. It reads the last verdict and answers yes or no.

## 1. Copy the scripts into your project

The plugin folder changes with every update, so keep a copy:

```bash
git clone --depth 1 https://github.com/arturity7/party-security.git /tmp/party-security
mkdir -p tools/party-security
cp -r /tmp/party-security/skills/bouncer/scripts/. tools/party-security/
```

## 2. Add the hook

Create `.git/hooks/pre-push`:

```sh
#!/bin/sh
exec node tools/party-security/gate.mjs
```

On macOS and Linux, also run `chmod +x .git/hooks/pre-push`.

## What it does

| Situation | Result |
| --- | --- |
| `CLEARED` | Push goes through |
| `CONDITIONAL` | Push goes through. With `--strict` it stops |
| `BLOCKED` | Push stops |
| No review, or the code changed since the review | Push stops |
| The review included uncommitted changes | Push stops. Commit and review again |
| The review used `--diff` | Push stops, because older problems were not looked at. With `--allow-diff` the verdict counts |

`git push --no-verify` skips every hook. The gate is there to remind you, not to lock you out.

## In CI

The full review needs Claude. The door scan does not, so it can run in any pipeline:

```yaml
- run: node tools/party-security/door-scan.mjs . --fail-on critical
```

It works with patterns only, so it knows much less than a full review. `--fail-on high` is stricter and will sometimes stop harmless code.
