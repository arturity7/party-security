# The rope: stop a push when the verdict is BLOCKED

By default Party Security only gives an opinion. If you want it to really stop you, add the gate to a Git hook. The gate does not use AI. It reads the last verdict and answers yes or no.

## 1. Copy the scripts into your project

The plugin folder changes with every update, so keep a copy. These scripts will run on every push, so take one exact version and not whatever is on `main` today:

```bash
dir=$(mktemp -d) &&
git clone -q https://github.com/arturity7/party-security.git "$dir" &&
git -C "$dir" checkout -q 45916165f9b8d07ba8cd77201d435eeadeeb817b &&
mkdir -p tools/party-security &&
cp -r "$dir/skills/bouncer/scripts/." tools/party-security/
```

That commit is version 0.2.1. Commit the copy to your project too. When you update it later, `git diff` shows what changed before it runs.

## 2. Add the hook

Create `.git/hooks/pre-push`:

```sh
#!/bin/sh
exec node tools/party-security/gate.mjs --pre-push
```

On macOS and Linux, also run `chmod +x .git/hooks/pre-push`.

## What it does

| Situation | Result |
| --- | --- |
| `CLEARED` | Push goes through |
| `CONDITIONAL` | Push goes through. With `--strict` it stops |
| `BLOCKED` | Push stops |
| A finding that may be critical or high still needs a human look | Push stops |
| The review came with the project, was made on another computer or was edited | Push stops |
| No review, or the push has a commit that was not reviewed, on any branch | Push stops |
| The review included uncommitted changes, or the code changed while it ran | Push stops. Commit and review again |
| There is a submodule | Its files are not scanned, so look at it in the review or the verdict is `CONDITIONAL` at best. A deploy stops when files in it changed |
| The review used `--diff` | Push stops, because older problems were not looked at. With `--allow-diff` the verdict counts |

`git push --no-verify` skips every hook. The gate is there to remind you, not to lock you out. A program that runs as you can still fool it.

The scripts know your own scans and reviews by fingerprints in `~/.party-security`. Those files hold a hash and nothing about your code. A `.party-security/` folder that came with a project is never trusted.

## When a finding needs a human look

Read the finding in the report. Then open `.party-security/findings.json`, change its `status` to `confirmed` or `rejected`, write in `verification` what you checked, and run this from your project:

```bash
node tools/party-security/report.mjs .
```

## In a deploy script

Call it without `--pre-push`. It then looks at the current folder: the commit must be the reviewed one, and there must be no uncommitted changes.

```bash
node tools/party-security/gate.mjs && ./deploy.sh
```

## In CI

The full review needs Claude. The door scan does not, so it can run in any pipeline:

```yaml
- run: node tools/party-security/door-scan.mjs . --fail-on critical
```

It works with patterns only, so it knows much less than a full review. `--fail-on high` is stricter and will sometimes stop harmless code.
