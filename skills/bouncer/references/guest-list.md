# Guest List: who did you let in with you?

OWASP: A03 Software Supply Chain Failures, A08 Software or Data Integrity Failures.

**Method.** Read the manifests, lockfiles, install scripts and CI workflows. You cannot know today's vulnerable versions from memory: only a scanner result (`--online`) makes a known-vulnerability finding. Without it, say in your coverage line that known vulnerabilities were not looked up.

## Dependencies

- No lockfile, or CI that ignores it (`npm install` instead of `npm ci`).
- Versions such as `*`, `latest`, or a git branch.
- Names that look like a typo of a popular package. Packages that are imported but not declared. Internal names that anyone could register on a public registry.
- `preinstall`, `install` and `postinstall` scripts in this project. Read them.
- Frameworks or runtimes that are clearly at end of life. Say "check this", not "vulnerable".
- Scripts from a CDN without `integrity`, or from a domain the project does not control.
- `.npmrc` or `pip.conf` with a token, plain `http`, or an extra registry that allows a mix-up of names.

With scanner results: is the vulnerable code used, and in production or only at build time? Reachable and serious is `high`. Development only is `low`.

## CI/CD

- `pull_request_target` or `workflow_run` that checks out or runs code from a pull request. That gives secrets to strangers: `critical` or `high`.
- `${{ github.event.issue.title }}`, a branch name or a comment inside `run:`. That is a command injection. Pass it through `env:` instead.
- Third-party actions on a tag or branch instead of a full commit SHA.
- `permissions` missing or `write-all`. Secrets available to jobs that do not need them.
- Self-hosted runners on public repositories.
- Secrets printed, stored in artifacts or put in caches.
- `curl … | sh` during build or deploy.

## Agents and AI tools in the project

- `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, skills, hooks or MCP configs that run commands, download code or carry hidden instructions.
- Project settings that approve every tool without asking.
- Hooks, Git or editor tasks that run when the folder opens.

## False alarms

- Libraries that do not commit a lockfile on purpose.
- `pull_request_target` that only labels or comments and never touches the PR's code.
- Official `actions/*` on a major version tag: `low` at most.
