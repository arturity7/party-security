<p align="center">
  <img src="docs/assets/banner.png" alt="Party Security. A bouncer for your codebase." width="100%">
</p>

<p align="center">
  <a href="https://github.com/arturity7/party-security/actions/workflows/ci.yml"><img src="https://github.com/arturity7/party-security/actions/workflows/ci.yml/badge.svg" alt="Test status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ffd21f?labelColor=15181b" alt="MIT license"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-ffd21f?labelColor=15181b" alt="Contributions welcome"></a>
</p>

You built an app. Before you open the doors, let someone check who can walk in.

**Party Security** is a free, open source plugin for [Claude Code](https://code.claude.com). A team of read-only agents goes through your project, looks for the common mistakes that let attackers in, and gives a verdict: **BLOCKED**, **CONDITIONAL** or **CLEARED**.

It never changes your code. You get a report to read and a fix plan that you can hand to your own Claude.

## Install

Inside Claude Code:

```
/plugin marketplace add arturity7/party-security
/plugin install party-security@party-security
```

Then open your project and call the bouncer:

```
/party-security:bouncer
```

You can also just ask: *"Is this project safe to ship?"*

**First time?** [Your first review, step by step](docs/first-review.md) goes from installing to fixing what it finds. It also shows how to update.

The full review starts a team of agents and takes a few minutes. Near the end, Claude Code may ask you to approve one command, `report.mjs`. That is the script that decides the verdict and writes the report.

You need Claude Code and [Node.js](https://nodejs.org) 22 or newer.

<details>
<summary>Install by hand, without the plugin</summary>

```bash
git clone https://github.com/arturity7/party-security.git
mkdir -p ~/.claude/skills ~/.claude/agents
cp -r party-security/skills/bouncer ~/.claude/skills/
cp party-security/agents/*.md ~/.claude/agents/
```

The command is then `/bouncer`. Use `.claude/` inside a project instead of `~/.claude/` to install it only there.

</details>

## What you get

<p align="center">
  <img src="docs/assets/report.png" alt="Report for the demo app, with the verdict BLOCKED in large letters, a short summary and a list of all problems with their level." width="760">
</p>

You do not need to know about security to read it. Each problem starts with a short version in plain words. Then it shows the code, the attack step by step and the fix. When one problem makes another one worse, it says so and tells you which to fix first:

<p align="center">
  <img src="docs/assets/finding.png" alt="One problem from the demo report: a short version in plain words, the code, how it gets abused in three steps, what it costs, why it is critical, a word explained, the fix with an example, and how to prove it." width="760">
</p>

Everything goes into a `.party-security/` folder that keeps itself out of Git:

| File | For |
| --- | --- |
| `report.html` | You. Every problem in plain words: a short version, how it gets abused step by step, what it costs you, why it has this level, and how to fix it |
| `FIX-PLAN.md` | Your Claude. The code, the steps, what a fix could break, and how to prove that it works |
| `report.md` | Issues, wikis and pull requests |
| `findings.json`, `verdict.json` | Scripts |

When you are ready, tell Claude *"fix it, follow FIX-PLAN.md"*. Then commit and call the bouncer again.

## The team

| Checkpoint | Looks for |
| --- | --- |
| **ID Check** | Default admin logins, admin pages without a check, reading other people's data, weak sessions, missing Supabase RLS |
| **Pat-Down** | SQL injection, XSS, command injection, unsafe uploads, path traversal, SSRF |
| **Bag Check** | Keys in code or Git history, secrets sent to the browser, weak password hashing, leaked personal data |
| **Perimeter** | Open CORS, cookies, headers, debug mode, DNS and email spoofing, containers, cloud rules |
| **Guest List** | Dependencies, install scripts, GitHub Actions, AI tool configs |
| **Floor Patrol** | Prices set by the client, race conditions, missing rate limits, errors that let people in, prompt injection |
| **Head Bouncer** | Tries to prove every serious finding **wrong** before it can block you |

The checklists follow the [OWASP Top 10:2025](https://owasp.org/Top10/2025/).

## How it works

```mermaid
flowchart LR
    A[Door scan<br>offline patterns] --> B[Six agents<br>read the code]
    B --> C[Head bouncer<br>tries to disprove]
    C --> D[Script checks files and lines,<br>decides the verdict]
    D --> E[Report and<br>fix plan]
```

The AI does not choose the verdict. A small script does, with fixed rules:

| Verdict | When |
| --- | --- |
| 🔴 **BLOCKED** | At least one confirmed critical or high problem |
| 🟡 **CONDITIONAL** | A confirmed medium problem, something a person must check, or an area that was not fully checked |
| 🟢 **CLEARED** | Every checkpoint that applies was checked and nothing serious was found |

Dependencies are only looked up with `--online`. Without it, a project that has dependencies gets CONDITIONAL at best, because that part was not checked.

The same script refuses findings that point to a file or line that does not exist, refuses a report that forgets a serious lead from the door scan, and masks any key it recognises.

## Options

| Command | What it does |
| --- | --- |
| `/party-security:bouncer` | Full review |
| `/party-security:bouncer --quick` | ID Check, Pat-Down and Bag Check only, without agents. Cheaper, and CONDITIONAL at best |
| `/party-security:bouncer --diff main` | Only what changed since `main` |
| `/party-security:bouncer --online` | Also looks up known vulnerabilities in your dependencies |
| `/party-security:bouncer --domain example.com` | Also checks DNS, HTTPS and headers of **your own** domain |

**Want it to really stop a push?** See [the rope](docs/gate.md), an optional Git hook.

**Want to see it in action first?** Try it on [Leaky Lounge](examples/), a demo app full of holes.

### Time and cost

We ran the full review twice on the demo app (15 small files) with Claude Opus 5.5. It took 4 and 8 minutes, and used about US$2.60 and US$3.10 at API prices. A larger project costs more. If you have a Claude subscription, it counts towards your usage limits instead. `--quick` and `--diff` use less.

## What it does with your code

- The checkpoint agents have three tools: read, search and list files. They cannot edit, run commands or go online.
- The main session runs the bundled scripts and writes only to the `.party-security/` folder of the project. That part is an instruction to Claude, not a technical lock, so keep your normal permission settings on.
- It does not install, build or run your project.
- Two small files per project go to `~/.party-security/`. They hold hashes that let the report and the optional [gate](docs/gate.md) recognise your own scans and reviews, and nothing about your code.
- The scripts have no dependencies and send no data. `--online` and `--domain` are the exceptions, and you have to ask for them.
- Claude reads your code the same way it does in any Claude Code session.

Reviewing a project you do not trust? Do it in a container. Opening any unknown folder with a coding agent has risks of its own.

## What a bouncer cannot do

It stops the common trouble. It will miss things, it can be wrong, and two reviews of the same project can differ. CLEARED means that this review found nothing serious. It does not mean that nobody can break in.

If you handle payments, health data or many users, also hire a professional for a penetration test.

Need more depth? Look at [Cloudflare's security-audit skill](https://github.com/cloudflare/security-audit-skill), [Trail of Bits' skills](https://github.com/trailofbits/skills), and scanners such as [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://github.com/aquasecurity/trivy), [OSV-Scanner](https://github.com/google/osv-scanner), [Opengrep](https://github.com/opengrep/opengrep) and [zizmor](https://github.com/zizmorcore/zizmor).

## Open source: join the crew

This project is open source and every contribution is welcome. Found a false alarm? Did somebody get past the bouncer? Know a trap in your favourite framework? [Open an issue](https://github.com/arturity7/party-security/issues/new/choose) or read [CONTRIBUTING.md](CONTRIBUTING.md). You do not need to be a security expert.

If it caught something for you, a ⭐ helps other people find it.

## Credits

Created by [arturity7](https://github.com/arturity7). Co-authored with [Claude](https://claude.com/claude-code).

The text and code here are our own. These projects shaped the design:

- [Cloudflare security-audit](https://github.com/cloudflare/security-audit-skill) for checking findings with a second, independent agent
- [Anthropic claude-code-security-review](https://github.com/anthropics/claude-code-security-review) for filtering false alarms
- [Sentry skills](https://github.com/getsentry/skills) and [Trail of Bits skills](https://github.com/trailofbits/skills) for splitting knowledge into small references
- [OWASP](https://owasp.org) for the Top 10 and the Cheat Sheets

Independent project. Not affiliated with or endorsed by Anthropic.

## License

[MIT](LICENSE)
