# Your first review, step by step

New to this? Follow these steps. You do not need to know about security.

You need [Claude Code](https://code.claude.com) and [Node.js](https://nodejs.org) 22 or newer.

## 1. Install the bouncer

Only once. Type these in a Claude Code conversation, one at a time:

```
/plugin marketplace add arturity7/party-security
/plugin install party-security@party-security
```

## 2. Open your project

Open the main folder of the project and start a **new** Claude Code conversation there. The bouncer reviews the folder that is open.

## 3. Call the bouncer

Start small:

```
/party-security:bouncer --quick
```

This checks the three places where trouble usually starts: login and access, untrusted input, and leaked keys. It skips the other three checkpoints, so the best verdict it can give is CONDITIONAL.

For all six, run the full review. It takes longer and uses more of your Claude limits. See [Time and cost](../README.md#time-and-cost).

```
/party-security:bouncer
```

## 4. Say yes when Claude Code asks

Claude Code may ask before it runs one of the bouncer's scripts, `door-scan.mjs` or `report.mjs`. They read your project and write the report. If it asks to install something, or to edit a file outside `.party-security/`, say no: a review needs neither.

## 5. Read the report

Open `.party-security/report.html` in your browser. The verdict is at the top:

| Verdict | What to do |
| --- | --- |
| 🔴 **BLOCKED** | Do not publish yet. Fix the critical and high problems first |
| 🟡 **CONDITIONAL** | Nothing serious was confirmed, but something is open. The report says what |
| 🟢 **CLEARED** | This review found nothing serious. That is not a promise that nobody can break in |

**Did it find a real key or password?** Replace it at the provider now. Deleting it from the code is not enough.

## 6. Fix it, one problem at a time

The bouncer does not touch your code. Your own Claude can do that, with the plan it left behind. Commit your work first, so you can always go back. Then ask:

```
Read .party-security/FIX-PLAN.md and fix one finding at a time, most serious first.
Before each fix, tell me in plain words what you will change.
```

## 7. Go back to the door

Commit the fixes and call the bouncer again. A fix can bring a new problem with it: that happened to us when we reviewed this repository.

## Good to know

- **Sharing the report.** It hides the keys and passwords it recognises, but it can miss one. Read it before you send it to somebody.
- **Git.** The `.party-security/` folder keeps itself out of your commits.
- **False alarm?** Please [tell us](https://github.com/arturity7/party-security/issues/new/choose). Leave out real keys and private code.

## Update to a new version

In a terminal:

```bash
claude plugin marketplace update party-security
claude plugin update party-security@party-security
```

Then start a new conversation: one that was already open keeps using the old version. If you use [the gate](gate.md), update its copy of the scripts too, and run a new review.
