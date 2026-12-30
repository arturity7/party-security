# findings.json

`scripts/report.mjs` rejects the file if a field is missing, or if a cited file or line does not exist.

```json
{
  "run_id": "3f0c6a52-7f0e-4f53-9f0b-2d8f5a1c9e77",
  "project": "leaky-lounge",
  "scope": "full project",
  "summary": "Two or three plain sentences: what this project is and what state its security is in.",
  "coverage": [
    { "checkpoint": "id-check", "status": "checked", "notes": "14 routes and 3 server actions" },
    { "checkpoint": "pat-down", "status": "checked", "notes": "" },
    { "checkpoint": "bag-check", "status": "checked", "notes": "" },
    { "checkpoint": "perimeter", "status": "checked", "notes": "Host and CDN settings are not in the repository" },
    { "checkpoint": "guest-list", "status": "partial", "notes": "Known vulnerabilities were not looked up (run with --online)" },
    { "checkpoint": "floor-patrol", "status": "checked", "notes": "" }
  ],
  "findings": [
    {
      "id": "PS-1",
      "title": "Any user can read any invoice",
      "status": "confirmed",
      "severity": "high",
      "checkpoint": "id-check",
      "leads": [],
      "owasp": "A01:2025 Broken Access Control",
      "cwe": "CWE-639",
      "locations": [{ "file": "src/routes/invoices.js", "line": 22 }],
      "evidence": "const invoice = await db.invoice.findById(req.params.id)",
      "in_short": "Every customer can open the invoices of all other customers by changing a number in the address. It is like a coat check that hands over any coat if you say a number.",
      "problem": "Line 22 takes the ID from the address and loads that invoice. `requireLogin` makes sure that somebody is logged in, but nothing compares `invoice.ownerId` with `req.user.id`. So the app knows who is asking and never asks if the invoice is theirs.",
      "attack": [
        "Create a normal account and open your own invoice. The address ends in `/invoices/1041`.",
        "Change the number to `1040` and load the page again.",
        "The server sends the invoice of another customer. A small script can repeat this for every number."
      ],
      "impact": "Names, addresses and amounts of every customer can be copied. That is personal data, so you may also have to report the leak.",
      "severity_reason": "Any account is enough and sign-up is open. It is not critical because the visitor needs to log in and can only read.",
      "terms": [
        { "term": "Middleware (`requireLogin`)", "meaning": "Code that runs before the route and can stop the request." }
      ],
      "fix": {
        "steps": [
          "In `src/routes/invoices.js`, search by `id` and `ownerId: req.user.id` together. An invoice of somebody else is then never loaded.",
          "Answer 404 when nothing is found. A 403 would reveal which IDs exist.",
          "Do the same in `src/routes/receipts.js`, which loads by ID in the same way."
        ],
        "example": "const invoice = await db.invoice.findOne({ id: req.params.id, ownerId: req.user.id });\nif (!invoice) return res.sendStatus(404);",
        "careful": "The support page `src/routes/support.js` opens invoices of all customers on purpose. Keep its own staff check.",
        "verify": "Log in as user A and request an invoice of user B. The answer must be 404. Then open an invoice of A: it must still work."
      },
      "verification": "Read the router and its middleware. `requireLogin` runs, but nothing compares the owner."
    }
  ]
}
```

## Two readers

Each finding has two readers, and both need all of it:

- **The person who built the project.** Maybe they never studied security. After `in_short`, `attack` and `impact` they must be able to explain the problem to a friend.
- **Their coding agent.** It starts without your context. After `problem`, `fix` and `verification` it must be able to work without doing the research again.

| Field | What goes in |
| --- | --- |
| `title` | What somebody can do, in one plain sentence. Not the name of the weakness |
| `in_short` | One to three sentences without technical words. A comparison with everyday life helps when it really fits |
| `problem` | Walk through the cited code: what it does, what is missing, and which protection exists but does not help. Name files, functions and lines |
| `attack` | A list with one action per step, from the first click to the damage. Say what the attacker sees. No ready-made exploit |
| `impact` | What is lost, for whom, and how much of it |
| `severity_reason` | Who can do it, what they need first, and why it is not one level higher or lower |
| `worse_with` | Optional. Findings that make this one worse: `[{ "id": "PS-3", "how": "The token in PS-3 reads the file that has this key." }]`. Write it in one of the two, the report shows it in both |
| `terms` | Optional. Technical words that you could not avoid, each explained in one sentence. Explain a word once, in the first finding that uses it |
| `fix.steps` | One change per step: the file, the change, and why it helps. Include other places with the same mistake |
| `fix.example` | A few lines in the style of this project that show the central change. Expected for `critical` and `high`. Leave it out when the steps say it all |
| `fix.careful` | What the fix can break, such as screens, scripts or data that depend on the old behaviour. Leave it out if you found nothing |
| `fix.verify` | An action and the expected result, and one thing that must still work |
| `fix_first` | Optional. Ids of findings that have to be fixed before this one, or this fix does not hold. The fix plan follows this order |

More detail means more facts, not more words. A `low` finding needs one sentence per field. Do not repeat a field in another one, and do not guess: if you did not read it, say so.

## Rules

- `run_id`: copy it from `leads.json`. It ties the findings to this review.
- `coverage`: all six checkpoints, once each. Status: `checked`, `partial`, `skipped` or `not_applicable`. `notes` is required unless the status is `checked`. `not_applicable` means that the project has nothing of the kind, for example no login for `id-check`. It is refused for `bag-check` and `floor-patrol`, and when the door scan has a lead for that checkpoint.
- `checked` means that everything visible in the project was reviewed. Put what the project cannot show, such as host settings, in `notes`.
- `guest-list` is `partial` when the project has dependencies and no scanner looked them up. That is the normal result without `--online`.
- `status`: `confirmed`, `needs_review` or `rejected`. A rejected finding only needs `id`, `title`, `status`, `checkpoint` and `verification`, plus `locations` and `leads` when it answers a lead.
- Every `critical` or `high` lead in `leads.json` needs an answer with the exact file and line it names in `locations`: a finding, or a rejected finding that says why it is harmless. Put the `rule` of every lead it answers in `leads`, for example `"leads": ["sql-string-building"]`. A location without a line does not answer a lead that has one. Read the code before you reject one: the verdict says how many were let go, and how many you rated `medium` or `low`. This also counts for a checkpoint that is `skipped`. Leads marked `likely_not_production` are exempt.
- When `capped` in `leads.json` has a rule with `serious_not_shown` above 0, its checkpoint is `partial`: nobody saw the full list.
- Every file in `not_scanned` needs a finding or a rejected finding with that file as location, or `bag-check` is `partial`. A name that ends in `/` is a folder that the scan left out, such as `vendor/`. Find out if it holds the project's own code, and use a file inside it as location. When the reason says that it is a Git repository of its own, nothing in it was scanned: read the code in it that the project uses, or set `bag-check` to `partial` and tell the owner to run the bouncer in that folder too. Leave out the ones marked `likely_not_production`.
- `severity`: `critical`, `high`, `medium` or `low`.
- `line`: a whole number, or leave it out when the problem is the whole file. A file that no longer exists cannot be a location: for a secret in git history, point to `.gitignore` or another file that needs to change, and name the old path in `problem`.
- `evidence`: optional, the shortest piece of code that shows the problem. Mask secrets.
- Backticks mark code in all text fields.

## Verdict

The script decides, not you:

| Verdict | When |
| --- | --- |
| `BLOCKED` | A confirmed `critical` or `high` |
| `CONDITIONAL` | A confirmed `medium`, a `needs_review` of medium or higher, or a checkpoint that is `partial` or `skipped` |
| `CLEARED` | None of these. Checkpoints that are `not_applicable` and serious leads that were let go are listed next to the verdict |
