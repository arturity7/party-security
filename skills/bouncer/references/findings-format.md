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
      "problem": "The route loads an invoice by its ID and never checks who owns it.",
      "attack": "A logged-in user changes the number in the address and sees another customer's invoice.",
      "impact": "Names, addresses and amounts of every customer.",
      "fix": {
        "steps": [
          "In `src/routes/invoices.js`, search by `id` and `ownerId: req.user.id` together.",
          "Answer 404 when nothing is found, so the route does not reveal which IDs exist."
        ],
        "verify": "Log in as user A and request an invoice of user B. The answer must be 404."
      },
      "verification": "Read the router and its middleware. `requireLogin` runs, but nothing compares the owner."
    }
  ]
}
```

- `run_id`: copy it from `leads.json`. It ties the findings to this review.
- `coverage`: all six checkpoints, once each. Status: `checked`, `partial`, `skipped` or `not_applicable`. `notes` is required unless the status is `checked`. `not_applicable` means that the project has nothing of the kind, for example no login for `id-check`. It is refused for `bag-check` and `floor-patrol`, and when the door scan has a lead for that checkpoint.
- `checked` means that everything visible in the project was reviewed. Put what the project cannot show, such as host settings, in `notes`.
- `guest-list` is `partial` when the project has dependencies and no scanner looked them up. That is the normal result without `--online`.
- `status`: `confirmed`, `needs_review` or `rejected`. A rejected finding only needs `id`, `title`, `status`, `checkpoint` and `verification`, plus `locations` and `leads` when it answers a lead.
- Every `critical` or `high` lead in `leads.json` needs an answer, within three lines of the place it names: a finding, or a rejected finding that says why it is harmless. Put the `rule` of every lead it answers in `leads`, for example `"leads": ["sql-string-building"]`. A location without a line does not answer a lead that has one. Read the code before you reject one: the verdict says how many were let go. This also counts for a checkpoint that is `skipped`. Leads marked `likely_not_production` are exempt.
- When `capped` in `leads.json` has a rule with `serious_not_shown` above 0, its checkpoint is `partial`: nobody saw the full list.
- Every file in `not_scanned` needs a finding or a rejected finding with that file as location, or `bag-check` is `partial`. A name that ends in `/` is a folder that the scan left out, such as `vendor/`. Find out if it holds the project's own code, and use a file inside it as location. Leave out the ones marked `likely_not_production`.
- `severity`: `critical`, `high`, `medium` or `low`.
- `line`: a whole number, or leave it out when the problem is the whole file. A file that no longer exists cannot be a location: for a secret in git history, point to `.gitignore` or another file that needs to change, and name the old path in `problem`.
- `evidence`: optional. Mask secrets.
- Backticks mark code in all text fields.

## Verdict

The script decides, not you:

| Verdict | When |
| --- | --- |
| `BLOCKED` | A confirmed `critical` or `high` |
| `CONDITIONAL` | A confirmed `medium`, a `needs_review` of medium or higher, or a checkpoint that is `partial` or `skipped` |
| `CLEARED` | None of these. Checkpoints that are `not_applicable` and serious leads that were let go are listed next to the verdict |
