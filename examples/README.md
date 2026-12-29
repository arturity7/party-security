# Leaky Lounge

A small bar-tab app with security holes left in **on purpose**. Use it to try the bouncer. Never deploy it.

Copy the folder out of this repository first, so the review does not read this answer sheet:

```bash
cp -r examples/leaky-lounge /tmp/leaky-lounge
cd /tmp/leaky-lounge
claude
```

Then type `/party-security:bouncer`.

<details>
<summary>Answer sheet (spoilers)</summary>

| Where | Problem |
| --- | --- |
| `src/routes/admin.js` | Admin routes with no login and no role check |
| `src/routes/auth.js` | Sign-up accepts `role` from the visitor |
| `src/routes/drinks.js` | SQL injection in the search |
| `src/routes/tabs.js` | Any user can read any tab |
| `src/routes/tabs.js` | Price and quantity come from the client |
| `src/lib/auth.js` | Known fallback for the JWT secret, sessions never expire |
| `src/routes/auth.js` | Passwords hashed with MD5, hash returned at login, cookie readable by scripts, no limit on attempts |
| `public/app.js` | Cross-site scripting through `?q=` |
| `src/server.js` | Any origin accepted together with cookies, stack traces sent to visitors |
| `supabase/migrations/001_init.sql` | `users` and `tabs` have no row level security |
| `.github/workflows/welcome.yml` | Command injection through an issue title |
| `dns.zone` | SPF ends in `+all`, and `promo` points to an old outside host |
| `Dockerfile` | Runs as root, installs without a lockfile |

These are fine and should **not** be reported: the public drinks list, the parameterised queries, the open read policy on `drinks`, and `textContent` in `public/app.js`.

</details>
