# Bag Check: what should never leave the building?

OWASP: A04 Cryptographic Failures, A02 Security Misconfiguration.

**Method.** Go through the leads that start with `secret:` and `sensitive-file` first. For each one decide: real or placeholder, public by design or not, in git or only local, reachable by the browser or not. Then follow personal data from the database to the response.

## Secrets

- Keys, passwords, tokens, private keys or connection strings in code, config, tests, notebooks, CI files, Docker images or git history.
- Server secrets with a browser prefix: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`.
- Server modules imported by client components. Secrets inside mobile apps.
- Fallback secrets that work in production: `process.env.JWT_SECRET || "dev"`.
- `.env` missing from `.gitignore` or `.dockerignore`.
- Supabase `service_role` or `sb_secret_` keys and Firebase admin credentials outside the server.

A secret in git history is still leaked. The first fix step is always **replace the key with its provider**, then remove it from the code.

## Personal data in answers and logs

- APIs that return the whole database row, including password hash, tokens, email or internal notes. `SELECT *` straight to JSON.
- Server component props that carry more fields than the page shows.
- Passwords, tokens, cards or documents written to logs, analytics or error trackers. Tokens in URLs.
- Private buckets or folders served in public, or signed links that never expire.
- Production source maps, `.git`, backups or database dumps inside the public folder.

## Cryptography

- Passwords with a fast hash. MD5 or SHA-1 where security depends on it.
- `Math.random()` or Python `random` for tokens, codes, passwords or IDs that must be secret.
- ECB mode, fixed IV or nonce, encryption without authentication, home-made algorithms.
- Secrets or signatures compared with `==` instead of a constant-time function.
- Webhooks accepted without checking the signature on the raw body.

## False alarms

- Public by design: Supabase anon or publishable keys (safe only with RLS), Firebase web config, Stripe `pk_`, Google Maps keys with a domain limit.
- Placeholders in `.env.example` and docs. MD5 used as a cache key or checksum.

Never copy a value into your answer, not even a part that could help someone guess it.
