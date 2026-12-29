# ID Check: who are you, and are you allowed in here?

OWASP: A01 Broken Access Control, A07 Authentication Failures.

**Method.** List every route, handler, server action, webhook, RPC and socket event. For each one, answer: who can call it, where is that checked on the server, and is the *record* checked as well as the user? The gaps in that list are your findings.

## Admin and roles

- Default or hardcoded admin accounts (`admin/admin`), seed scripts that run in production, setup pages that stay open.
- Admin pages hidden only in the interface. The API behind them must check the role too.
- Role read from something the visitor controls: request body, query, cookie, `localStorage`, unverified token, Supabase `user_metadata`.
- Sign-up or profile update that accepts `role`, `isAdmin`, `plan` or `tenantId`.
- Debug, test or internal routes left public.

## Someone else's data (IDOR)

- A record loaded by an ID from the request with no check that it belongs to the user: `findById(req.params.id)`.
- Lists, exports, search, file downloads and nested records that forget the owner or tenant filter.
- Read is protected, but update or delete is not. Or REST is, but GraphQL is not.

## Login and sessions

- Passwords stored in plain text or with a fast hash (MD5, SHA-1, SHA-256). Expected: argon2id, scrypt or bcrypt.
- JWT decoded but not verified, `alg` not fixed, weak or default secret, no expiry.
- Session ID not renewed at login. Sessions that survive logout or a password change.
- Password reset: guessable token, no expiry, reusable, sent to an address taken from the request, or link built from the `Host` header.
- OAuth: `state` not checked, open `redirect_uri`, account linked by an unverified email.
- Login, reset or one-time code without a limit on attempts. Different errors for "no such user" and "wrong password".

## Framework traps

- **Next.js**: server actions and route handlers are public endpoints. Middleware alone is not enough: check the matcher, and check again next to the data.
- **Supabase**: tables without row level security, policies with `using (true)`, `security definer` functions, views that skip RLS, the `service_role` key anywhere near the client.
- **Firebase**: `allow read, write: if true`, or only `request.auth != null` on private data.
- **Express and similar**: middleware added after the route, or missing on one router.
- **Django and Rails**: missing `@login_required`, `permission_classes = [AllowAny]`, `skip_before_action`.

## False alarms

- Routes that are meant to be public: login, health check, public content, webhooks that verify a signature.
- Ownership enforced by a database policy or a scoped query (`user.posts.find(id)`). Confirm it, then drop it.
