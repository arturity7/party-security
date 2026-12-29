# Floor Patrol: trouble that starts after they get in

OWASP: A06 Insecure Design, A09 Security Logging and Alerting Failures, A10 Mishandling of Exceptional Conditions.

**Method.** Pick the three to five flows that move money, access or personal data. For each one ask: what if I skip a step, repeat it, do it twice at the same time, send a strange number, or make it fail halfway?

## Business logic

- Price, discount, total, quantity or user ID accepted from the client.
- Negative, zero, huge or fractional values. Coupons that can be used again. Trials that restart.
- Payment confirmed by a redirect to a "success" page instead of a verified webhook.
- Webhooks that act twice when the provider sends them twice.
- Steps that can be skipped: checkout without payment, onboarding without email confirmation.
- Check, then act: balance, stock, invites or votes without a transaction, a lock or a unique constraint.

## Too much of everything

- No limit on login, sign-up, codes, password reset, email or SMS sending, and paid API calls.
- No size limit on bodies, uploads or page size. Unlimited GraphQL depth.
- Regular expressions with nested repetition on user text.
- Outgoing calls without a timeout.

## When something breaks

- **Fail open**: an exception in the login or permission check that lets the request continue.
- Empty `catch` around access checks, payments or writes.
- Stack traces, SQL or internal paths sent to the visitor.
- Half-finished writes without a transaction. Missing `await` on a check, so it is always true.
- Code bugs that change a security result: inverted condition, `=` instead of `==`, `||` instead of `&&`, wrong variable.

## Nobody would notice

- No record of logins, failed logins, role changes, exports or deletions. Usually `low`.
- User text written to logs without cleaning line breaks.

## Features that use an AI model

- Untrusted text (documents, web pages, emails, user messages) in a prompt that can call tools. What is the worst tool call it could cause, and who approves it?
- Model output used as HTML, SQL, a command or a URL without checks.
- System prompts that hold secrets or that are the only access control.
- Search over documents that does not filter by user or tenant.
- No spending limit per user.

## False alarms

- Limits that the platform or an API gateway enforces. Ask if you cannot see them.
- Races that a unique constraint or an atomic update already stops.
