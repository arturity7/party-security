# Perimeter: fences, doors and the sign outside

OWASP: A02 Security Misconfiguration.

**Method.** Read the config that production uses: server setup, `next.config`, `vercel.json`, `netlify.toml`, nginx, Caddy, Dockerfile, Compose, Kubernetes, Terraform, DNS files. Some protections live at the host or CDN. If you cannot see them in the project, say "not visible in the repository" and do not call them missing.

## Web server

- CORS: any origin reflected back together with `credentials: true`, weak origin tests (`endsWith("site.com")`), `*` on private APIs.
- Cookies for sessions without `HttpOnly`, `Secure` and `SameSite`, or with a domain that is too wide.
- Headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `frame-ancestors`. Usually `low`.
- Debug mode, stack traces, GraphQL playground, Swagger, admin panels or metrics open in production.
- Directory listing. Public folders with files that do not belong there.
- `X-Forwarded-For` or `Host` trusted without a known proxy.
- TLS certificate checks turned off. Plain `http://` for private data.

## DNS and email

Look at zone files, Terraform, `CNAME` and docs in the project, and at the `--domain` results if you got them.

- **Dangling records**: a `CNAME` or `A` record to a service that no longer exists. Someone else can claim it and publish on your subdomain.
- **SPF, DKIM, DMARC**: missing, `+all`, or DMARC that stays on `p=none`. Others can send email in your name.
- **DNSSEC** off and **CAA** missing: hardening, `low`.
- Wildcard records that send unknown names to a real service. Internal names in public DNS.

DNS records by themselves do not prove a takeover. Without proof, use `needs_review` and name the record to check.

## Containers and cloud

- Containers that run as root, `privileged: true`, a mounted Docker socket, host network.
- Secrets in `ENV`, `ARG` or a copied `.env` file.
- Databases, Redis or admin ports published on all interfaces: `"5432:5432"` in a production Compose file.
- `0.0.0.0/0` on SSH, RDP or databases. Public buckets. `*` in IAM actions or principals.
- Services without a password: Redis, MongoDB, Elasticsearch.
- Terraform state in git.

## False alarms

- `*` CORS on a public, read-only API without cookies.
- Ports 80 and 443 open to the world. Compose files that are clearly for development.
- Headers set by the platform or a CDN.
