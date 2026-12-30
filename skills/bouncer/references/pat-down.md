# Pat-Down: what are you bringing in?

OWASP: A05 Injection, A01 (server-side request forgery, path traversal), A08 Software or Data Integrity Failures.

**Method.** Start from the dangerous operation and walk back to the input. If a visitor cannot influence the value, it is not a finding. Remember indirect input: headers, file names, stored data, webhooks, third-party answers.

## Database

- SQL built with `+`, `${}`, `f""`, `.format()` or `%`. Also `$queryRawUnsafe`, `sql.raw`, `whereRaw`, and column names or `ORDER BY` taken from the request.
- MongoDB queries that receive a request object as is: `{"password": {"$ne": null}}` logs in without a password.
- Supabase and PostgREST filters built from strings, for example `.or(\`name.eq.${q}\`)`.

## Commands and code

- `exec`, `shell=True`, `os.system` with input. An argument list is safer, but input that starts with `-` can still act as an option.
- `eval`, `new Function`, templates compiled from user text (server-side template injection).
- `pickle`, `yaml.load`, `unserialize`, Java `ObjectInputStream` on outside data.
- Deep merge of user JSON into objects (prototype pollution).

## The browser

- `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `|safe` with content from users, the URL or Markdown that is not sanitised. A `raw-html` lead on `innerHTML` names the values that are not escaped, so follow those. A `html-escaping` lead names a function that the scan trusted: read it once, because the values that go through it are not in the list.
- `href` or `src` from users without a scheme check (`javascript:`).
- JSON printed inside a `<script>` tag without escaping `<`.
- `postMessage` handlers that do not check `event.origin`.

## Files and outgoing requests

- Paths built from input (`../`). Check that the resolved path stays in the folder.
- Uploads: no size limit, type taken from the client, original file name kept, saved in a public or executable folder, SVG or HTML served from the main domain.
- Archive extraction that trusts file names inside the archive.
- Server fetches a URL from the user: image proxy, webhook, link preview, PDF generator. It must block private addresses and cloud metadata (`169.254.169.254`), also after redirects.
- Redirect to a URL from the query without an allowed list.
- XML parsers with external entities turned on.

## Accepting too much

- No schema on the server. Client validation does not count.
- The whole request body goes to `create` or `update` (mass assignment).
- Cross-site request forgery: state changes that use cookies without `SameSite` or a token, or that happen on `GET`.

## False alarms

- Parameterised queries, ORM methods, and tagged templates such as `sql\`... ${id}\`` or Prisma `$queryRaw\`\``.
- Frameworks that escape by default (React, Vue, Django, Rails) when nobody bypasses them.
- Raw HTML from a constant or from a sanitiser such as DOMPurify.
