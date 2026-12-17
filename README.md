# webscan-ai

A web vulnerability scanner for **authorized** targets that stays in scope and rates findings honestly, then (if you ask) has Claude turn the raw output into a report a client can act on.

Most scanners pad their reports. You get forty "findings", thirty-five of them missing headers, and the one SQL injection that matters is buried on page six. webscan-ai goes the other way. Every check has to show evidence, severity depends on what an attacker actually gains, and the optional AI pass merges duplicates and pushes noise down instead of up.

```text
$ webscan https://staging.example.com/ --i-have-authorization --ai
[*] webscan-ai: only scan systems you own or have written permission to test.
[*] checks: headers, listing, tls, cors, exposed, redirect, xss, sqli
[*] crawling https://staging.example.com/ (scope: staging.example.com)
[*] crawled 9 pages, 3 forms
...
[*] wrote reports/report.md
[*] wrote reports/report.json
[*] wrote reports/report.html
```

## Demo output

This excerpt comes from scanning the intentionally vulnerable app in [`tests/vulnapp.py`](tests/vulnapp.py). The scan runs in-process, with no network involved (`python scripts/demo.py`). Full reports: [`examples/demo-report.md`](examples/demo-report.md), [`.json`](examples/demo-report.json), [`.html`](examples/demo-report.html).

> 18 finding(s) across 9 crawled page(s): 3 critical, 6 high, 2 medium, 5 low, 2 info. Fix first: Exposed environment file: /.env; Exposed SQL dump: /backup.sql; SQL injection in `id`; CORS: arbitrary origin reflected with credentials; Exposed Git repository: /.git/HEAD.

```text
[CRITICAL] Exposed environment file: /.env
[CRITICAL] Exposed SQL dump: /backup.sql
[CRITICAL] SQL injection in `id`
[HIGH]     CORS: arbitrary origin reflected with credentials
[HIGH]     Exposed Git repository: /.git/HEAD
[HIGH]     Reflected XSS in `username` (html context)      <- POST form
[HIGH]     Reflected XSS in `name` (attr-double context)
[HIGH]     Reflected XSS in `q` (html context)
[HIGH]     Reflected XSS in `text` (rcdata context)        <- breaks out of <textarea>
[MEDIUM]   Reflected XSS in `cb` (script context)
[MEDIUM]   Directory listing enabled                       <- lists backup.sql
[LOW]      Cookie `session` missing Secure, HttpOnly, SameSite
[LOW]      Weak Content-Security-Policy
[LOW]      Missing Strict-Transport-Security               <- one finding, affected URLs attached
[LOW]      Clickjacking protection missing
[LOW]      Open redirect via `next`
[INFO]     Missing Content-Security-Policy
[INFO]     Missing X-Content-Type-Options
```

Every finding includes the request and the relevant part of the response, with secrets redacted:

````markdown
### [CRITICAL] SQL injection in `id`

`id` is concatenated into a SQL query: boolean conditions change the response and a
SQLite error leaks. Reached without authentication, this typically allows dumping the
database (credentials, PII) with standard tooling.

_Evidence: SQLite error triggered by appending `'`_
```http
GET /item?id=1%27 HTTP/1.1
Host: vuln.test
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```
```http
HTTP/1.1 500 Internal Server Error
...
<pre>sqlite3.OperationalError: unrecognized token: &quot;&#x27;&quot;</pre>
```
_Evidence: TRUE condition_ ... _Evidence: FALSE condition: response differs from baseline_
````

The fixed twin of the same app (`create_app(vulnerable=False)`) gives **zero** findings. The test suite checks this, so a check that cries wolf breaks the build.

## Features

| Check | Mode | What it does |
|---|---|---|
| `headers` | passive | HSTS, clickjacking, CSP presence, nosniff. Reported once per host, with the affected URLs listed |
| `headers` (cookies) | passive | Secure / HttpOnly / SameSite. Rated higher only for session-like cookies |
| `headers` (CSP) | passive | Parses the policy: `unsafe-inline` without nonce/strict-dynamic, `unsafe-eval`, wildcard sources, missing `object-src` |
| `listing` | passive | Autoindex pages. Rated higher when the listing shows dumps, backups or keys |
| `tls` | passive | Plain HTTP (rated higher when a password form is present), invalid or expired certificate, TLS 1.0/1.1 |
| `cors` | active | Arbitrary origin reflection, `null` origin, suffix-match bypass. Rated by whether credentials are allowed |
| `exposed` | active | `.git/HEAD`, `.env`, `.htpasswd`, SQL dumps, backup archives, `*.php.bak`, `phpinfo`, `.DS_Store`. Validates file content (magic bytes / syntax), compares against a soft-404 baseline, never downloads more than 64 KB |
| `redirect` | active | Open redirect on URL-like parameters (`//host`, `/\host`, absolute URLs). Only reads the `Location` header and never follows it |
| `xss` | active | Context-aware reflected XSS. A random canary locates each reflection, the markup context is classified (HTML, attribute, script, comment, RCDATA), then a bounded probe checks whether the characters needed to break out of that context come back unencoded. No script payloads |
| `sqli` | active | Error-based (DB error signatures for MySQL, PostgreSQL, MSSQL, Oracle, SQLite, PDO) plus boolean-based: TRUE/FALSE condition pairs are diffed against a stable baseline, and dynamic pages are rejected |

**Scope safety**
- The target is passed explicitly. `--scope` adds hosts (`api.example.com`, `*.example.com`).
- Every request goes through one client that **refuses out-of-scope URLs**. The crawler never follows a link or redirect off-scope, and checks cannot reach outside it.
- A global rate limit (`--rate`, default 10 req/s), a concurrency cap (`--concurrency`, default 5), page and depth budgets, and an identifiable `User-Agent`.
- **Passive by default.** Without `--i-have-authorization`, only crawling and passive analysis run: no probes, no crafted parameters, no Origin headers.
- Nothing destructive: no write payloads, no stacked queries, no time-based SQLi, no fuzzing of state-changing endpoints beyond the forms the crawler found.

**Reports**
- Markdown, JSON and a self-contained HTML file (inline CSS, no JS, no external requests, all target content escaped).
- Each finding has a stable `id`, `severity`, `confidence`, `cwe`, the evidence (request and response excerpt), a description written in terms of attacker gain, and a fix.
- `--fail-on high` returns exit code 2 when a finding at or above that severity exists, for CI gating against staging.

**AI triage (`--ai`, optional)**
- Sends **only findings and evidence** to Claude. Cookies, `Authorization`, bearer tokens, JWTs, AWS keys, private keys and `password=`/`token=`-style values are redacted first. Info-level findings are sent without evidence.
- Claude merges findings with the same root cause, re-rates them using the philosophy below, explains how each one would be exploited and what the attacker gets, gives a specific fix, writes an executive summary, and lists what it discarded and why.
- Uses structured outputs (JSON schema), so the response is validated before rendering. Unknown IDs and invalid severities are dropped.
- If there is no API key, the network fails, the model refuses or the output is invalid, you still get the rule-based report, with the reason written into it. The scanner works fully without an API key.

## Severity philosophy

Every rating answers one question: **what does an attacker concretely gain?**

| Severity | Bar |
|---|---|
| **critical** | Real impact **without authentication**: credentials, PII, financial data, code execution, account takeover, a database dump. |
| **high** | Serious impact with a small precondition (a victim clicks a link), or a disclosure that very likely leads to secrets (an exposed `.git`). |
| **medium** | Meaningful but limited, or only useful when chained. |
| **low** | A hardening gap with a plausible but weak attack path. |
| **info** | Best practice with no realistic attacker gain. |

What this means in practice:
- **Missing security headers are never above low.** No CSP is `info`: it is defence in depth, not a vulnerability. No HSTS is `low`, because it needs an active MitM.
- **An open redirect is `low`.** It helps phishing, and it only matters when chained (for example OAuth `redirect_uri`). The report says so instead of calling it medium.
- **CORS reflection without credentials is `low`.** An attacker can only read what is already public. With `Allow-Credentials: true` it is `high`.
- **A `.env` file is `high`, and `critical` once it contains keys that look like secrets.** SQL injection confirmed by boolean diffing is `critical`, because the scanner is unauthenticated, so anything it reaches is pre-auth.
- One root cause is one finding. A header missing on 40 pages is reported once, with the 40 URLs attached.
- Confidence is separate from severity. A heuristic hit gets `medium` confidence instead of an inflated severity.

Three real exploitable issues are worth more than thirty theoretical ones.

## Architecture

```mermaid
flowchart LR
    CLI["webscan CLI<br/>argparse"] --> SC[Scanner]
    SC --> SCOPE["Scope<br/>host allowlist"]
    SC --> HC["ScopedClient<br/>httpx async<br/>rate limit + concurrency cap"]
    HC -. every request checked .-> SCOPE
    SC --> CR["Crawler<br/>links, forms, params"]
    CR --> HC
    SC --> CK{Checks}
    CK --> P["passive<br/>headers, cookies, CSP,<br/>listing, TLS"]
    CK --> A["active (--i-have-authorization)<br/>CORS, exposed files, redirect,<br/>XSS, SQLi"]
    P --> F[(Findings<br/>dedup + evidence)]
    A --> F
    F --> R[Redactor]
    R --> RB[Rule-based report]
    R -- "--ai" --> AI["Claude triage<br/>structured JSON"]
    AI --> REP["Markdown / JSON / HTML"]
    RB --> REP
```

```
src/webscan_ai/
  cli.py          argument parsing, exit codes
  scanner.py      orchestration, check selection, dedup
  scope.py        allowlist + OutOfScopeError
  http.py         ScopedClient, rate limiter, evidence formatting
  crawler.py      BFS crawler, HTML link/form parser
  checks/         one module per check, each exposing CHECK
  redact.py       secret/cookie/token redaction
  ai.py           Claude triage (prompt, schema, parsing, error handling)
  report/         markdown, html, json renderers
tests/
  vulnapp.py      vulnerable + fixed Starlette app, scanned via ASGITransport
```

## Usage

```bash
pip install -e .            # or: uv pip install -e .
webscan --list-checks
```

```bash
# Passive only (default): crawl + header/cookie/CSP/listing/TLS analysis
webscan https://staging.example.com/

# Full scan of a target you are authorized to test
webscan https://staging.example.com/ --i-have-authorization

# Include the API host, slow down, cap the crawl
webscan https://staging.example.com/ --i-have-authorization \
  --scope api.staging.example.com --rate 3 --concurrency 2 --max-pages 50 --depth 2

# Only some checks, JSON only, fail CI on high+
webscan https://staging.example.com/ --i-have-authorization \
  --only xss,sqli --format json --fail-on high -o out/

# AI triage (default model: claude-sonnet-5-5)
ant auth login   # or: export ANTHROPIC_API_KEY=...
webscan https://staging.example.com/ --i-have-authorization --ai
webscan https://staging.example.com/ --i-have-authorization --ai --model claude-opus-5-5 --effort high
```

Notes on the AI call: it uses the Anthropic Python SDK with structured outputs, `effort` (default `medium`), and server-side refusal fallbacks (`fallbacks: "default"`). If the model declines a request, the API retries it on a fallback model inside the same call instead of failing. Pass `--model` to use any current Claude model.

## Development

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest --cov            # in-process tests, no network, Claude client mocked
ruff check . && ruff format --check .
python scripts/demo.py  # regenerate examples/
```

The tests scan the vulnerable app and its fixed twin through `httpx.ASGITransport`. Each check has to find its bug in the vulnerable variant and report nothing on the fixed one. Scope enforcement, the concurrency cap, the rate limiter, redaction, the report renderers and the CLI are covered as well. The AI layer is tested with a fake client that records the request: model, schema, fallback opt-in, and that no cookie or secret ends up in the payload.

## Legal notice

**Use webscan-ai only against systems you own or have explicit written permission to test**, such as a signed pentest contract, a bug bounty programme whose scope includes the target, or a CTF. Unauthorized scanning is illegal in most jurisdictions (for example the French Code pénal art. 323-1 and following, the US CFAA and the UK Computer Misuse Act). The `--i-have-authorization` flag records your assertion. It does not grant permission. The author accepts no liability for misuse.

## License

[MIT](LICENSE) © 2026 Mehdi Sraïeb
