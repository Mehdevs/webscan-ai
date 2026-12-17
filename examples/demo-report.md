# webscan-ai report: https://vuln.test/

| | |
|---|---|
| Mode | active |
| Started | 2026-12-17T16:44:22+00:00 |
| Finished | 2026-12-17T16:44:22+00:00 |
| Pages crawled | 9 |
| Requests sent | 170 |

## Summary

18 finding(s) across 9 crawled page(s): 3 critical, 6 high, 2 medium, 5 low, 2 info. Fix first: Exposed environment file: /.env; Exposed SQL dump: /backup.sql; SQL injection in `id`; CORS: arbitrary origin reflected with credentials; Exposed Git repository: /.git/HEAD.

| Severity | Count |
|---|---|
| CRITICAL | 3 |
| HIGH | 6 |
| MEDIUM | 2 |
| LOW | 5 |
| INFO | 2 |

## Findings

### [CRITICAL] Exposed environment file: /.env

- **ID:** `exposed-file-9a6ae808`
- **URL:** `https://vuln.test/.env`
- **Confidence:** high
- **CWE:** CWE-538

Environment files hold application configuration and usually credentials. Secret-looking keys (password/token/key) are present.

**Fix:** Remove the file from the web root and block dotfiles/backups at the web server; rotate any credentials it contained.

```http
GET /.env HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 64
content-type: text/plain; charset=utf-8

APP_ENV=production
DB_HOST=db.internal
DB_PASSWORD=[REDACTED]

```

### [CRITICAL] Exposed SQL dump: /backup.sql

- **ID:** `exposed-file-a02e40cd`
- **URL:** `https://vuln.test/backup.sql`
- **Confidence:** high
- **CWE:** CWE-538

A database dump is downloadable without authentication: user records, password hashes and business data.

**Fix:** Remove the file from the web root and block dotfiles/backups at the web server; rotate any credentials it contained.

```http
GET /backup.sql HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 123
content-type: text/plain; charset=utf-8

-- dump
CREATE TABLE users (id int, email text, hash text);
INSERT INTO users VALUES (1,'alice@example.com','$2y$10$abc');

```

### [CRITICAL] SQL injection in `id`

- **ID:** `sqli-2eebf8e0`
- **URL:** `https://vuln.test/item`
- **Parameter:** `id`
- **Confidence:** high
- **CWE:** CWE-89

`id` is concatenated into a SQL query: boolean conditions change the response and a SQLite error leaks. Reached without authentication, this typically allows dumping the database (credentials, PII) with standard tooling.

**Fix:** Use parameterized queries / prepared statements everywhere; never build SQL with string concatenation. Disable verbose DB errors in production.

_Evidence: SQLite error triggered by appending `'`_

```http
GET /item?id=1%27 HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 500 Internal Server Error
content-length: 148
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><pre>sqlite3.OperationalError: unrecognized token: &quot;&#x27;&quot;</pre></body></html>
```

_Evidence: TRUE condition_

```http
GET /item?id=1+AND+1%3D1 HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 422
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><h2>apple</h2><p>A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. A crisp red apple harvested in Normandy. </p></body></html>
```

### [HIGH] CORS: arbitrary origin reflected with credentials

- **ID:** `cors.misconfig-2defcbf4`
- **URL:** `https://vuln.test/api/data`
- **Confidence:** high
- **CWE:** CWE-942

Any website can read authenticated responses from this origin with the victim's cookies: account data, CSRF tokens, API keys shown in the UI.

**Fix:** Validate Origin against an exact allowlist; never reflect it, never trust `null`, and only send Allow-Credentials for trusted origins.

_Evidence: arbitrary origin reflected_

```http
GET /api/data HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
origin: https://webscan-canary.invalid
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 44
content-type: application/json
access-control-allow-origin: https://webscan-canary.invalid
access-control-allow-credentials: [REDACTED]

{"user":"alice","email":"alice@example.com"}
```

### [HIGH] Exposed Git repository: /.git/HEAD

- **ID:** `exposed-file-0bca6b7a`
- **URL:** `https://vuln.test/.git/HEAD`
- **Confidence:** high
- **CWE:** CWE-538

The full source code and commit history can be rebuilt (git-dumper), often including hard-coded secrets and removed credentials.

**Fix:** Remove the file from the web root and block dotfiles/backups at the web server; rotate any credentials it contained.

```http
GET /.git/HEAD HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 21
content-type: text/plain; charset=utf-8

ref: refs/heads/main

```

### [HIGH] Reflected XSS in `text` (rcdata context)

- **ID:** `xss.reflected-7d25207e`
- **URL:** `https://vuln.test/comment`
- **Parameter:** `text`
- **Confidence:** high
- **CWE:** CWE-79

Input from `text` is reflected unencoded in a rcdata context: the characters `'"</>` come back as-is, so markup/script can be injected. An attacker who gets a victim to open a crafted link runs JavaScript in the victim's session on this origin.

**Fix:** Contextually output-encode (HTML entity / attribute / JS string escaping) via the template engine's auto-escaping; add a nonce-based CSP as defence in depth.

_Evidence: probe `wsaicc002ed7'"</>wsaiendcc002ed7`; contexts seen: rcdata_

```http
GET /comment?text=wsaicc002ed7%27%22%3C%2F%3Ewsaiendcc002ed7 HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 141
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><p>Preview:</p><textarea>wsaicc002ed7'"</>wsaiendcc002ed7</textarea></body></html>
```

### [HIGH] Reflected XSS in `username` (html context)

- **ID:** `xss.reflected-357d4c8c`
- **URL:** `https://vuln.test/login`
- **Parameter:** `username`
- **Confidence:** high
- **CWE:** CWE-79

Input from `username` is reflected unencoded in a html context: the characters `'"</>` come back as-is, so markup/script can be injected. An attacker who gets a victim to open a crafted link runs JavaScript in the victim's session on this origin.

**Fix:** Contextually output-encode (HTML entity / attribute / JS string escaping) via the template engine's auto-escaping; add a nonce-based CSP as defence in depth.

_Evidence: probe `wsaid77d340d'"</>wsaiendd77d340d`; contexts seen: html_

```http
POST /login HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
content-type: application/x-www-form-urlencoded

username=wsaid77d340d%27%22%3C%2F%3Ewsaiendd77d340d&password=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 133
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><p>Invalid password for wsaid77d340d'"</>wsaiendd77d340d</p></body></html>
```

### [HIGH] Reflected XSS in `name` (attr-double context)

- **ID:** `xss.reflected-ebe0fb70`
- **URL:** `https://vuln.test/profile`
- **Parameter:** `name`
- **Confidence:** high
- **CWE:** CWE-79

Input from `name` is reflected unencoded in a attr-double context: the characters `'"</>` come back as-is, so markup/script can be injected. An attacker who gets a victim to open a crafted link runs JavaScript in the victim's session on this origin.

**Fix:** Contextually output-encode (HTML entity / attribute / JS string escaping) via the template engine's auto-escaping; add a nonce-based CSP as defence in depth.

_Evidence: probe `wsaiab5890f7'"</>wsaiendab5890f7`; contexts seen: attr-double_

```http
GET /profile?name=wsaiab5890f7%27%22%3C%2F%3Ewsaiendab5890f7 HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 149
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><form><input name="display" value="wsaiab5890f7'"</>wsaiendab5890f7"></form></body></html>
```

### [HIGH] Reflected XSS in `q` (html context)

- **ID:** `xss.reflected-570ae6f2`
- **URL:** `https://vuln.test/search`
- **Parameter:** `q`
- **Confidence:** high
- **CWE:** CWE-79

Input from `q` is reflected unencoded in a html context: the characters `'"</>` come back as-is, so markup/script can be injected. An attacker who gets a victim to open a crafted link runs JavaScript in the victim's session on this origin.

**Fix:** Contextually output-encode (HTML entity / attribute / JS string escaping) via the template engine's auto-escaping; add a nonce-based CSP as defence in depth.

_Evidence: probe `wsaibdb52c75'"</>wsaiendbdb52c75`; contexts seen: html_

```http
GET /search?q=wsaibdb52c75%27%22%3C%2F%3Ewsaiendbdb52c75 HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 124
content-type: text/html; charset=utf-8
content-security-policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'

<!DOCTYPE html><html><head><title>Shop</title></head><body><p>Results for wsaibdb52c75'"</>wsaiendbdb52c75</p></body></html>
```

### [MEDIUM] Directory listing enabled

- **ID:** `dir-listing-92fe603a`
- **URL:** `https://vuln.test/files/`
- **Confidence:** high
- **CWE:** CWE-548

The server lists directory contents, revealing files that were never linked. Interesting files are listed: backup.sql.

**Fix:** Disable autoindex (nginx `autoindex off;`, Apache `Options -Indexes`).

```http
GET /files/ HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 194
content-type: text/html; charset=utf-8

<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><a href="../">../</a><br><a href="backup.sql">backup.sql</a><br><a href="report.pdf">report.pdf</a></body></html>
```

### [MEDIUM] Reflected XSS in `cb` (script context)

- **ID:** `xss.reflected-caa5476f`
- **URL:** `https://vuln.test/widget`
- **Parameter:** `cb`
- **Confidence:** medium
- **CWE:** CWE-79

Input from `cb` is reflected unencoded in a script context: the characters `'"</>` come back as-is, so markup/script can be injected. An attacker who gets a victim to open a crafted link runs JavaScript in the victim's session on this origin.

**Fix:** Contextually output-encode (HTML entity / attribute / JS string escaping) via the template engine's auto-escaping; add a nonce-based CSP as defence in depth.

_Evidence: probe `wsaid406a03d'"</>wsaiendd406a03d`; contexts seen: script_

```http
GET /widget?cb=wsaid406a03d%27%22%3C%2F%3Ewsaiendd406a03d HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 140
content-type: text/html; charset=utf-8

<!DOCTYPE html><html><head><title>Shop</title></head><body><script>var callback = "wsaid406a03d'"</>wsaiendd406a03d";</script></body></html>
```

### [LOW] Cookie `session` missing Secure, HttpOnly, SameSite

- **ID:** `cookies.flags-ce3cc035`
- **URL:** `https://vuln.test/`
- **Parameter:** `session`
- **Confidence:** high
- **CWE:** CWE-1004

Cookie flags limit what an XSS or network attacker can do with the cookie. Missing HttpOnly on a session cookie turns any XSS into session theft; on other cookies the impact is usually negligible.

**Fix:** Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on session cookies.

_Evidence: session=[REDACTED]; Path=/_

```http
GET / HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
```

```http
HTTP/1.1 200 OK
content-length: 892
content-type: text/html; charset=utf-8
set-cookie: session=[REDACTED]; Path=/

<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li...
```

### [LOW] Weak Content-Security-Policy

- **ID:** `csp.weak-d76599c4`
- **URL:** `https://vuln.test/search?q=hello`
- **Confidence:** high
- **CWE:** CWE-693

The CSP is present but would not stop a typical XSS payload: `'unsafe-inline'` in script-src defeats XSS protection; `'unsafe-eval'` allows string-to-code sinks; no `object-src 'none'`. Hardening only; impact depends on an XSS existing.

**Fix:** Use `script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'` and drop unsafe-inline/unsafe-eval.

_Evidence: Content-Security-Policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'_

```http
GET /search?q=hello HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 200 OK
content-length: 97
content-type: text/html; charset=utf-8
content-security-policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'

<!DOCTYPE html><html><head><title>Shop</title></head><body><p>Results for hello</p></body></html>
```

### [LOW] Missing Strict-Transport-Security

- **ID:** `headers.missing-36dca2a9`
- **URL:** `https://vuln.test/`
- **Confidence:** high
- **CWE:** CWE-319
- **Also seen on:** 6 other URL(s)

Without HSTS, a user typing the bare domain on a hostile network can be SSL-stripped on first visit. Requires an active MitM position.

**Fix:** Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

_Evidence: `Strict-Transport-Security` header absent_

```http
GET / HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
```

```http
HTTP/1.1 200 OK
content-length: 892
content-type: text/html; charset=utf-8
set-cookie: session=[REDACTED]; Path=/

<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li...
```

### [LOW] Clickjacking protection missing

- **ID:** `headers.missing-365a04c9`
- **URL:** `https://vuln.test/`
- **Confidence:** high
- **CWE:** CWE-1021
- **Also seen on:** 5 other URL(s)

Pages can be framed by any origin. Only matters if a page exposes a state-changing one-click action worth tricking a user into.

**Fix:** Send `Content-Security-Policy: frame-ancestors 'self'` (or X-Frame-Options: DENY).

_Evidence: `X-Frame-Options / frame-ancestors` header absent_

```http
GET / HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
```

```http
HTTP/1.1 200 OK
content-length: 892
content-type: text/html; charset=utf-8
set-cookie: session=[REDACTED]; Path=/

<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li...
```

### [LOW] Open redirect via `next`

- **ID:** `open-redirect-3fb0aa55`
- **URL:** `https://vuln.test/go`
- **Parameter:** `next`
- **Confidence:** high
- **CWE:** CWE-601

The application redirects to an attacker-chosen external host. Alone this is a phishing aid (trusted domain in the link). It becomes high impact only when chained, e.g. stealing OAuth codes via a redirect_uri allowlisted on this domain.

**Fix:** Only redirect to relative paths or an allowlist of hosts; reject values starting with `//` or containing a scheme.

_Evidence: payload `https://webscan-canary.invalid/` -> Location: https://webscan-canary.invalid/_

```http
GET /go?next=https%3A%2F%2Fwebscan-canary.invalid%2F HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
cookie: session=[REDACTED]
```

```http
HTTP/1.1 302 Found
content-length: 0
location: https://webscan-canary.invalid/
```

### [INFO] Missing Content-Security-Policy

- **ID:** `headers.missing-2ee595c9`
- **URL:** `https://vuln.test/`
- **Confidence:** high
- **CWE:** CWE-693
- **Also seen on:** 4 other URL(s)

No CSP means no defence-in-depth if an XSS exists. Not a vulnerability by itself.

**Fix:** Deploy a nonce- or hash-based CSP, starting in report-only mode.

_Evidence: `Content-Security-Policy` header absent_

```http
GET / HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
```

```http
HTTP/1.1 200 OK
content-length: 892
content-type: text/html; charset=utf-8
set-cookie: session=[REDACTED]; Path=/

<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li...
```

### [INFO] Missing X-Content-Type-Options

- **ID:** `headers.missing-6df26123`
- **URL:** `https://vuln.test/`
- **Confidence:** high
- **CWE:** CWE-693
- **Also seen on:** 6 other URL(s)

Legacy MIME-sniffing hardening; modern browsers rarely exploitable without it.

**Fix:** Send `X-Content-Type-Options: nosniff`.

_Evidence: `X-Content-Type-Options` header absent_

```http
GET / HTTP/1.1
Host: vuln.test
accept: */*
user-agent: webscan-ai/0.1 (+authorized security testing)
```

```http
HTTP/1.1 200 OK
content-length: 892
content-type: text/html; charset=utf-8
set-cookie: session=[REDACTED]; Path=/

<!DOCTYPE html><html><head><title>Shop</title></head><body>
<h1>Demo shop</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/profile?name=guest">Profile</a></li>
<li><a href="/widget?cb=init">Widget</a></li>
<li><a href="/item?id=1">Item 1</a></li>
<li><a href="/item?id=2">Item 2 (same signature, crawled once)</a></li>
<li><a href="/go?next=/">Home redirect</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/api/data">API</a></li>
<li><a href="https://external.example/">Partner (out of scope)</a></li>
<li><a href="http://evil.test/steal">Out of scope too</a></li>
<li...
```

---
Generated by webscan-ai 0.1.0. Authorized testing only.
