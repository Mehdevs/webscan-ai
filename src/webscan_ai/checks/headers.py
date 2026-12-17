from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext


def _evidence(resp: httpx.Response, note: str = "") -> Evidence:
    return Evidence(request=format_request(resp.request), response=format_response(resp), note=note)


def _is_html(resp: httpx.Response) -> bool:
    return "html" in resp.headers.get("content-type", "").lower()


def analyze_headers(url: str, resp: httpx.Response) -> list[Finding]:
    findings: list[Finding] = []
    h = resp.headers
    https = urlsplit(url).scheme == "https"

    def missing(title: str, header: str, sev: Severity, desc: str, fix: str, cwe: str) -> None:
        findings.append(
            Finding(
                rule="headers.missing",
                title=title,
                severity=sev,
                confidence=Confidence.HIGH,
                url=url,
                description=desc,
                remediation=fix,
                evidence=[_evidence(resp, f"`{header}` header absent")],
                cwe=cwe,
                dedup_scope="host",
            )
        )

    if https and "strict-transport-security" not in h:
        missing(
            "Missing Strict-Transport-Security",
            "Strict-Transport-Security",
            Severity.LOW,
            "Without HSTS, a user typing the bare domain on a hostile network can be "
            "SSL-stripped on first visit. Requires an active MitM position.",
            "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            "CWE-319",
        )
    if _is_html(resp):
        csp = h.get("content-security-policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            missing(
                "Clickjacking protection missing",
                "X-Frame-Options / frame-ancestors",
                Severity.LOW,
                "Pages can be framed by any origin. Only matters if a page exposes a "
                "state-changing one-click action worth tricking a user into.",
                "Send `Content-Security-Policy: frame-ancestors 'self'` (or X-Frame-Options: DENY).",
                "CWE-1021",
            )
        if "content-security-policy" not in h:
            missing(
                "Missing Content-Security-Policy",
                "Content-Security-Policy",
                Severity.INFO,
                "No CSP means no defence-in-depth if an XSS exists. Not a vulnerability by itself.",
                "Deploy a nonce- or hash-based CSP, starting in report-only mode.",
                "CWE-693",
            )
    if h.get("x-content-type-options", "").lower() != "nosniff":
        missing(
            "Missing X-Content-Type-Options",
            "X-Content-Type-Options",
            Severity.INFO,
            "Legacy MIME-sniffing hardening; modern browsers rarely exploitable without it.",
            "Send `X-Content-Type-Options: nosniff`.",
            "CWE-693",
        )
    return findings


def analyze_cookies(url: str, resp: httpx.Response) -> list[Finding]:
    findings: list[Finding] = []
    https = urlsplit(url).scheme == "https"
    for raw in resp.headers.get_list("set-cookie"):
        head, _, rest = raw.partition(";")
        name = head.split("=", 1)[0].strip()
        if not name:
            continue
        attrs: dict[str, str] = {}
        for part in rest.split(";"):
            key, _, value = part.strip().partition("=")
            if key:
                attrs[key.lower()] = value.strip().lower()
        problems: list[str] = []
        if https and "secure" not in attrs:
            problems.append("Secure")
        if "httponly" not in attrs:
            problems.append("HttpOnly")
        if "samesite" not in attrs:
            problems.append("SameSite")
        elif attrs["samesite"] == "none" and "secure" not in attrs:
            problems.append("SameSite=None without Secure")
        if not problems:
            continue
        sensitive = any(k in name.lower() for k in ("sess", "auth", "token", "sid", "jwt"))
        sev = Severity.LOW if sensitive and "HttpOnly" in problems else Severity.INFO
        findings.append(
            Finding(
                rule="cookies.flags",
                title=f"Cookie `{name}` missing {', '.join(problems)}",
                severity=sev,
                confidence=Confidence.HIGH,
                url=url,
                parameter=name,
                description=(
                    "Cookie flags limit what an XSS or network attacker can do with the "
                    "cookie. Missing HttpOnly on a session cookie turns any XSS into session "
                    "theft; on other cookies the impact is usually negligible."
                ),
                remediation="Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on session cookies.",
                evidence=[_evidence(resp, raw)],
                cwe="CWE-1004" if "HttpOnly" in problems else "CWE-614",
                dedup_scope="host",
            )
        )
    return findings


def analyze_csp(url: str, resp: httpx.Response) -> list[Finding]:
    policy = resp.headers.get("content-security-policy")
    if not policy:
        return []
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    script = directives.get("script-src", directives.get("default-src"))
    issues: list[str] = []
    if script is None:
        issues.append("no `script-src`/`default-src`: scripts are unrestricted")
    else:
        has_nonce = any(
            t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script
        )
        strict_dynamic = "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not (has_nonce or strict_dynamic):
            issues.append("`'unsafe-inline'` in script-src defeats XSS protection")
        if "'unsafe-eval'" in script:
            issues.append("`'unsafe-eval'` allows string-to-code sinks")
        wild = [t for t in script if t in ("*", "http:", "https:", "data:")]
        if wild and not strict_dynamic:
            issues.append(f"overly broad script sources: {' '.join(wild)}")
    if "object-src" not in directives and directives.get("default-src") in (None, ["*"]):
        issues.append("no `object-src 'none'`")
    if not issues:
        return []
    return [
        Finding(
            rule="csp.weak",
            title="Weak Content-Security-Policy",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            url=url,
            description=(
                "The CSP is present but would not stop a typical XSS payload: "
                + "; ".join(issues)
                + ". Hardening only; impact depends on an XSS existing."
            ),
            remediation="Use `script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; "
            "base-uri 'none'` and drop unsafe-inline/unsafe-eval.",
            evidence=[_evidence(resp, f"Content-Security-Policy: {policy}")],
            cwe="CWE-693",
            dedup_scope="host",
        )
    ]


async def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for page in ctx.crawl.pages:
        if page.response.status_code >= 400:
            continue
        findings += analyze_headers(page.url, page.response)
        findings += analyze_cookies(page.url, page.response)
        findings += analyze_csp(page.url, page.response)
    return findings


CHECK = Check(
    "headers", active=False, run=run, description="Security headers, cookie flags and CSP"
)
