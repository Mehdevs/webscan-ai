from __future__ import annotations

from webscan_ai.models import Confidence, Severity

from .conftest import by_rule


def test_safe_app_has_no_findings(safe_scan):
    result, _ = safe_scan
    assert result.errors == []
    assert [f.title for f in result.findings] == []


def test_vulnerable_app_runs_without_errors(vuln_scan):
    result, _ = vuln_scan
    assert result.errors == []
    assert result.mode == "active"


def test_reflected_xss_detected_in_each_context(vuln_scan):
    result, _ = vuln_scan
    xss = {f.parameter: f for f in by_rule(result, "xss.reflected")}
    assert set(xss) == {"q", "name", "cb", "text", "username"}
    assert "html context" in xss["q"].title
    assert "attr-double" in xss["name"].title
    assert "script" in xss["cb"].title
    assert "rcdata" in xss["text"].title
    assert xss["q"].severity is Severity.HIGH
    assert xss["cb"].severity is Severity.MEDIUM
    assert "POST /login" in xss["username"].evidence[0].request


def test_sqli_boolean_and_error_detected(vuln_scan):
    result, _ = vuln_scan
    (sqli,) = by_rule(result, "sqli")
    assert sqli.parameter == "id"
    assert sqli.severity is Severity.CRITICAL
    assert sqli.confidence is Confidence.HIGH
    notes = " ".join(e.note for e in sqli.evidence)
    assert "SQLite error" in notes
    assert "TRUE condition" in notes and "FALSE condition" in notes


def test_open_redirect_detected(vuln_scan):
    result, _ = vuln_scan
    (redirect,) = by_rule(result, "open-redirect")
    assert redirect.parameter == "next"
    assert redirect.severity is Severity.LOW
    assert "webscan-canary.invalid" in redirect.evidence[0].response


def test_directory_listing_flags_sensitive_files(vuln_scan):
    result, _ = vuln_scan
    (listing,) = by_rule(result, "dir-listing")
    assert listing.url.endswith("/files/")
    assert listing.severity is Severity.MEDIUM
    assert "backup.sql" in listing.description


def test_exposed_files(vuln_scan):
    result, _ = vuln_scan
    exposed = {f.url.rsplit("/", 1)[-1] or f.url: f for f in by_rule(result, "exposed-file")}
    assert set(exposed) == {"HEAD", ".env", "backup.sql"}
    assert exposed["HEAD"].severity is Severity.HIGH
    assert exposed[".env"].severity is Severity.CRITICAL
    assert exposed["backup.sql"].severity is Severity.CRITICAL


def test_cors_reflection_with_credentials(vuln_scan):
    result, _ = vuln_scan
    cors = by_rule(result, "cors.misconfig")
    assert len(cors) == 1
    assert cors[0].url.endswith("/api/data")
    assert cors[0].severity is Severity.HIGH


def test_missing_headers_are_low_or_info_and_deduplicated(vuln_scan):
    result, _ = vuln_scan
    headers = by_rule(result, "headers.missing")
    titles = [f.title for f in headers]
    assert len(titles) == len(set(titles))
    assert "Missing Strict-Transport-Security" in titles
    assert "Missing Content-Security-Policy" in titles
    assert all(f.severity in (Severity.LOW, Severity.INFO) for f in headers)
    hsts = next(f for f in headers if "Strict-Transport" in f.title)
    assert hsts.affected, "site-wide issue should list other affected URLs"


def test_weak_csp_and_cookie_flags(vuln_scan):
    result, _ = vuln_scan
    (csp,) = by_rule(result, "csp.weak")
    assert "unsafe-inline" in csp.description and "unsafe-eval" in csp.description
    (cookie,) = by_rule(result, "cookies.flags")
    assert cookie.parameter == "session"
    assert "HttpOnly" in cookie.title and "Secure" in cookie.title
    assert cookie.severity is Severity.LOW


def test_no_critical_from_hardening_only(vuln_scan):
    result, _ = vuln_scan
    critical_rules = {f.rule for f in result.findings if f.severity is Severity.CRITICAL}
    assert critical_rules <= {"sqli", "exposed-file"}


def test_scope_is_never_left(vuln_scan):
    _, transport = vuln_scan
    hosts = {r.url.host for r in transport.requests}
    assert hosts == {"vuln.test"}
    paths = {r.url.path for r in transport.requests}
    assert "/logo.png" not in paths


def test_custom_user_agent_sent(vuln_scan):
    _, transport = vuln_scan
    assert all(r.headers["user-agent"].startswith("webscan-ai/") for r in transport.requests)
