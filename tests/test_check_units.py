from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from webscan_ai.checks import exposed, sqli, tls, xss
from webscan_ai.checks.headers import analyze_cookies, analyze_csp, analyze_headers
from webscan_ai.checks.tls import TlsInfo, assess
from webscan_ai.http import HttpConfig
from webscan_ai.models import Severity
from webscan_ai.scanner import ScanConfig, merge_findings, scan, select_checks

from .conftest import good_tls, run_scan


def _resp(url="https://a.test/", headers=None, html=True, status=200):
    h = {"content-type": "text/html"} if html else {"content-type": "application/json"}
    h.update(headers or {})
    return httpx.Response(status, headers=h, request=httpx.Request("GET", url))


@pytest.mark.parametrize(
    ("markup", "expected"),
    [
        ("<p>X</p>", "html"),
        ('<input value="X">', "attr-double"),
        ("<input value='X'>", "attr-single"),
        ("<input value=X>", "attr-unquoted"),
        ("<input X>", "tag"),
        ("<script>var a = 'X';</script>", "script"),
        ("<script>1</script><p>X</p>", "html"),
        ("<!-- X -->", "comment"),
        ("<textarea>X</textarea>", "rcdata"),
        ("<title>X</title>", "rcdata"),
    ],
)
def test_xss_context_detection(markup, expected):
    assert xss.detect_context(markup, markup.index("X")) == expected


def test_xss_breakout_rules():
    assert xss._breaks_out("html", "'\"</>")
    assert not xss._breaks_out("html", "&#x27;&quot;&lt;/&gt;")
    assert xss._breaks_out("attr-double", '"')
    assert not xss._breaks_out("attr-double", "&quot;'<>")
    assert xss._breaks_out("script", "</")
    assert not xss._breaks_out("script", "\\'\\\"\\u003c/\\u003e")
    assert xss._breaks_out("rcdata", "</")
    assert not xss._breaks_out("unknown", "</>")


def test_csp_strict_policy_passes_and_weak_fails():
    strict = _resp(
        headers={
            "content-security-policy": "script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'; object-src 'none'"
        }
    )
    assert analyze_csp("https://a.test/", strict) == []
    weak = _resp(headers={"content-security-policy": "img-src *"})
    (f,) = analyze_csp("https://a.test/", weak)
    assert "scripts are unrestricted" in f.description
    broad = _resp(headers={"content-security-policy": "default-src https: data:"})
    assert "overly broad" in analyze_csp("https://a.test/", broad)[0].description


def test_headers_not_required_on_plain_http_or_json():
    resp = _resp("http://a.test/api", headers={"x-content-type-options": "nosniff"}, html=False)
    assert analyze_headers("http://a.test/api", resp) == []


def test_cookie_flag_rules():
    url = "https://a.test/"
    resp = _resp(headers={})
    resp.headers.update({"set-cookie": "prefs=dark; Secure; HttpOnly; SameSite=None"})
    assert analyze_cookies(url, resp) == []
    resp = httpx.Response(
        200,
        headers=[
            ("set-cookie", "theme=1; Path=/"),
            ("set-cookie", "authtoken=x; Secure; SameSite=None"),
        ],
        request=httpx.Request("GET", url),
    )
    found = {f.parameter: f for f in analyze_cookies(url, resp)}
    assert found["theme"].severity is Severity.INFO
    assert found["authtoken"].severity is Severity.LOW
    assert "HttpOnly" in found["authtoken"].title
    resp = httpx.Response(
        200,
        headers=[("set-cookie", "sid=x; HttpOnly; SameSite=None")],
        request=httpx.Request("GET", "http://a.test/"),
    )
    (f,) = analyze_cookies("http://a.test/", resp)
    assert "SameSite=None without Secure" in f.title


def test_tls_assessment():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert assess("https://a.test/", TlsInfo(error="refused")) == []
    assert assess("https://a.test/", TlsInfo(not_after=now + timedelta(days=60)), now) == []
    titles = [
        f.title
        for f in assess(
            "https://a.test/",
            TlsInfo(
                verify_error="self signed",
                not_after=now - timedelta(days=1),
                legacy_protocols=["TLSv1"],
            ),
            now,
        )
    ]
    assert titles == [
        "Invalid TLS certificate",
        "TLS certificate expired",
        "Legacy TLS protocols enabled: TLSv1",
    ]
    soon = assess("https://a.test/", TlsInfo(not_after=now + timedelta(days=3)), now)
    assert soon[0].severity is Severity.INFO


async def test_plain_http_target_flagged_medium_with_password_form():
    app = httpx.MockTransport(
        lambda r: httpx.Response(200, html="<form method=post><input type=password name=p></form>")
    )
    result = await scan(
        ScanConfig("http://a.test/", http=HttpConfig(rate=0), only=["tls"]), transport=app
    )
    (f,) = result.findings
    assert f.title == "Site served over plain HTTP" and f.severity is Severity.MEDIUM


def test_probe_tls_handles_connection_errors():
    info = tls.probe_tls("127.0.0.1", 1, timeout=0.5)
    assert info.error


async def test_passive_mode_sends_no_probes():
    result, transport = await run_scan(True, authorized=False)
    assert result.mode == "passive"
    rules = {f.rule for f in result.findings}
    assert rules <= {"headers.missing", "cookies.flags", "csp.weak", "dir-listing", "tls"}
    assert "dir-listing" in rules
    paths = {r.url.path for r in transport.requests}
    assert not paths & {"/.git/HEAD", "/.env", "/backup.sql"}
    assert all("wsai" not in str(r.url) for r in transport.requests)
    assert all("origin" not in r.headers for r in transport.requests)


def test_check_selection():
    passive = {c.name for c in select_checks(ScanConfig("https://a.test/"))}
    assert passive == {"headers", "listing", "tls"}
    active = {
        c.name
        for c in select_checks(
            ScanConfig("https://a.test/", authorized=True, only=["xss", "tls"], skip=["tls"])
        )
    }
    assert active == {"xss"}


async def test_exposed_files_ignore_soft_404():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="APP=1\nOTHER=2\nref: refs/heads/main\n")

    result = await scan(
        ScanConfig("https://a.test/", authorized=True, http=HttpConfig(rate=0), only=["exposed"]),
        transport=httpx.MockTransport(handler),
    )
    assert result.findings == []


def test_exposed_validators_reject_html():
    env = next(p for p in exposed.PROBES if p.path == ".env")
    assert not env.validate(b"<!DOCTYPE html><html>A=1\nB=2</html>")
    assert env.validate(b"A=1\nB=2\n")
    archive = next(p for p in exposed.PROBES if p.path == "backup.zip")
    assert archive.validate(b"PK\x03\x04rest")
    assert "(binary)" in exposed._response_text(_resp(), b"PK\x03\x04\x00\x01")


async def test_sqli_ignores_dynamic_pages():
    rng = random.Random(1)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, html='<a href="/news?id=1">n</a>')
        noise = "".join(rng.choice("abcdef") for _ in range(400))
        return httpx.Response(200, html=f"<p>{noise}</p>")

    result = await scan(
        ScanConfig("https://a.test/", authorized=True, http=HttpConfig(rate=0), only=["sqli"]),
        transport=httpx.MockTransport(handler),
    )
    assert result.findings == []


def test_sqli_error_signatures():
    assert sqli.db_error("You have an error in your SQL syntax near")[0] == "MySQL"
    assert sqli.db_error("ORA-00933: SQL command not properly ended")[0] == "Oracle"
    assert sqli.db_error("SQLSTATE[42000]: Syntax error")[0] == "PDO"
    assert sqli.db_error("all good") is None


async def test_failing_check_is_reported_not_fatal(monkeypatch):
    from webscan_ai.checks import listing

    async def boom(ctx):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(listing, "CHECK", listing.CHECK.__class__("listing", False, boom))
    from webscan_ai import scanner

    monkeypatch.setattr(scanner, "ALL_CHECKS", [listing.CHECK])
    result = await scan(
        ScanConfig("https://a.test/", http=HttpConfig(rate=0)),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, html="ok")),
        extras={"tls_prober": good_tls},
    )
    assert result.errors == ["check listing failed: RuntimeError: kaboom"]


def test_merge_findings_collects_affected_urls():
    from webscan_ai.models import Confidence, Finding

    def f(url, scope="host"):
        return Finding(
            "headers.missing",
            "Missing X",
            Severity.INFO,
            Confidence.HIGH,
            url,
            "d",
            "r",
            dedup_scope=scope,
        )

    merged = merge_findings(
        [f("https://a.test/1"), f("https://a.test/2"), f("https://a.test/2"), f("https://b.test/")]
    )
    assert len(merged) == 2
    assert merged[0].affected == ["https://a.test/2"]
