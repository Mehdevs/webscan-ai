from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from ..http import format_request
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext

SECRET_KEY_RE = re.compile(
    r"^\s*[A-Z0-9_]*(PASS|SECRET|KEY|TOKEN|PWD|CREDENTIAL)[A-Z0-9_]*\s*=", re.M
)


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    validate: Callable[[bytes], bool]
    severity: Severity
    impact: str
    escalate: Callable[[bytes], bool] | None = None


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _not_html(data: bytes) -> bool:
    head = _text(data[:512]).lower()
    return "<html" not in head and "<!doctype" not in head


def _env(data: bytes) -> bool:
    lines = re.findall(r"^\s*[A-Z][A-Z0-9_]*\s*=", _text(data), re.M)
    return _not_html(data) and len(lines) >= 2


PROBES = [
    Probe(
        ".git/HEAD",
        "Exposed Git repository",
        lambda d: bool(re.match(rb"(ref: refs/|[0-9a-f]{40}\s*$)", d)),
        Severity.HIGH,
        "The full source code and commit history can be rebuilt (git-dumper), often including "
        "hard-coded secrets and removed credentials.",
    ),
    Probe(
        ".env",
        "Exposed environment file",
        _env,
        Severity.HIGH,
        "Environment files hold application configuration and usually credentials.",
        escalate=lambda d: bool(SECRET_KEY_RE.search(_text(d))),
    ),
    Probe(
        ".htpasswd",
        "Exposed .htpasswd",
        lambda d: bool(re.search(rb"^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)", d, re.M)),
        Severity.HIGH,
        "Password hashes for HTTP basic auth can be cracked offline.",
    ),
    *(
        Probe(
            name,
            "Exposed SQL dump",
            lambda d: _not_html(d) and bool(re.search(rb"CREATE TABLE|INSERT INTO", d, re.I)),
            Severity.CRITICAL,
            "A database dump is downloadable without authentication: user records, password "
            "hashes and business data.",
        )
        for name in ("backup.sql", "dump.sql", "db.sql", "database.sql")
    ),
    *(
        Probe(
            name,
            "Exposed backup archive",
            lambda d: d.startswith((b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf")),
            Severity.HIGH,
            "A site backup archive is downloadable: source code, configuration and secrets.",
        )
        for name in ("backup.zip", "backup.tar.gz", "site.zip", "www.zip")
    ),
    *(
        Probe(
            name,
            "Exposed source backup",
            lambda d: b"<?php" in d,
            Severity.HIGH,
            "A server-side source file is served as plain text, typically containing DB "
            "credentials.",
        )
        for name in ("config.php.bak", "wp-config.php.bak", "config.php~", "index.php.bak")
    ),
    Probe(
        "phpinfo.php",
        "phpinfo() page exposed",
        lambda d: b"<title>phpinfo()</title>" in d or (b"PHP Version" in d and b"phpinfo" in d),
        Severity.LOW,
        "Reveals versions, paths and environment variables; occasionally secrets in $_ENV.",
    ),
    Probe(
        ".DS_Store",
        "Exposed .DS_Store",
        lambda d: d.startswith(b"\x00\x00\x00\x01Bud1"),
        Severity.INFO,
        "Leaks file and folder names of the directory (recon only).",
    ),
]


def _directories(ctx: CheckContext, limit: int = 5) -> list[str]:
    dirs = [urljoin(ctx.target, "/")]
    for url in ctx.crawl.urls:
        path = urlsplit(url).path
        directory = path[: path.rfind("/") + 1] or "/"
        candidate = urljoin(url, directory)
        if candidate not in dirs:
            dirs.append(candidate)
    return dirs[:limit]


def _response_text(resp: httpx.Response, body: bytes) -> str:
    lines = [f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}"]
    lines += [f"{k}: {v}" for k, v in resp.headers.multi_items()]
    printable = _text(body[:400])
    if any(ch for ch in printable if ord(ch) < 9):
        printable = body[:48].hex(" ") + " ... (binary)"
    lines += ["", printable]
    return "\n".join(lines)


async def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for directory in _directories(ctx):
        _, soft = await ctx.client.get_prefix(urljoin(directory, secrets.token_hex(8) + ".txt"))
        for probe in PROBES:
            url = urljoin(directory, probe.path)
            try:
                resp, body = await ctx.client.get_prefix(url)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200 or not body or body == soft:
                continue
            if not probe.validate(body):
                continue
            sev = probe.severity
            impact = probe.impact
            if probe.escalate and probe.escalate(body):
                sev = Severity.CRITICAL
                impact += " Secret-looking keys (password/token/key) are present."
            findings.append(
                Finding(
                    rule="exposed-file",
                    title=f"{probe.title}: /{urlsplit(url).path.lstrip('/')}",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    url=url,
                    description=impact,
                    remediation="Remove the file from the web root and block dotfiles/backups at "
                    "the web server; rotate any credentials it contained.",
                    evidence=[Evidence(format_request(resp.request), _response_text(resp, body))],
                    cwe="CWE-538",
                )
            )
    return findings


CHECK = Check("exposed", active=True, run=run, description="Exposed .git, .env, dumps, backups")
