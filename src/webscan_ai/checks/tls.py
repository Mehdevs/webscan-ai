from __future__ import annotations

import asyncio
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext


@dataclass
class TlsInfo:
    protocol: str | None = None
    cipher: str | None = None
    not_after: datetime | None = None
    verify_error: str | None = None
    legacy_protocols: list[str] = field(default_factory=list)
    error: str | None = None


TlsProber = Callable[[str, int, float], TlsInfo]


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext) -> ssl.SSLSocket:
    sock = socket.create_connection((host, port), timeout=timeout)
    return ctx.wrap_socket(sock, server_hostname=host)


def probe_tls(host: str, port: int, timeout: float = 5.0) -> TlsInfo:
    info = TlsInfo()
    try:
        with _handshake(host, port, timeout, ssl.create_default_context()) as s:
            info.protocol = s.version()
            info.cipher = (s.cipher() or (None,))[0]
            cert = s.getpeercert()
            if cert and cert.get("notAfter"):
                ts = ssl.cert_time_to_seconds(cert["notAfter"])
                info.not_after = datetime.fromtimestamp(ts, tz=UTC)
    except ssl.SSLCertVerificationError as exc:
        info.verify_error = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError) as exc:
        info.error = f"{exc.__class__.__name__}: {exc}"
        return info

    for name, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy.check_hostname = False
        legacy.verify_mode = ssl.CERT_NONE
        try:
            legacy.minimum_version = version
            legacy.maximum_version = version
            legacy.set_ciphers("ALL:@SECLEVEL=0")
            with _handshake(host, port, timeout, legacy):
                info.legacy_protocols.append(name)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return info


def _finding(url: str, title: str, sev: Severity, desc: str, fix: str, note: str) -> Finding:
    return Finding(
        rule="tls",
        title=title,
        severity=sev,
        confidence=Confidence.HIGH,
        url=url,
        description=desc,
        remediation=fix,
        evidence=[Evidence(request=f"TLS handshake to {urlsplit(url).netloc}", response=note)],
        cwe="CWE-326",
        dedup_scope="host",
    )


def assess(url: str, info: TlsInfo, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(tz=UTC)
    findings: list[Finding] = []
    if info.error:
        return findings
    if info.verify_error:
        findings.append(
            _finding(
                url,
                "Invalid TLS certificate",
                Severity.MEDIUM,
                "Browsers show a warning; users who click through can be trivially MitM'd.",
                "Serve a certificate from a trusted CA matching the hostname (e.g. Let's Encrypt).",
                f"verification failed: {info.verify_error}",
            )
        )
    if info.not_after:
        days = (info.not_after - now).days
        if days < 0:
            findings.append(
                _finding(
                    url,
                    "TLS certificate expired",
                    Severity.MEDIUM,
                    "Expired certificate: browsers block the site or users click through.",
                    "Renew the certificate and automate renewal.",
                    f"notAfter={info.not_after.isoformat()}",
                )
            )
        elif days < 14:
            findings.append(
                _finding(
                    url,
                    "TLS certificate expires soon",
                    Severity.INFO,
                    f"Certificate expires in {days} days (availability risk, not security).",
                    "Automate renewal.",
                    f"notAfter={info.not_after.isoformat()}",
                )
            )
    if info.legacy_protocols:
        findings.append(
            _finding(
                url,
                f"Legacy TLS protocols enabled: {', '.join(info.legacy_protocols)}",
                Severity.LOW,
                "TLS 1.0/1.1 are deprecated. Practical attacks are hard; mainly a compliance issue.",
                "Allow TLS 1.2 and 1.3 only.",
                f"negotiated: {', '.join(info.legacy_protocols)}",
            )
        )
    return findings


async def run(ctx: CheckContext) -> list[Finding]:
    parts = urlsplit(ctx.target)
    has_password = any(f.type == "password" for form in ctx.crawl.forms for f in form.fields)
    if parts.scheme == "http":
        sev = Severity.MEDIUM if has_password else Severity.LOW
        return [
            _finding(
                ctx.target,
                "Site served over plain HTTP",
                sev,
                "Traffic is readable and modifiable by anyone on the network path."
                + (" A password form is submitted in cleartext." if has_password else ""),
                "Serve the site over HTTPS only and redirect HTTP to HTTPS with HSTS.",
                "target scheme is http://",
            )
        ]
    prober: TlsProber = ctx.extras.get("tls_prober", probe_tls)  # type: ignore[assignment]
    host = parts.hostname or ""
    port = parts.port or 443
    info = await asyncio.to_thread(prober, host, port, ctx.client.config.timeout)
    return assess(ctx.target, info)


CHECK = Check("tls", active=False, run=run, description="TLS certificate and protocol basics")
