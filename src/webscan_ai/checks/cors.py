from __future__ import annotations

from urllib.parse import urlsplit

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext

EVIL_ORIGIN = "https://webscan-canary.invalid"


def _probe_origins(url: str) -> list[tuple[str, str]]:
    host = urlsplit(url).hostname or ""
    return [
        (EVIL_ORIGIN, "arbitrary origin reflected"),
        ("null", "`null` origin trusted (sandboxed iframes / data: URLs can send it)"),
        (f"https://{host}.webscan-canary.invalid", "suffix-matching origin validation"),
    ]


async def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    candidates = [ctx.target] + [
        p.url for p in ctx.crawl.pages if "json" in p.response.headers.get("content-type", "")
    ]
    seen: set[str] = set()
    for url in candidates[:10]:
        if url in seen:
            continue
        seen.add(url)
        for origin, why in _probe_origins(url):
            resp = await ctx.client.get(url, headers={"Origin": origin})
            acao = resp.headers.get("access-control-allow-origin", "")
            creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao != origin:
                continue
            if creds:
                sev, conf = Severity.HIGH, Confidence.HIGH
                impact = (
                    "Any website can read authenticated responses from this origin with the "
                    "victim's cookies: account data, CSRF tokens, API keys shown in the UI."
                )
            else:
                sev, conf = Severity.LOW, Confidence.MEDIUM
                impact = (
                    "Responses are readable cross-origin but without credentials, so only data "
                    "already public (or reachable via IP-based trust) is exposed."
                )
            findings.append(
                Finding(
                    rule="cors.misconfig",
                    title=f"CORS: {why}" + (" with credentials" if creds else ""),
                    severity=sev,
                    confidence=conf,
                    url=url,
                    description=impact,
                    remediation="Validate Origin against an exact allowlist; never reflect it, "
                    "never trust `null`, and only send Allow-Credentials for trusted origins.",
                    evidence=[Evidence(format_request(resp.request), format_response(resp), why)],
                    cwe="CWE-942",
                )
            )
            break
    return findings


CHECK = Check("cors", active=True, run=run, description="CORS origin reflection / null / suffix")
