from __future__ import annotations

import re

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext

LISTING_RE = re.compile(
    r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]",
    re.I,
)
SENSITIVE_RE = re.compile(
    r"href=\"[^\"]+\.(sql|bak|old|zip|tar|gz|tgz|7z|env|key|pem|p12|kdbx|config|conf|log)\"", re.I
)


async def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for page in ctx.crawl.pages:
        if page.response.status_code != 200:
            continue
        text = page.response.text
        m = LISTING_RE.search(text)
        if not m:
            continue
        sensitive = sorted({s.group(0)[6:-1] for s in SENSITIVE_RE.finditer(text)})
        findings.append(
            Finding(
                rule="dir-listing",
                title="Directory listing enabled",
                severity=Severity.MEDIUM if sensitive else Severity.LOW,
                confidence=Confidence.HIGH,
                url=page.url,
                description=(
                    "The server lists directory contents, revealing files that were never "
                    "linked. "
                    + (
                        f"Interesting files are listed: {', '.join(sensitive[:10])}."
                        if sensitive
                        else "Nothing obviously sensitive is listed; impact is reconnaissance."
                    )
                ),
                remediation="Disable autoindex (nginx `autoindex off;`, Apache `Options -Indexes`).",
                evidence=[
                    Evidence(
                        format_request(page.response.request),
                        format_response(page.response, around=m.group(0)),
                    )
                ],
                cwe="CWE-548",
            )
        )
    return findings


CHECK = Check("listing", active=False, run=run, description="Directory listing on crawled pages")
