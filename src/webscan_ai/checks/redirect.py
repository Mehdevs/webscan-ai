from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext, InjectionPoint, for_each_point

CANARY_HOST = "webscan-canary.invalid"
PAYLOADS = [f"https://{CANARY_HOST}/", f"//{CANARY_HOST}/", f"/\\{CANARY_HOST}/"]
NAME_RE = re.compile(
    r"(^|_)(next|url|redirect|redirect_uri|redirect_url|return|returnto|return_to|returnurl|"
    r"goto|dest|destination|continue|target|redir|r|u|forward|callback)$",
    re.I,
)


def is_candidate(point: InjectionPoint) -> bool:
    value = point.original
    return bool(NAME_RE.search(point.name)) or value.startswith(("http://", "https://", "/"))


def _lands_on_canary(location: str, base: str) -> bool:
    resolved = urljoin(base, location.replace("\\", "/"))
    return (urlsplit(resolved).hostname or "").lower() == CANARY_HOST


async def _test_point(ctx: CheckContext, point: InjectionPoint) -> Finding | None:
    if not is_candidate(point):
        return None
    for payload in PAYLOADS:
        resp = await ctx.send(point, payload)
        location = resp.headers.get("location", "")
        if resp.is_redirect and location and _lands_on_canary(location, str(resp.url)):
            return Finding(
                rule="open-redirect",
                title=f"Open redirect via `{point.name}`",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                url=point.url,
                parameter=point.name,
                description=(
                    "The application redirects to an attacker-chosen external host. Alone this "
                    "is a phishing aid (trusted domain in the link). It becomes high impact only "
                    "when chained, e.g. stealing OAuth codes via a redirect_uri allowlisted on "
                    "this domain."
                ),
                remediation="Only redirect to relative paths or an allowlist of hosts; reject "
                "values starting with `//` or containing a scheme.",
                evidence=[
                    Evidence(
                        format_request(resp.request),
                        format_response(resp),
                        f"payload `{payload}` -> Location: {location}",
                    )
                ],
                cwe="CWE-601",
            )
    return None


async def run(ctx: CheckContext) -> list[Finding]:
    return await for_each_point(ctx, _test_point)


CHECK = Check("redirect", active=True, run=run, description="Open redirect via URL-like params")
