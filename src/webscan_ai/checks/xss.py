from __future__ import annotations

import re
import secrets

import httpx

from ..http import format_request, format_response
from ..models import Confidence, Evidence, Finding, Severity
from .base import Check, CheckContext, InjectionPoint, for_each_point

PROBE_SUFFIX = "'\"</>"


def make_canary() -> str:
    return "wsai" + secrets.token_hex(4)


def detect_context(text: str, index: int) -> str:
    """Classify the markup context at `index` from what precedes it."""
    before = text[:index]
    lower = before.lower()
    if lower.rfind("<script") > lower.rfind("</script"):
        return "script"
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment"
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:
        tag = before[lt:]
        dq, sq = tag.count('"'), tag.count("'")
        if dq % 2 == 1:
            return "attr-double"
        if sq % 2 == 1:
            return "attr-single"
        if re.search(r"=\s*$", tag):
            return "attr-unquoted"
        return "tag"
    for tag in ("textarea", "title"):
        if lower.rfind("<" + tag) > lower.rfind("</" + tag):
            return "rcdata"
    return "html"


def _breaks_out(context: str, reflected: str) -> bool:
    if context == "html":
        return "<" in reflected and ">" in reflected
    if context == "attr-double":
        return '"' in reflected
    if context == "attr-single":
        return "'" in reflected
    if context in ("attr-unquoted", "tag"):
        return ">" in reflected or '"' in reflected
    if context == "script":
        return "</" in reflected or (
            ('"' in reflected or "'" in reflected) and "\\" not in reflected
        )
    if context == "comment":
        return ">" in reflected
    if context == "rcdata":
        return "</" in reflected
    return False


def _reflections(text: str, canary: str) -> list[int]:
    return [m.start() for m in re.finditer(re.escape(canary), text)]


async def _test_point(ctx: CheckContext, point: InjectionPoint) -> Finding | None:
    canary = make_canary()
    resp = await ctx.send(point, canary)
    if "html" not in resp.headers.get("content-type", "").lower():
        return None
    positions = _reflections(resp.text, canary)
    if not positions:
        return None
    contexts = {detect_context(resp.text, i) for i in positions}

    end = "wsaiend" + canary[4:]
    probe = canary + PROBE_SUFFIX + end
    probe_resp: httpx.Response = await ctx.send(point, probe)
    text = probe_resp.text
    for match in re.finditer(re.escape(canary) + r"(.{0,60}?)" + re.escape(end), text, re.S):
        context = detect_context(text, match.start())
        reflected = match.group(1)
        if not _breaks_out(context, reflected):
            continue
        strong = context in ("html", "attr-double", "attr-single", "attr-unquoted", "tag", "rcdata")
        return Finding(
            rule="xss.reflected",
            title=f"Reflected XSS in `{point.name}` ({context} context)",
            severity=Severity.HIGH if strong else Severity.MEDIUM,
            confidence=Confidence.HIGH if strong else Confidence.MEDIUM,
            url=point.url,
            parameter=point.name,
            description=(
                f"Input from `{point.name}` is reflected unencoded in a {context} context: the "
                f"characters `{PROBE_SUFFIX}` come back as-is, so markup/script can be injected. "
                "An attacker who gets a victim to open a crafted link runs JavaScript in the "
                "victim's session on this origin."
            ),
            remediation="Contextually output-encode (HTML entity / attribute / JS string "
            "escaping) via the template engine's auto-escaping; add a nonce-based CSP as "
            "defence in depth.",
            evidence=[
                Evidence(
                    format_request(probe_resp.request),
                    format_response(probe_resp, around=canary),
                    f"probe `{probe}`; contexts seen: {', '.join(sorted(contexts))}",
                )
            ],
            cwe="CWE-79",
        )
    return None


async def run(ctx: CheckContext) -> list[Finding]:
    return await for_each_point(ctx, _test_point)


CHECK = Check("xss", active=True, run=run, description="Context-aware reflected XSS canaries")
