from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import __version__
from ..ai import AIReview
from ..models import Finding, ScanResult, Severity
from ..redact import redact
from .html import render_html
from .markdown import render_markdown

FORMATS = ("md", "json", "html")


def redacted_finding(f: Finding) -> dict[str, Any]:
    data = f.to_dict()
    for ev in data["evidence"]:
        ev["request"] = redact(ev["request"])
        ev["response"] = redact(ev["response"])
        ev["note"] = redact(ev["note"])
    return data


def rule_based_summary(result: ScanResult) -> str:
    counts = result.counts()
    serious = [f for f in result.sorted_findings() if f.severity.rank <= Severity.HIGH.rank]
    if not result.findings:
        return (
            f"No findings in {result.mode} mode across {len(result.urls)} crawled page(s). "
            + (
                "Active checks were not run (no --i-have-authorization)."
                if result.mode == "passive"
                else ""
            )
        ).strip()
    parts = [
        f"{len(result.findings)} finding(s) across {len(result.urls)} crawled page(s): "
        + ", ".join(f"{n} {s}" for s, n in counts.items() if n)
        + "."
    ]
    if serious:
        top = "; ".join(f.title for f in serious[:5])
        parts.append(f"Fix first: {top}.")
    else:
        parts.append(
            "Nothing directly exploitable for serious impact was found; remaining items are "
            "hardening."
        )
    if result.mode == "passive":
        parts.append("Only passive checks ran (no --i-have-authorization).")
    return " ".join(parts)


def build_report(
    result: ScanResult, ai: AIReview | None = None, ai_error: str | None = None
) -> dict[str, Any]:
    scan = result.to_dict()
    scan["findings"] = [redacted_finding(f) for f in result.sorted_findings()]
    return {
        "tool": "webscan-ai",
        "version": __version__,
        "summary": ai.executive_summary if ai else rule_based_summary(result),
        "summary_source": "ai" if ai else "rules",
        "scan": scan,
        "ai": ai.to_dict() if ai else None,
        "ai_error": ai_error,
    }


def write_reports(
    report: dict[str, Any], out_dir: Path, formats: tuple[str, ...] = FORMATS, stem: str = "report"
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    renderers = {
        "json": lambda r: json.dumps(r, indent=2, ensure_ascii=False),
        "md": render_markdown,
        "html": render_html,
    }
    for fmt in formats:
        path = out_dir / f"{stem}.{fmt}"
        path.write_text(renderers[fmt](report), encoding="utf-8")
        written.append(path)
    return written


__all__ = [
    "FORMATS",
    "build_report",
    "render_html",
    "render_markdown",
    "rule_based_summary",
    "write_reports",
]
