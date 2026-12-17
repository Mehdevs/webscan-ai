from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from . import __version__
from .ai import DEFAULT_EFFORT, DEFAULT_MODEL, AIReviewer, AIReviewError
from .checks import ALL_CHECKS
from .http import DEFAULT_USER_AGENT, HttpConfig
from .models import Severity
from .report import FORMATS, build_report, write_reports
from .scanner import ScanConfig, scan, select_checks

BANNER = "webscan-ai: only scan systems you own or have written permission to test."


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webscan",
        description="Scope-safe web vulnerability scanner with a pragmatic, AI-assisted report.",
    )
    p.add_argument("target", help="absolute base URL, e.g. https://staging.example.com/")
    p.add_argument(
        "--scope",
        action="append",
        default=[],
        metavar="HOST",
        help="extra in-scope host (repeatable, supports *.example.com)",
    )
    p.add_argument(
        "--i-have-authorization",
        dest="authorized",
        action="store_true",
        help="confirm written authorization; enables active checks",
    )
    p.add_argument("--only", help="comma-separated checks to run")
    p.add_argument("--skip", default="", help="comma-separated checks to skip")
    p.add_argument("--list-checks", action="store_true", help="list checks and exit")
    p.add_argument("--max-pages", type=int, default=100)
    p.add_argument("--depth", type=int, default=3)
    p.add_argument("--rate", type=float, default=10.0, help="max requests per second")
    p.add_argument("--concurrency", type=int, default=5, help="max in-flight requests")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--ai", action="store_true", help="triage findings with Claude")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"Claude model (default {DEFAULT_MODEL})")
    p.add_argument(
        "--effort", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"]
    )
    p.add_argument("-o", "--out", default="reports", help="output directory")
    p.add_argument("--format", default=",".join(FORMATS), help="comma list of md,json,html")
    p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        help="exit 2 if a finding at or above this severity exists (CI gating)",
    )
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--version", action="version", version=f"webscan-ai {__version__}")
    return p


def _split(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def main(argv: list[str] | None = None) -> int:
    if "--list-checks" in (argv if argv is not None else sys.argv[1:]):
        for c in ALL_CHECKS:
            print(f"{c.name:10} {'active ' if c.active else 'passive'}  {c.description}")
        return 0
    args = build_parser().parse_args(argv)

    def say(msg: str) -> None:
        if not args.quiet:
            print(f"[*] {msg}", file=sys.stderr)

    formats = tuple(_split(args.format))
    bad = [f for f in formats if f not in FORMATS]
    known = {c.name for c in ALL_CHECKS}
    unknown = [c for c in _split(args.only) + _split(args.skip) if c not in known]
    if bad or unknown:
        print(f"error: unknown format/check: {', '.join(bad + unknown)}", file=sys.stderr)
        return 1

    config = ScanConfig(
        target=args.target,
        scope_hosts=args.scope,
        authorized=args.authorized,
        max_pages=args.max_pages,
        max_depth=args.depth,
        http=HttpConfig(
            rate=args.rate,
            concurrency=args.concurrency,
            timeout=args.timeout,
            user_agent=args.user_agent,
            verify_tls=not args.insecure,
        ),
        only=_split(args.only) or None,
        skip=_split(args.skip),
    )
    say(BANNER)
    if not args.authorized:
        say("passive mode: active checks need --i-have-authorization")
    say("checks: " + ", ".join(c.name for c in select_checks(config)))
    try:
        result = asyncio.run(scan(config, progress=say))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    review, ai_error = None, None
    if args.ai:
        say(f"AI triage with {args.model} ...")
        try:
            review = AIReviewer(model=args.model, effort=args.effort).review(result)
        except AIReviewError as exc:
            ai_error = str(exc)
            say(f"AI triage failed, falling back to rule-based report: {exc}")

    report = build_report(result, review, ai_error)
    paths = write_reports(report, Path(args.out), formats)
    counts = result.counts()
    say("findings: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    for path in paths:
        say(f"wrote {path}")
    if not args.quiet:
        print(report["summary"])

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank <= threshold for f in result.findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
