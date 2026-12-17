from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from .checks import ALL_CHECKS, Check, CheckContext
from .crawler import Crawler
from .http import HttpConfig, ScopedClient
from .models import Finding, ScanResult
from .scope import Scope


@dataclass
class ScanConfig:
    target: str
    scope_hosts: list[str] = field(default_factory=list)
    authorized: bool = False
    max_pages: int = 100
    max_depth: int = 3
    http: HttpConfig = field(default_factory=HttpConfig)
    only: list[str] | None = None
    skip: list[str] = field(default_factory=list)


def select_checks(config: ScanConfig) -> list[Check]:
    checks = [c for c in ALL_CHECKS if config.authorized or not c.active]
    if config.only:
        checks = [c for c in checks if c.name in config.only]
    return [c for c in checks if c.name not in config.skip]


def merge_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for f in findings:
        existing = merged.get(f.dedup_key)
        if existing is None:
            merged[f.dedup_key] = f
        elif f.url != existing.url and f.url not in existing.affected:
            existing.affected.append(f.url)
    return list(merged.values())


Progress = Callable[[str], None]


async def scan(
    config: ScanConfig,
    transport: httpx.AsyncBaseTransport | None = None,
    extras: dict[str, object] | None = None,
    progress: Progress | None = None,
) -> ScanResult:
    say = progress or (lambda _msg: None)
    scope = Scope(config.target, config.scope_hosts)
    started = datetime.now(tz=UTC)
    checks = select_checks(config)
    async with ScopedClient(scope, config.http, transport=transport) as client:
        say(f"crawling {config.target} (scope: {', '.join(scope.describe())})")
        crawl = await Crawler(client, config.max_pages, config.max_depth).crawl(config.target)
        say(f"crawled {len(crawl.pages)} pages, {len(crawl.forms)} forms")
        ctx = CheckContext(
            target=config.target,
            client=client,
            crawl=crawl,
            active=config.authorized,
            extras=extras or {},
        )
        errors = list(crawl.errors)

        async def run_check(check: Check) -> list[Finding]:
            try:
                found = await check.run(ctx)
                say(f"check {check.name}: {len(found)} raw finding(s)")
                return found
            except Exception as exc:
                errors.append(f"check {check.name} failed: {exc.__class__.__name__}: {exc}")
                return []

        results = await asyncio.gather(*(run_check(c) for c in checks))
        sent = client.requests_sent

    findings = merge_findings([f for group in results for f in group])
    return ScanResult(
        target=config.target,
        mode="active" if config.authorized else "passive",
        started_at=started.isoformat(timespec="seconds"),
        finished_at=datetime.now(tz=UTC).isoformat(timespec="seconds"),
        urls=crawl.urls,
        forms=crawl.forms,
        findings=findings,
        requests_sent=sent,
        errors=errors,
    )
