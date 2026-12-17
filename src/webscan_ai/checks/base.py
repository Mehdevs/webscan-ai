from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from ..crawler import CrawlResult
from ..http import ScopedClient
from ..models import Finding


@dataclass(frozen=True)
class InjectionPoint:
    method: str
    url: str
    params: tuple[tuple[str, str], ...]
    name: str
    location: str

    @property
    def original(self) -> str:
        return dict(self.params).get(self.name, "")

    @property
    def label(self) -> str:
        return f"{self.method} {self.url} [{self.location}:{self.name}]"


@dataclass
class CheckContext:
    target: str
    client: ScopedClient
    crawl: CrawlResult
    active: bool
    extras: dict[str, object] = field(default_factory=dict)

    def injection_points(self) -> list[InjectionPoint]:
        points: dict[tuple[str, str, str, str], InjectionPoint] = {}
        for url in self.crawl.parameterized_urls():
            parts = urlsplit(url)
            base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            params = tuple(parse_qsl(parts.query, keep_blank_values=True))
            for name, _ in params:
                points.setdefault(
                    ("GET", base, name, "query"), InjectionPoint("GET", base, params, name, "query")
                )
        for form in self.crawl.forms:
            params = tuple((f.name, f.value or _default_value(f.type)) for f in form.fields)
            location = "query" if form.method == "GET" else "body"
            for f in form.fields:
                if f.type in ("hidden",) and f.name.lower() in ("csrf", "csrf_token", "_token"):
                    continue
                key = (form.method, form.action, f.name, location)
                points.setdefault(
                    key, InjectionPoint(form.method, form.action, params, f.name, location)
                )
        return list(points.values())

    async def send(self, point: InjectionPoint, value: str) -> httpx.Response:
        params = [(k, value if k == point.name else v) for k, v in point.params]
        if point.location == "query":
            parts = urlsplit(point.url)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), ""))
            return await self.client.request(point.method, url)
        return await self.client.request(point.method, point.url, data=dict(params))


def _default_value(ftype: str) -> str:
    return {"email": "test@example.com", "number": "1", "url": "https://example.com"}.get(
        ftype, "test"
    )


@dataclass(frozen=True)
class Check:
    name: str
    active: bool
    run: Callable[[CheckContext], Awaitable[list[Finding]]]
    description: str = ""


async def for_each_point(
    ctx: CheckContext,
    test: Callable[[CheckContext, InjectionPoint], Awaitable[Finding | None]],
) -> list[Finding]:
    async def guarded(point: InjectionPoint) -> Finding | None:
        try:
            return await test(ctx, point)
        except httpx.HTTPError:
            return None

    results = await asyncio.gather(*(guarded(p) for p in ctx.injection_points()))
    return [r for r in results if r is not None]
