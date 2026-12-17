from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .scope import Scope

DEFAULT_USER_AGENT = "webscan-ai/0.1 (+authorized security testing)"
EXCERPT_BYTES = 600


@dataclass
class HttpConfig:
    rate: float = 10.0
    concurrency: int = 5
    timeout: float = 10.0
    user_agent: str = DEFAULT_USER_AGENT
    verify_tls: bool = True
    max_body: int = 2_000_000


class RateLimiter:
    def __init__(self, rate: float) -> None:
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if not self.interval:
            return
        async with self._lock:
            now = time.monotonic()
            delay = self._next - now
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            await asyncio.sleep(delay)


class ScopedClient:
    """Every request goes through scope enforcement, the rate limiter and the concurrency cap."""

    def __init__(
        self,
        scope: Scope,
        config: HttpConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.scope = scope
        self.config = config or HttpConfig()
        self._limiter = RateLimiter(self.config.rate)
        self._sem = asyncio.Semaphore(max(1, self.config.concurrency))
        self.requests_sent = 0
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=self.config.timeout,
            verify=self.config.verify_tls,
            follow_redirects=False,
            headers={"User-Agent": self.config.user_agent},
        )

    async def __aenter__(self) -> ScopedClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        self.scope.ensure(url)
        async with self._sem:
            await self._limiter.wait()
            self.requests_sent += 1
            return await self._client.request(method, url, **kwargs)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def get_prefix(self, url: str, limit: int = 65536) -> tuple[httpx.Response, bytes]:
        """GET that never downloads more than `limit` bytes (backups can be gigabytes)."""
        self.scope.ensure(url)
        async with self._sem:
            await self._limiter.wait()
            self.requests_sent += 1
            async with self._client.stream("GET", url) as response:
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_raw():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= limit:
                        break
                return response, b"".join(chunks)[:limit]


def format_request(request: httpx.Request) -> str:
    lines = [f"{request.method} {request.url.raw_path.decode(errors='replace')} HTTP/1.1"]
    lines.append(f"Host: {request.url.netloc.decode(errors='replace')}")
    for name, value in request.headers.items():
        if name.lower() in ("host", "accept-encoding", "connection", "content-length"):
            continue
        lines.append(f"{name}: {value}")
    body = request.content
    if body:
        lines.append("")
        lines.append(body[:EXCERPT_BYTES].decode(errors="replace"))
    return "\n".join(lines)


def format_response(response: httpx.Response, around: str | None = None) -> str:
    lines = [f"HTTP/1.1 {response.status_code} {response.reason_phrase}"]
    for name, value in response.headers.multi_items():
        lines.append(f"{name}: {value}")
    text = response.text
    if text:
        lines.append("")
        lines.append(excerpt(text, around))
    return "\n".join(lines)


def excerpt(text: str, around: str | None = None, width: int = EXCERPT_BYTES) -> str:
    if around:
        idx = text.find(around)
        if idx >= 0:
            start = max(0, idx - width // 3)
            end = min(len(text), idx + len(around) + width // 2)
            prefix = "..." if start else ""
            suffix = "..." if end < len(text) else ""
            return prefix + text[start:end] + suffix
    return text[:width] + ("..." if len(text) > width else "")
