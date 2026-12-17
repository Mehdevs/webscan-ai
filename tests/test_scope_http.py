from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from webscan_ai.http import HttpConfig, RateLimiter, ScopedClient, excerpt
from webscan_ai.scope import OutOfScopeError, Scope


def test_scope_allows_target_and_extra_hosts():
    scope = Scope("https://app.test/login", ["api.test", "*.cdn.test", "https://Admin.test/x"])
    assert scope.allows("https://app.test/anything")
    assert scope.allows("http://APP.test./")
    assert scope.allows("https://api.test/v1")
    assert scope.allows("https://img.cdn.test/a.png")
    assert scope.allows("https://admin.test/")
    assert not scope.allows("https://cdn.test/")
    assert not scope.allows("https://app.test.evil.com/")
    assert not scope.allows("https://evilapp.test/")
    assert not scope.allows("javascript:alert(1)")
    assert not scope.allows("ftp://app.test/")
    assert scope.describe() == ["admin.test", "api.test", "app.test", "*.cdn.test"]


@pytest.mark.parametrize("bad", ["app.test", "ftp://app.test", "/relative", ""])
def test_scope_rejects_non_absolute_targets(bad):
    with pytest.raises(ValueError):
        Scope(bad)


async def test_client_refuses_out_of_scope_requests():
    called = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request)
        return httpx.Response(200)

    client = ScopedClient(Scope("https://app.test/"), transport=httpx.MockTransport(handler))
    async with client:
        await client.get("https://app.test/ok")
        with pytest.raises(OutOfScopeError):
            await client.get("https://other.test/")
        with pytest.raises(OutOfScopeError):
            await client.get_prefix("https://other.test/.env")
    assert [str(r.url) for r in called] == ["https://app.test/ok"]
    assert client.requests_sent == 1


async def test_concurrency_cap_is_respected():
    in_flight = 0
    peak = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(200)

    client = ScopedClient(
        Scope("https://app.test/"),
        HttpConfig(rate=0, concurrency=3),
        transport=httpx.MockTransport(handler),
    )
    async with client:
        await asyncio.gather(*(client.get(f"https://app.test/{i}") for i in range(12)))
    assert peak == 3


async def test_rate_limiter_spaces_requests():
    limiter = RateLimiter(rate=50)
    start = time.monotonic()
    for _ in range(6):
        await limiter.wait()
    assert time.monotonic() - start >= 0.09


async def test_get_prefix_caps_download():
    served = 0

    async def chunks():
        nonlocal served
        for _ in range(100):
            served += 4096
            yield b"A" * 4096

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=chunks())

    client = ScopedClient(
        Scope("https://app.test/"), HttpConfig(rate=0), transport=httpx.MockTransport(handler)
    )
    async with client:
        resp, body = await client.get_prefix("https://app.test/backup.zip", limit=1000)
    assert resp.status_code == 200
    assert len(body) == 1000
    assert served < 100 * 4096


def test_excerpt_centers_on_marker():
    text = "x" * 2000 + "MARK" + "y" * 2000
    out = excerpt(text, "MARK", width=100)
    assert "MARK" in out and out.startswith("...") and out.endswith("...")
    assert excerpt("short", "absent") == "short"
