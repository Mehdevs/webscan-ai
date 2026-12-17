from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from webscan_ai.checks.tls import TlsInfo
from webscan_ai.http import HttpConfig
from webscan_ai.scanner import ScanConfig, scan

from .vulnapp import BASE_URL, create_app


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return await self.inner.handle_async_request(request)


def good_tls(host: str, port: int, timeout: float) -> TlsInfo:
    return TlsInfo(
        protocol="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        not_after=datetime.now(tz=UTC) + timedelta(days=90),
    )


def transport_for(vulnerable: bool) -> RecordingTransport:
    return RecordingTransport(
        httpx.ASGITransport(app=create_app(vulnerable), raise_app_exceptions=False)
    )


async def run_scan(vulnerable: bool, authorized: bool = True, **kwargs):
    transport = transport_for(vulnerable)
    config = ScanConfig(
        target=BASE_URL,
        authorized=authorized,
        http=HttpConfig(rate=0, concurrency=10),
        **kwargs,
    )
    result = await scan(config, transport=transport, extras={"tls_prober": good_tls})
    return result, transport


@pytest.fixture(scope="session")
def vuln_scan():
    import asyncio

    return asyncio.run(run_scan(True))


@pytest.fixture(scope="session")
def safe_scan():
    import asyncio

    return asyncio.run(run_scan(False))


def by_rule(result, rule: str):
    return [f for f in result.findings if f.rule == rule]
