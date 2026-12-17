"""Scan the bundled vulnerable test app in-process and write example reports to examples/."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.conftest import good_tls  # noqa: E402
from tests.vulnapp import BASE_URL, create_app  # noqa: E402

from webscan_ai.http import HttpConfig  # noqa: E402
from webscan_ai.report import build_report, write_reports  # noqa: E402
from webscan_ai.scanner import ScanConfig, scan  # noqa: E402


async def main() -> None:
    transport = httpx.ASGITransport(app=create_app(vulnerable=True), raise_app_exceptions=False)
    config = ScanConfig(BASE_URL, authorized=True, http=HttpConfig(rate=0))
    result = await scan(
        config, transport=transport, extras={"tls_prober": good_tls}, progress=print
    )
    for path in write_reports(build_report(result), ROOT / "examples", stem="demo-report"):
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    asyncio.run(main())
