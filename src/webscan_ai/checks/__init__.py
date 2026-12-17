from __future__ import annotations

from . import cors, exposed, headers, listing, redirect, sqli, tls, xss
from .base import Check, CheckContext, InjectionPoint

ALL_CHECKS: list[Check] = [
    headers.CHECK,
    listing.CHECK,
    tls.CHECK,
    cors.CHECK,
    exposed.CHECK,
    redirect.CHECK,
    xss.CHECK,
    sqli.CHECK,
]
CHECKS_BY_NAME = {c.name: c for c in ALL_CHECKS}

__all__ = ["ALL_CHECKS", "CHECKS_BY_NAME", "Check", "CheckContext", "InjectionPoint"]
