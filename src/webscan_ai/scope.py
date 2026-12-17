from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit


class OutOfScopeError(Exception):
    pass


def normalize_host(host: str) -> str:
    host = host.strip().lower()
    if "://" in host:
        host = urlsplit(host).hostname or ""
    return host.rstrip(".")


class Scope:
    """Host allowlist. Entries are exact hosts or `*.example.com` wildcards (subdomains only)."""

    def __init__(self, target: str, extra_hosts: Iterable[str] = ()) -> None:
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"target must be an absolute http(s) URL, got {target!r}")
        self.target = target
        self.hosts: set[str] = {normalize_host(parts.hostname)}
        self.wildcards: set[str] = set()
        for entry in extra_hosts:
            entry = normalize_host(entry) if not entry.strip().startswith("*.") else entry.strip()
            if entry.startswith("*."):
                self.wildcards.add(entry[2:].lower())
            elif entry:
                self.hosts.add(entry)

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        host = normalize_host(parts.hostname)
        if host in self.hosts:
            return True
        return any(host.endswith("." + w) for w in self.wildcards)

    def ensure(self, url: str) -> None:
        if not self.allows(url):
            raise OutOfScopeError(f"refusing out-of-scope request: {url}")

    def describe(self) -> list[str]:
        return sorted(self.hosts) + sorted(f"*.{w}" for w in self.wildcards)
