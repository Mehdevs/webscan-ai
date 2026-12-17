from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Evidence:
    request: str
    response: str
    note: str = ""


@dataclass
class Finding:
    rule: str
    title: str
    severity: Severity
    confidence: Confidence
    url: str
    description: str
    remediation: str
    evidence: list[Evidence] = field(default_factory=list)
    parameter: str | None = None
    cwe: str | None = None
    affected: list[str] = field(default_factory=list)
    dedup_scope: str = "url"

    @property
    def dedup_key(self) -> str:
        if self.dedup_scope == "host":
            from urllib.parse import urlsplit

            loc = urlsplit(self.url).netloc
            return f"{self.rule}|{loc}|{self.title}"
        return f"{self.rule}|{self.url}|{self.parameter or ''}|{self.title}"

    @property
    def id(self) -> str:
        digest = hashlib.sha1(self.dedup_key.encode(), usedforsecurity=False).hexdigest()[:8]
        return f"{self.rule}-{digest}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["id"] = self.id
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data.pop("dedup_scope")
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            rule=data["rule"],
            title=data["title"],
            severity=Severity(data["severity"]),
            confidence=Confidence(data["confidence"]),
            url=data["url"],
            description=data["description"],
            remediation=data["remediation"],
            evidence=[Evidence(**e) for e in data.get("evidence", [])],
            parameter=data.get("parameter"),
            cwe=data.get("cwe"),
            affected=list(data.get("affected", [])),
        )


@dataclass
class FormField:
    name: str
    value: str = ""
    type: str = "text"


@dataclass
class Form:
    action: str
    method: str
    fields: list[FormField]
    page: str

    @property
    def key(self) -> str:
        names = ",".join(sorted(f.name for f in self.fields))
        return f"{self.method}|{self.action}|{names}"


@dataclass
class ScanResult:
    target: str
    mode: str
    started_at: str
    finished_at: str
    urls: list[str]
    forms: list[Form]
    findings: list[Finding]
    requests_sent: int
    errors: list[str] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.severity.rank, f.rule, f.url))

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "requests_sent": self.requests_sent,
            "urls": self.urls,
            "forms": [asdict(f) for f in self.forms],
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
        }
