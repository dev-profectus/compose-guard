"""Data models and security scoring logic for compose-guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Finding severity levels ordered from lowest to highest impact."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}

SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Finding:
    """Represents a single security finding on a Compose service."""

    rule_id: str
    severity: Severity
    service: str
    title: str
    detail: str
    remediation: str
    reference: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "service": self.service,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "reference": self.reference,
        }


@dataclass
class ScanReport:
    """Aggregated scan results for a single Compose file."""

    target: str
    services_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_PENALTY[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    def has_at_least(self, threshold: Severity) -> bool:
        min_rank = SEVERITY_RANK[threshold]
        return any(SEVERITY_RANK[f.severity] >= min_rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "services_scanned": self.services_scanned,
            "score": self.score,
            "grade": self.grade,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
