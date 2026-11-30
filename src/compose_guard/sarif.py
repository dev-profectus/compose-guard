"""SARIF 2.1.0 serializer for GitHub Code Scanning integration."""

from __future__ import annotations

from typing import Any

from compose_guard import __version__
from compose_guard.models import ScanReport, Severity

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def reports_to_sarif(reports: list[ScanReport]) -> dict[str, Any]:
    """Convert one or more ScanReport objects into a SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for report in reports:
        for finding in report.findings:
            if finding.rule_id not in rules_by_id:
                rules_by_id[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "help": {"text": f"{finding.remediation} ({finding.reference})"},
                    "properties": {
                        "tags": ["security", "docker-compose", finding.reference],
                        "security-severity": finding.severity.value,
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVEL[finding.severity],
                    "message": {
                        "text": f"[{finding.service}] {finding.detail} Fix: {finding.remediation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target.replace("\\", "/")},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "compose-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/dev-profectus/compose-guard",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }
