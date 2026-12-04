"""SARIF 2.1.0 serializer for GitHub Code Scanning integration."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import quote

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

# GitHub Code Scanning expects a numeric CVSS-like string for "security-severity".
SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}

SRCROOT = "%SRCROOT%"


def artifact_location(target: str, base_dir: Path | None = None) -> dict[str, str]:
    """Return a SARIF artifactLocation relative to the workspace (cwd) when possible."""
    base = Path(os.path.abspath(base_dir or Path.cwd()))
    path = Path(os.path.abspath(target))
    try:
        rel = path.relative_to(base)
    except ValueError:
        return {"uri": path.as_uri()}
    return {"uri": quote(rel.as_posix()), "uriBaseId": SRCROOT}


def reports_to_sarif(
    reports: list[ScanReport], base_dir: Path | None = None
) -> dict[str, Any]:
    """Convert one or more ScanReport objects into a SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for report in reports:
        location = artifact_location(report.target, base_dir)
        for finding in report.findings:
            if finding.rule_id not in rules_by_id:
                rules_by_id[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "help": {"text": f"{finding.remediation} ({finding.reference})"},
                    "properties": {
                        "tags": ["security", "docker-compose", finding.reference],
                        "security-severity": SECURITY_SEVERITY[finding.severity],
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
                                "artifactLocation": location,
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
