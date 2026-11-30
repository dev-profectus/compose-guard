"""Rule registry and Compose file scanner."""

from __future__ import annotations

from pathlib import Path

from compose_guard.models import SEVERITY_RANK, Finding, ScanReport
from compose_guard.parser import load_compose_file
from compose_guard.rules.exposure import check_exposure_rules
from compose_guard.rules.privilege import check_privilege_rules


def scan_compose_file(path: Path) -> ScanReport:
    """Parse and evaluate all security rules against a Docker Compose file."""
    services = load_compose_file(path)
    findings: list[Finding] = []

    for service_name, service_cfg in services.items():
        findings.extend(check_privilege_rules(service_name, service_cfg))
        findings.extend(check_exposure_rules(service_name, service_cfg))

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.service, f.rule_id))
    return ScanReport(
        target=str(path),
        services_scanned=len(services),
        findings=findings,
    )
