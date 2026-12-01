"""Rule registry and Compose file scanner."""

from __future__ import annotations

from pathlib import Path

from compose_guard.models import SEVERITY_RANK, Finding, ScanReport
from compose_guard.parser import load_compose_file
from compose_guard.rules.exposure import check_exposure_rules
from compose_guard.rules.privilege import check_privilege_rules
from compose_guard.rules.runtime import check_runtime_rules


def scan_compose_file(
    path: Path,
    ignore_rules: set[str] | None = None,
    ignore_services: dict[str, set[str]] | None = None,
) -> ScanReport:
    """Parse and evaluate all security rules against a Docker Compose file."""
    services = load_compose_file(path)
    global_ignored = {r.strip().upper() for r in (ignore_rules or set()) if r.strip()}
    svc_ignored = {
        svc: {r.strip().upper() for r in rules if r.strip()}
        for svc, rules in (ignore_services or {}).items()
    }
    findings: list[Finding] = []

    for service_name, service_cfg in services.items():
        raw_findings: list[Finding] = []
        raw_findings.extend(check_privilege_rules(service_name, service_cfg))
        raw_findings.extend(check_exposure_rules(service_name, service_cfg))
        raw_findings.extend(check_runtime_rules(service_name, service_cfg))
        excluded = global_ignored | svc_ignored.get(service_name, set())
        findings.extend(f for f in raw_findings if f.rule_id not in excluded)

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.service, f.rule_id))
    return ScanReport(
        target=str(path),
        services_scanned=len(services),
        findings=findings,
    )
