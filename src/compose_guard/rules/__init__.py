"""Rule registry and Compose file scanner."""

from __future__ import annotations

from pathlib import Path

from compose_guard.models import SEVERITY_RANK, Finding, ScanReport
from compose_guard.parser import load_compose_file
from compose_guard.rules.exposure import check_exposure_rules
from compose_guard.rules.privilege import check_privilege_rules
from compose_guard.rules.runtime import check_runtime_rules

RULE_CATALOG: tuple[dict[str, str], ...] = (
    {"id": "CG001", "severity": "CRITICAL", "title": "Privileged container mode", "reference": "CIS 5.4"},
    {"id": "CG002", "severity": "HIGH", "title": "Host network namespace", "reference": "CIS 5.9"},
    {"id": "CG003", "severity": "HIGH", "title": "Dangerous Linux capabilities", "reference": "CIS 5.3"},
    {"id": "CG004", "severity": "MEDIUM", "title": "Missing no-new-privileges", "reference": "CIS 5.25"},
    {"id": "CG005", "severity": "CRITICAL", "title": "Writable Docker socket mount", "reference": "CIS 5.31"},
    {"id": "CG006", "severity": "MEDIUM", "title": "Wildcard 0.0.0.0 port binding", "reference": "CIS 5.13"},
    {"id": "CG007", "severity": "HIGH", "title": "Hardcoded secret in environment", "reference": "CWE-798"},
    {"id": "CG008", "severity": "LOW", "title": "Mutable :latest or untagged image", "reference": "CWE-1104"},
    {"id": "CG009", "severity": "MEDIUM", "title": "Writable container root filesystem", "reference": "CIS 5.12"},
    {"id": "CG010", "severity": "LOW", "title": "Missing container memory limit", "reference": "CIS 5.10"},
    {"id": "CG011", "severity": "HIGH", "title": "Shared host PID or IPC namespace", "reference": "CIS 5.15"},
    {"id": "CG012", "severity": "LOW", "title": "Missing container healthcheck", "reference": "CIS 5.26"},
    {"id": "CG013", "severity": "CRITICAL", "title": "Writable sensitive host mount", "reference": "CIS 5.5"},
    {"id": "CG014", "severity": "HIGH", "title": "Unconfined seccomp or AppArmor", "reference": "CIS 5.21"},
    {"id": "CG015", "severity": "HIGH", "title": "Explicit root user override", "reference": "CIS 4.1"},
    {"id": "CG016", "severity": "HIGH", "title": "Shared host UTS/Cgroup/User namespace", "reference": "CIS 5.16"},
)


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