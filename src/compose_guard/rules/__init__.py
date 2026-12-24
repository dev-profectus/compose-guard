"""Rule registry and Compose file scanner."""

from __future__ import annotations

from pathlib import Path

from compose_guard.models import SEVERITY_RANK, Finding, ScanReport
from compose_guard.parser import load_compose_file
from compose_guard.rules.exposure import check_exposure_rules
from compose_guard.rules.mounts import check_mount_rules
from compose_guard.rules.privilege import check_privilege_rules
from compose_guard.rules.runtime import check_runtime_rules


def _r(rule_id: str, severity: str, title: str, reference: str) -> dict[str, str]:
    return {"id": rule_id, "severity": severity, "title": title, "reference": reference}


RULE_CATALOG: tuple[dict[str, str], ...] = (
    _r("CG001", "CRITICAL", "Privileged container mode", "CIS 5.4"),
    _r("CG002", "HIGH", "Host network namespace", "CIS 5.9"),
    _r("CG003", "HIGH", "Dangerous Linux capabilities", "CIS 5.3"),
    _r("CG004", "MEDIUM", "Missing no-new-privileges", "CIS 5.25"),
    _r("CG005", "CRITICAL", "Container runtime socket mount", "CIS 5.31"),
    _r("CG006", "MEDIUM", "Wildcard 0.0.0.0 port binding", "CIS 5.13"),
    _r("CG007", "HIGH", "Hardcoded secret in environment", "CWE-798"),
    _r("CG008", "LOW", "Mutable :latest or untagged image", "CWE-1104"),
    _r("CG009", "MEDIUM", "Writable container root filesystem", "CIS 5.12"),
    _r("CG010", "LOW", "Missing container memory limit", "CIS 5.10"),
    _r("CG011", "HIGH", "Shared host PID or IPC namespace", "CIS 5.15"),
    _r("CG012", "LOW", "Missing container healthcheck", "CIS 5.26"),
    _r("CG013", "CRITICAL", "Writable sensitive host mount", "CIS 5.5"),
    _r("CG014", "HIGH", "Unconfined seccomp, AppArmor or SELinux", "CIS 5.21"),
    _r("CG015", "HIGH", "Explicit root user override", "CIS 4.1"),
    _r("CG016", "HIGH", "Shared host UTS/Cgroup/User namespace", "CIS 5.16"),
    _r("CG017", "HIGH", "Dangerous host device passthrough", "CIS 5.17"),
    _r("CG018", "LOW", "Missing container PIDs limit", "CIS 5.28"),
    _r("CG019", "HIGH", "Dangerous kernel sysctls", "CIS 5.2"),
    _r("CG020", "MEDIUM", "Missing cap_drop ALL", "CIS 5.3"),
    _r("CG021", "LOW", "Missing container CPU limit", "CIS 5.11"),
    _r("CG022", "HIGH", "Privileged supplementary group", "CWE-250"),
    _r("CG023", "LOW", "Unbounded container logging", "CIS 5.x"),
    _r("CG024", "CRITICAL", "Host credential mount", "CWE-200"),
    _r("CG025", "LOW", "tmpfs without noexec/nosuid", "CIS 5.12"),
    _r("CG026", "MEDIUM", "Shared mount propagation", "CIS 5.19"),
    _r("CG027", "MEDIUM", "OOM killer disabled", "CWE-400"),
    _r("CG028", "MEDIUM", "Custom cgroup parent", "CIS 5.24"),
    _r("CG029", "MEDIUM", "SSH port published", "CIS 5.6"),
    _r("CG030", "HIGH", "Engine data or kernel modules mounted", "CIS 5.5"),
    _r("CG031", "CRITICAL", "Engine API socket handed over by Compose", "CIS 5.31"),
    _r("CG032", "HIGH", "Device cgroup rule opens disks or host memory", "CIS 5.17"),
    _r("CG033", "HIGH", "Privileged lifecycle hook", "CIS 5.4"),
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
        raw_findings.extend(check_mount_rules(service_name, service_cfg))
        excluded = global_ignored | svc_ignored.get(service_name, set())
        findings.extend(f for f in raw_findings if f.rule_id not in excluded)

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.service, f.rule_id))
    return ScanReport(
        target=str(path),
        services_scanned=len(services),
        findings=findings,
    )
