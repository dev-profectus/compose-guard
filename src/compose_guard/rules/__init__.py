"""Rule registry and Compose file scanner."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace
from pathlib import Path
from typing import Any

from compose_guard.includes import follow_includes
from compose_guard.interpolation import InterpolationError
from compose_guard.models import SEVERITY_RANK, Finding, ScanReport
from compose_guard.parser import ComposeParseError, host_mounts_of, resolve_services
from compose_guard.rules.exposure import check_exposure_rules
from compose_guard.rules.mounts import check_mount_rules
from compose_guard.rules.privilege import LIFECYCLE_HOOKS, check_privilege_rules
from compose_guard.rules.runtime import check_runtime_rules
from compose_guard.rules.sources import check_source_files, extended_file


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
    _r("CG034", "MEDIUM", "Configuration from a file that was not scanned", "CWE-829"),
    _r("CG035", "HIGH", "Image build with access to the host", "CWE-250"),
    _r("CG036", "LOW", "Privileged host port published", "CIS 5.7"),
    _r("CG037", "LOW", "Default bridge network", "CIS 5.29"),
)


def _check_container(name: str, cfg: dict[str, Any]) -> list[Finding]:
    return [
        *check_privilege_rules(name, cfg),
        *check_exposure_rules(name, cfg),
        *check_runtime_rules(name, cfg),
        *check_mount_rules(name, cfg),
    ]


def _check_with_steps(name: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate a container and those its 'pre_start' steps run before it.

    A step inherits the container's settings and may override any of them, so only what the
    container itself does not already report is added.
    """
    findings = _check_container(name, cfg)
    steps = cfg.get("pre_start")
    if not isinstance(steps, list):
        return findings
    known = {(f.rule_id, f.detail) for f in findings}
    # CG033 already reports a privileged hook.
    inherited = {k: v for k, v in cfg.items() if k not in LIFECYCLE_HOOKS}
    for number, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            continue
        own = {k: v for k, v in step.items() if k != "privileged"}
        findings.extend(
            replace(f, detail=f"In 'pre_start' step {number}: {f.detail}")
            for f in _check_container(name, {**inherited, **own})
            if (f.rule_id, f.detail) not in known
        )
    return findings


def scan_compose_file(
    path: Path,
    ignore_rules: set[str] | None = None,
    ignore_services: dict[str, set[str]] | None = None,
    scanned: Collection[Path] = (),
) -> ScanReport:
    """Parse and evaluate all security rules against a Docker Compose file.

    ``scanned`` holds the resolved paths of the files scanned in the same run: CG034 does not
    report configuration that comes from them.
    """
    sources = follow_includes(path, scanned)
    try:
        host_mounts = host_mounts_of([source.document for source in sources])
    except InterpolationError as exc:
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc
    covered = {*scanned, *(source.path for source in sources)}
    global_ignored = {r.strip().upper() for r in (ignore_rules or set()) if r.strip()}
    svc_ignored = {
        svc: {r.strip().upper() for r in rules if r.strip()}
        for svc, rules in (ignore_services or {}).items()
    }

    raw: list[Finding] = []
    services = 0
    for source in sources:
        raw += check_source_files("include", [], source.path, covered, source.refused)
        # An included file that is also a target of this run gets a report of its own.
        if source.label and source.path in scanned:
            continue
        compose = resolve_services(source.document, host_mounts, source.path)
        containers = [*compose.services.items()]
        containers += [(f"jobs.{name}", cfg) for name, cfg in compose.jobs.items()]
        services += len(containers)
        for name, cfg in containers:
            found = _check_with_steps(name, cfg)
            found += check_source_files(name, extended_file(cfg), source.path, covered)
            if source.label:
                found = [
                    replace(f, detail=f"In included file '{source.label}': {f.detail}")
                    for f in found
                ]
            raw += found
    findings = [
        f for f in raw if f.rule_id not in global_ignored | svc_ignored.get(f.service, set())
    ]

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.service, f.rule_id))
    return ScanReport(
        target=str(path),
        services_scanned=services,
        findings=findings,
    )
