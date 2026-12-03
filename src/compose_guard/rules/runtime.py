"""Runtime isolation, resource limit, and healthcheck rules (CG009-CG012)."""

from __future__ import annotations

from typing import Any

from compose_guard.models import Finding, Severity


DANGEROUS_DEVICE_PREFIXES: tuple[str, ...] = (
    "/dev/mem",
    "/dev/kmem",
    "/dev/sd",
    "/dev/nvme",
    "/dev/vd",
    "/dev/disk",
    "/dev/kvm",
    "/dev/bus/usb",
)


def _dangerous_host_device(entry: Any) -> str | None:
    raw = str(entry).strip()
    if not raw:
        return None
    host_dev = raw.split(":", 1)[0].strip()
    if any(host_dev.startswith(prefix) for prefix in DANGEROUS_DEVICE_PREFIXES):
        return host_dev
    return None


def _has_memory_limit(cfg: dict[str, Any]) -> bool:
    if cfg.get("mem_limit"):
        return True
    deploy = cfg.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict) and limits.get("memory"):
                return True
    return False


def _has_healthcheck(cfg: dict[str, Any]) -> bool:
    hc = cfg.get("healthcheck")
    if not isinstance(hc, dict):
        return False
    return hc.get("disable") is not True


def check_runtime_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG009-CG012 runtime hardening rules for a single service."""
    findings: list[Finding] = []

    # CG009: Writable root filesystem
    if cfg.get("read_only") is not True:
        findings.append(
            Finding(
                rule_id="CG009",
                severity=Severity.MEDIUM,
                service=service,
                title="Container root filesystem is writable",
                detail="Without 'read_only: true', compromised apps can modify binaries on disk.",
                remediation="Set 'read_only: true' and use 'tmpfs' or named volumes for writes.",
                reference="CIS Docker Benchmark 5.12",
            )
        )

    # CG010: Missing memory limit
    if not _has_memory_limit(cfg):
        findings.append(
            Finding(
                rule_id="CG010",
                severity=Severity.LOW,
                service=service,
                title="Missing container memory limit",
                detail="Unbounded container memory can cause host-wide OOM denial of service.",
                remediation="Set 'mem_limit' or 'deploy.resources.limits.memory' for the service.",
                reference="CIS Docker Benchmark 5.10",
            )
        )

    # CG011: Shared host PID or IPC namespace
    shared_ns: list[str] = []
    if str(cfg.get("pid", "")).strip().lower() == "host":
        shared_ns.append("pid: host")
    if str(cfg.get("ipc", "")).strip().lower() == "host":
        shared_ns.append("ipc: host")
    if shared_ns:
        ns_str = ", ".join(shared_ns)
        findings.append(
            Finding(
                rule_id="CG011",
                severity=Severity.HIGH,
                service=service,
                title="Container shares host PID or IPC namespace",
                detail=f"Dangerous namespace sharing enabled: {ns_str}.",
                remediation="Remove 'pid: host' and 'ipc: host' to keep host processes isolated.",
                reference="CIS Docker Benchmark 5.15",
            )
        )

    # CG012: Missing container healthcheck
    if not _has_healthcheck(cfg):
        findings.append(
            Finding(
                rule_id="CG012",
                severity=Severity.LOW,
                service=service,
                title="Missing container healthcheck",
                detail="Without a healthcheck, orchestrators cannot detect wedged services.",
                remediation="Define a 'healthcheck' block with 'test', 'interval', and 'retries'.",
                reference="CIS Docker Benchmark 5.26",
            )
        )

    # CG016: Shared host UTS, Cgroup, or User namespace
    extra_ns: list[str] = []
    if str(cfg.get("uts", "")).strip().lower() == "host":
        extra_ns.append("uts: host")
    if str(cfg.get("cgroup", "")).strip().lower() == "host":
        extra_ns.append("cgroup: host")
    if str(cfg.get("userns_mode", "")).strip().lower() == "host":
        extra_ns.append("userns_mode: host")
    if extra_ns:
        extra_str = ", ".join(extra_ns)
        findings.append(
            Finding(
                rule_id="CG016",
                severity=Severity.HIGH,
                service=service,
                title="Container shares host UTS, Cgroup, or User namespace",
                detail=f"Dangerous host namespace sharing enabled: {extra_str}.",
                remediation="Remove 'uts: host', 'cgroup: host', and 'userns_mode: host'.",
                reference="CIS Docker Benchmark 5.16",
            )
        )

    # CG017: Dangerous host device passthrough
    devices = cfg.get("devices")
    if isinstance(devices, list):
        risky_devs = sorted(
            {d for item in devices if (d := _dangerous_host_device(item)) is not None}
        )
        if risky_devs:
            findings.append(
                Finding(
                    rule_id="CG017",
                    severity=Severity.HIGH,
                    service=service,
                    title="Dangerous host device passed directly into container",
                    detail=f"Sensitive host devices exposed: {', '.join(risky_devs)}.",
                    remediation="Remove direct host 'devices:' mounts unless strictly required.",
                    reference="CIS Docker Benchmark 5.17",
                )
            )

    return findings
