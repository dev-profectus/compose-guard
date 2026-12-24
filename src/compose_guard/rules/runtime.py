"""Runtime isolation, resource, logging and healthcheck rules (CG009-CG023 subset)."""

from __future__ import annotations

import re
from typing import Any

from compose_guard.models import Finding, Severity
from compose_guard.parser import is_enabled
from compose_guard.short_syntax import normalize_host_path

DANGEROUS_DEVICE_PREFIXES: tuple[str, ...] = (
    "/dev/mem",
    "/dev/kmem",
    "/dev/port",
    "/dev/sd",
    "/dev/hd",
    "/dev/nvme",
    "/dev/mmcblk",
    "/dev/vd",
    "/dev/xvd",
    "/dev/dm-",
    "/dev/mapper",
    "/dev/md",
    "/dev/block",
    "/dev/disk",
    "/dev/kvm",
    "/dev/bus/usb",
)


# Kernel parameters that weaken host isolation or tune host-wide kernel behaviour.
DANGEROUS_SYSCTL_PREFIXES: tuple[str, ...] = ("kernel.", "fs.", "vm.", "net.core.")
_IP_FORWARDING_RE = re.compile(r"^net\.(?:ipv4\.ip_forward|ipv[46]\.conf\.[^.]+\.forwarding)$")


def _sysctl_keys(raw: Any) -> list[str]:
    """Normalize the map (key: value) and list ("key=value") forms of 'sysctls' into keys."""
    if isinstance(raw, dict):
        names = [str(k) for k in raw]
    elif isinstance(raw, list):
        names = [str(item).split("=", 1)[0] for item in raw]
    else:
        return []
    # The kernel also accepts the slash-separated form (net/ipv4/ip_forward).
    return [n.strip().lower().replace("/", ".") for n in names if n.strip()]


def _is_dangerous_sysctl(key: str) -> bool:
    return key.startswith(DANGEROUS_SYSCTL_PREFIXES) or bool(_IP_FORWARDING_RE.match(key))


def _dangerous_host_device(entry: Any) -> str | None:
    # The long syntax is a mapping; only its host side matters.
    if isinstance(entry, dict):
        entry = entry.get("source") or ""
    raw = str(entry).strip()
    if not raw:
        return None
    host_dev = raw.split(":", 1)[0].strip()
    path = normalize_host_path(host_dev)
    # The whole of /dev holds every device below.
    if path == "/dev" or path.startswith(DANGEROUS_DEVICE_PREFIXES):
        return host_dev
    return None


# "type major:minor access", or "a" alone for every device.
_DEVICE_RULE_RE = re.compile(r"^([abc])(?:\s+(\d+|\*):(\d+|\*)\s+([rwm]{1,3}))?$")
# Character devices of major 1 that are the host's memory: mem, kmem and port.
_MEMORY_MINORS: frozenset[str] = frozenset({"1", "2", "4", "*"})


def _dangerous_device_rule(entry: Any) -> str | None:
    """Return a cgroup device rule that opens every disk, every device or host memory."""
    raw = str(entry).strip()
    match = _DEVICE_RULE_RE.match(raw)
    if match is None:
        return None
    kind, major, minor, access = match.groups()
    if kind == "a":
        return raw
    # Without read or write the node can be created but not opened.
    if access is None or not set(access) & {"r", "w"}:
        return None
    if kind == "b" or major == "*" or (major == "1" and minor in _MEMORY_MINORS):
        return raw
    return None


# Docker reads zero as "no limit", with any unit.
_UNLIMITED_SIZE_RE = re.compile(r"^(?:-\d.*|0+(?:\.0*)?\s*[kmgtp]?i?b?)$", re.IGNORECASE)


def _bounded_memory(value: Any) -> bool:
    text = "" if value is None or isinstance(value, bool) else str(value).strip()
    return bool(text) and not _UNLIMITED_SIZE_RE.match(text)


def _has_memory_limit(cfg: dict[str, Any]) -> bool:
    if _bounded_memory(cfg.get("mem_limit")):
        return True
    deploy = cfg.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict) and _bounded_memory(limits.get("memory")):
                return True
    return False


def _positive_pids(value: Any) -> bool:
    """True when a pids limit is set and bounded (Docker treats 0 and -1 as unlimited)."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return value > 0
    text = str(value).strip()
    if not text:
        return False
    try:
        return int(text) > 0
    except ValueError:
        # Unresolved interpolation such as "${PIDS_LIMIT}": the value is externalized.
        return text.startswith("$")


def _positive_cpus(value: Any) -> bool:
    """True when a CPU cap is set and bounded (Docker treats 0 as unlimited)."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return value > 0
    text = str(value).strip()
    if not text:
        return False
    try:
        return float(text) > 0
    except ValueError:
        # Unresolved interpolation such as "${CPU_LIMIT}": the value is externalized.
        return text.startswith("$")


def _has_cpu_limit(cfg: dict[str, Any]) -> bool:
    # cpu_shares is only a relative weight and cpu_count is Windows-only: neither is a cap.
    if _positive_cpus(cfg.get("cpus")) or _positive_cpus(cfg.get("cpu_quota")):
        return True
    deploy = cfg.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict) and _positive_cpus(limits.get("cpus")):
                return True
    return False


def _has_pids_limit(cfg: dict[str, Any]) -> bool:
    if _positive_pids(cfg.get("pids_limit")):
        return True
    deploy = cfg.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict) and _positive_pids(limits.get("pids")):
                return True
    return False


def _has_healthcheck(cfg: dict[str, Any]) -> bool:
    hc = cfg.get("healthcheck")
    if not isinstance(hc, dict):
        return False
    if is_enabled(hc.get("disable")):
        return False
    test = hc.get("test")
    command = test[0] if isinstance(test, list) and test else test
    return str(command).strip().upper() != "NONE" if command is not None else True


# Drivers that hand logs to an external daemon or service: Compose cannot rotate them and
# rejects 'max-size' for them, so the rule does not apply.
EXTERNAL_LOG_DRIVERS: frozenset[str] = frozenset(
    {"syslog", "journald", "gelf", "fluentd", "awslogs", "splunk", "etwlogs", "gcplogs"}
)


def _has_bounded_logging(cfg: dict[str, Any]) -> bool:
    """True when logs cannot grow without limit on the host disk.

    Only 'max-size' enables rotation; 'max-file' on its own is ignored by Docker.
    """
    logging_cfg = cfg.get("logging")
    if not isinstance(logging_cfg, dict):
        return False
    driver = str(logging_cfg.get("driver") or "").strip().lower()
    if driver == "none" or driver in EXTERNAL_LOG_DRIVERS:
        return True
    options = logging_cfg.get("options")
    if not isinstance(options, dict):
        return False
    size = str(options.get("max-size") or "").strip()
    return bool(size) and not _UNLIMITED_SIZE_RE.match(size)


def check_runtime_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG009-CG012, CG016-CG019, CG021, CG023, CG027 and CG028 for a service."""
    findings: list[Finding] = []

    # CG009: Writable root filesystem
    if not is_enabled(cfg.get("read_only")):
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

    # CG032: device access by cgroup rule, with no 'devices' entry to show for it
    rules = cfg.get("device_cgroup_rules")
    if isinstance(rules, list):
        risky_rules = sorted({r for item in rules if (r := _dangerous_device_rule(item))})
        if risky_rules:
            findings.append(
                Finding(
                    rule_id="CG032",
                    severity=Severity.HIGH,
                    service=service,
                    title="Device cgroup rule opens disks or host memory",
                    detail=(
                        f"Broad device access granted: {', '.join(risky_rules)}. With the node "
                        "created inside the container, it reads or writes the host's devices."
                    ),
                    remediation="Remove the rule, or name the one device class it needs.",
                    reference="CIS Docker Benchmark 5.17",
                )
            )

    # CG018: Missing PIDs limit (fork bomb protection)
    if not _has_pids_limit(cfg):
        findings.append(
            Finding(
                rule_id="CG018",
                severity=Severity.LOW,
                service=service,
                title="Missing container PIDs limit",
                detail="Without a PIDs limit, a fork bomb can exhaust the host process table.",
                remediation="Set a positive 'pids_limit' or 'deploy.resources.limits.pids'.",
                reference="CIS Docker Benchmark 5.28",
            )
        )

    # CG019: Dangerous kernel sysctls
    risky_sysctls = sorted({k for k in _sysctl_keys(cfg.get("sysctls")) if _is_dangerous_sysctl(k)})
    if risky_sysctls:
        findings.append(
            Finding(
                rule_id="CG019",
                severity=Severity.HIGH,
                service=service,
                title="Dangerous kernel sysctls configured",
                detail=f"Service tunes sensitive kernel parameters: {', '.join(risky_sysctls)}.",
                remediation="Remove the 'sysctls' override or limit it to safe namespaced keys.",
                reference="CIS Docker Benchmark 5.2",
            )
        )

    # CG021: Missing CPU limit
    if not _has_cpu_limit(cfg):
        findings.append(
            Finding(
                rule_id="CG021",
                severity=Severity.LOW,
                service=service,
                title="Missing container CPU limit",
                detail="Without a CPU limit, one container can starve every other workload.",
                remediation="Set 'cpus' or 'deploy.resources.limits.cpus' for the service.",
                reference="CIS Docker Benchmark 5.11",
            )
        )

    # CG023: Unbounded container logs
    if not _has_bounded_logging(cfg):
        findings.append(
            Finding(
                rule_id="CG023",
                severity=Severity.LOW,
                service=service,
                title="Unbounded container logging",
                detail="Logs without rotation can fill the host disk and stop other services.",
                remediation="Set 'logging.options.max-size' (and 'max-file'), or driver 'none'.",
                reference="CIS Docker Benchmark 5.x",
            )
        )

    # CG027: OOM killer disabled
    if is_enabled(cfg.get("oom_kill_disable")):
        bounded = _has_memory_limit(cfg)
        findings.append(
            Finding(
                rule_id="CG027",
                severity=Severity.MEDIUM,
                service=service,
                title="OOM killer disabled for the container",
                detail=(
                    "With 'oom_kill_disable: true' the kernel kills host processes instead of "
                    "this container when memory runs out"
                    + ("." if bounded else ", and no memory limit caps it.")
                ),
                remediation="Remove 'oom_kill_disable' and set 'mem_limit' instead.",
                reference="CWE-400",
            )
        )

    # CG028: custom cgroup parent
    parent = str(cfg.get("cgroup_parent") or "").strip()
    if parent:
        findings.append(
            Finding(
                rule_id="CG028",
                severity=Severity.MEDIUM,
                service=service,
                title="Container placed under a custom cgroup parent",
                detail=(
                    f"'cgroup_parent: {parent}' moves the container out of Docker's own cgroup, "
                    "where the limits and accounting the daemon sets for it no longer apply."
                ),
                remediation="Remove 'cgroup_parent' and set limits on the service itself.",
                reference="CIS Docker Benchmark 5.24",
            )
        )

    return findings
