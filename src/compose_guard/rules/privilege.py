"""Privilege escalation and runtime hardening rules (CG001-CG004, CG014-CG022, CG035)."""

from __future__ import annotations

import re
from typing import Any

from compose_guard.models import Finding, Severity
from compose_guard.parser import is_enabled, normalize_str_list

DANGEROUS_CAPABILITIES: set[str] = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",  # open_by_handle_at() host file read ("Shocker" breakout)
    "SYS_RAWIO",
    "SYS_BOOT",
    "BPF",
    "PERFMON",
}


def _capabilities(raw: object) -> set[str]:
    """Normalize a cap_add/cap_drop list into upper-case names without the CAP_ prefix."""
    return {c.strip().upper().removeprefix("CAP_") for c in normalize_str_list(raw)}


# Commands Compose runs inside the container, or in one before it, on its lifecycle.
LIFECYCLE_HOOKS: tuple[str, ...] = ("post_start", "pre_start", "pre_stop")


def _privileged_hooks(cfg: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for name in LIFECYCLE_HOOKS:
        steps = cfg.get(name)
        if isinstance(steps, list) and any(
            isinstance(step, dict) and is_enabled(step.get("privileged")) for step in steps
        ):
            found.append(name)
    return found


# The engine reads an ID with Go's Atoi: "00" and "+0" are root as well.
_ROOT_ID_RE = re.compile(r"[+-]?0+", re.ASCII)


def _canonical_id(raw: object) -> str:
    text = str(raw).strip().lower()
    return "0" if _ROOT_ID_RE.fullmatch(text) else text


# Host groups that grant root-equivalent access to files, devices or the container runtime.
PRIVILEGED_GROUPS: frozenset[str] = frozenset(
    {"0", "root", "docker", "wheel", "sudo", "disk", "shadow", "adm"}
)


def _privileged_build(cfg: dict[str, Any]) -> list[str]:
    """Settings of 'build' that give the build's RUN steps access to the host."""
    build = cfg.get("build")
    if not isinstance(build, dict):
        return []
    found: list[str] = []
    if is_enabled(build.get("privileged")):
        found.append("privileged: true")
    asked = {e.strip().lower() for e in normalize_str_list(build.get("entitlements"))}
    found += [f"entitlements: {e}" for e in ("security.insecure", "network.host") if e in asked]
    if str(build.get("network", "")).strip().lower() == "host":
        found.append("network: host")
    return found


def check_privilege_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate the privilege rules (see the module docstring) for a single service."""
    findings: list[Finding] = []

    # CG001: privileged: true
    if is_enabled(cfg.get("privileged")):
        findings.append(
            Finding(
                rule_id="CG001",
                severity=Severity.CRITICAL,
                service=service,
                title="Container runs in privileged mode",
                detail="'privileged: true' disables isolation and grants full host access.",
                remediation="Remove 'privileged: true' and grant only minimal capabilities.",
                reference="CIS Docker Benchmark 5.4",
            )
        )

    # CG031: Compose mounts the engine API socket and its credentials by itself
    if is_enabled(cfg.get("use_api_socket")):
        findings.append(
            Finding(
                rule_id="CG031",
                severity=Severity.CRITICAL,
                service=service,
                title="Container engine API socket handed to the container",
                detail=(
                    "'use_api_socket: true' mounts the engine socket and your registry "
                    "credentials: the container can start a privileged one and own the host."
                ),
                remediation="Remove 'use_api_socket', or put a restricted socket proxy in between.",
                reference="CIS Docker Benchmark 5.31",
            )
        )

    # CG033: a hook runs privileged even when the service itself does not
    if hooks := _privileged_hooks(cfg):
        findings.append(
            Finding(
                rule_id="CG033",
                severity=Severity.HIGH,
                service=service,
                title="Lifecycle hook runs with extended privileges",
                detail=f"'privileged: true' on: {', '.join(sorted(hooks))}.",
                remediation="Drop 'privileged' from the hook; grant only what it needs.",
                reference="CIS Docker Benchmark 5.4",
            )
        )

    # CG002: network_mode: host
    if str(cfg.get("network_mode", "")).strip().lower() == "host":
        findings.append(
            Finding(
                rule_id="CG002",
                severity=Severity.HIGH,
                service=service,
                title="Container shares host network namespace",
                detail="'network_mode: host' exposes host interfaces and bypasses isolation.",
                remediation="Use an isolated bridge network and bind specific ports to 127.0.0.1.",
                reference="CIS Docker Benchmark 5.9",
            )
        )

    # CG003: dangerous Linux capabilities
    risky_caps = sorted(_capabilities(cfg.get("cap_add")) & DANGEROUS_CAPABILITIES)
    if risky_caps:
        findings.append(
            Finding(
                rule_id="CG003",
                severity=Severity.HIGH,
                service=service,
                title="Dangerous Linux capabilities added",
                detail=f"Service adds high-risk capabilities: {', '.join(risky_caps)}.",
                remediation="Use 'cap_drop: [ALL]' and add only strictly required caps.",
                reference="CIS Docker Benchmark 5.3",
            )
        )

    # CG004: missing no-new-privileges
    sec_opts = [opt.strip().lower() for opt in normalize_str_list(cfg.get("security_opt"))]
    # Docker accepts the bare flag "no-new-privileges" as equivalent to ":true".
    nnp_enabled = {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}
    if not nnp_enabled.intersection(sec_opts):
        findings.append(
            Finding(
                rule_id="CG004",
                severity=Severity.MEDIUM,
                service=service,
                title="Missing no-new-privileges security option",
                detail="Container processes could escalate privileges via setuid/setgid.",
                remediation="Add 'security_opt: [no-new-privileges:true]' to the service.",
                reference="CIS Docker Benchmark 5.25",
            )
        )

    # CG014: unconfined seccomp or AppArmor profile
    unconfined = [
        opt
        for opt in sec_opts
        if opt
        in (
            "seccomp:unconfined",
            "seccomp=unconfined",
            "apparmor:unconfined",
            "apparmor=unconfined",
            "label:disable",
            "label=disable",
            "systempaths=unconfined",
        )
    ]
    if unconfined:
        findings.append(
            Finding(
                rule_id="CG014",
                severity=Severity.HIGH,
                service=service,
                title="Seccomp, AppArmor, SELinux or /proc masking disabled",
                detail=f"Service disables kernel confinement: {', '.join(unconfined)}.",
                remediation="Remove the override and keep the default confinement profiles.",
                reference="CIS Docker Benchmark 5.21",
            )
        )

    # CG015: explicit root user override (user: root / 0 / 0:0)
    raw_user = str(cfg.get("user", "")).strip().lower()
    if raw_user:
        uid_part = _canonical_id(raw_user.split(":", 1)[0])
        if uid_part in ("0", "root"):
            findings.append(
                Finding(
                    rule_id="CG015",
                    severity=Severity.HIGH,
                    service=service,
                    title="Container explicitly configured to run as root",
                    detail=f"Service sets 'user: {cfg.get('user')}', overriding non-root defaults.",
                    remediation="Run with a non-root UID/GID (e.g. '10001:10001').",
                    reference="CIS Docker Benchmark 4.1",
                )
            )

    # CG020: capabilities not dropped (least privilege requires cap_drop: [ALL])
    if "ALL" not in _capabilities(cfg.get("cap_drop")):
        findings.append(
            Finding(
                rule_id="CG020",
                severity=Severity.MEDIUM,
                service=service,
                title="Default Linux capabilities not dropped",
                detail="Without 'cap_drop: [ALL]' the container keeps the default capability set.",
                remediation="Add 'cap_drop: [ALL]' and re-add only required caps with 'cap_add'.",
                reference="CIS Docker Benchmark 5.3",
            )
        )

    # CG022: supplementary membership in a privileged host group
    group_add = cfg.get("group_add")
    groups = group_add if isinstance(group_add, list) else []
    risky_groups = sorted({_canonical_id(g) for g in groups} & PRIVILEGED_GROUPS)
    if risky_groups:
        findings.append(
            Finding(
                rule_id="CG022",
                severity=Severity.HIGH,
                service=service,
                title="Privileged host group added to the container",
                detail=f"'group_add' grants privileged groups: {', '.join(risky_groups)}.",
                remediation="Remove it from 'group_add' or use a dedicated unprivileged GID.",
                reference="CWE-250",
            )
        )

    # CG035: the image build runs with host access, before the container ever starts
    if build_access := _privileged_build(cfg):
        findings.append(
            Finding(
                rule_id="CG035",
                severity=Severity.HIGH,
                service=service,
                title="Image build runs with access to the host",
                detail=f"'build' sets {', '.join(build_access)}: its RUN steps reach the host.",
                remediation="Remove them from 'build' and build the image without host access.",
                reference="CWE-250",
            )
        )

    return findings
