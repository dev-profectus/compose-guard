"""Privilege escalation and container runtime hardening rules (CG001-CG004, CG014-CG015, CG020)."""

from __future__ import annotations

from typing import Any

from compose_guard.models import Finding, Severity
from compose_guard.parser import normalize_str_list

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


def check_privilege_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG001-CG004, CG014-CG015 and CG020 privilege rules for a single service."""
    findings: list[Finding] = []

    # CG001: privileged: true
    if cfg.get("privileged") is True:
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
        uid_part = raw_user.split(":", 1)[0].strip()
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

    return findings
