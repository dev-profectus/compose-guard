"""Exposure, secret hygiene, Docker socket, and image pinning rules (CG005-CG008)."""

from __future__ import annotations

import re
from typing import Any

from compose_guard.models import Finding, Severity
from compose_guard.parser import normalize_environment

WILDCARD_IPV4 = "0.0.0.0"  # nosec B104 - used for detection only, not socket binding
SENSITIVE_ENV_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
    re.IGNORECASE,
)
ENV_SUBSTITUTION_RE = re.compile(r"^\$\{[^}]+\}$|^\$[A-Za-z_][A-Za-z0-9_]*$")
NON_SECRET_ENV_SUFFIX_RE = re.compile(
    r"_(FILE|PATH|HINT|ENABLED|ALLOWED|REQUIRED)$",
    re.IGNORECASE,
)
BOOLEAN_LITERALS = frozenset({"true", "false", "yes", "no", "on", "off", "0", "1"})
SENSITIVE_HOST_PATHS = frozenset({"/", "/etc", "/proc", "/sys", "/root", "/boot", "/dev"})


def _writable_sensitive_host_mount(vol: Any) -> str | None:
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) < 2:
            return None
        raw_src = parts[0].strip()
        if not raw_src.startswith("/"):
            return None
        src = raw_src.rstrip("/") or "/"
        mode = parts[2].lower() if len(parts) >= 3 else "rw"
        if src in SENSITIVE_HOST_PATHS and "ro" not in mode.split(","):
            return src
        return None
    if isinstance(vol, dict):
        raw_src = str(vol.get("source", "")).strip()
        if not raw_src.startswith("/"):
            return None
        src = raw_src.rstrip("/") or "/"
        if src in SENSITIVE_HOST_PATHS and not bool(vol.get("read_only", False)):
            return src
    return None


def _is_writable_docker_sock(vol: Any) -> bool:
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) < 2:
            return False
        if "docker.sock" not in parts[0] and "docker.sock" not in parts[1]:
            return False
        mode = parts[2].lower() if len(parts) >= 3 else "rw"
        return "ro" not in mode.split(",")
    if isinstance(vol, dict):
        src = str(vol.get("source", ""))
        tgt = str(vol.get("target", ""))
        if "docker.sock" not in src and "docker.sock" not in tgt:
            return False
        return not bool(vol.get("read_only", False))
    return False


def _is_wildcard_port(port_entry: Any) -> str | None:
    if isinstance(port_entry, dict):
        host_ip = str(port_entry.get("host_ip", "")).strip()
        published = port_entry.get("published")
        if published and host_ip in ("", WILDCARD_IPV4, "::"):
            return f"{host_ip or WILDCARD_IPV4}:{published}"
        return None

    raw = str(port_entry).strip()
    parts = raw.split(":")
    if len(parts) == 2:
        return raw
    if len(parts) == 3 and parts[0] in ("", WILDCARD_IPV4):
        return raw
    if raw.startswith("[::]:"):
        return raw
    return None


def check_exposure_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG005-CG008 exposure, secret, socket, and image tag rules."""
    findings: list[Finding] = []

    # CG005: writable Docker socket mount
    volumes = cfg.get("volumes")
    if isinstance(volumes, list) and any(_is_writable_docker_sock(v) for v in volumes):
        findings.append(
            Finding(
                rule_id="CG005",
                severity=Severity.CRITICAL,
                service=service,
                title="Docker socket mounted read-write",
                detail="Mounting /var/run/docker.sock writable grants root-level host control.",
                remediation="Mount the socket read-only (':ro') or use a socket proxy.",
                reference="CIS Docker Benchmark 5.31",
            )
        )

    # CG006: wildcard port binding (0.0.0.0)
    ports = cfg.get("ports")
    if isinstance(ports, list):
        wildcard_ports = [p for entry in ports if (p := _is_wildcard_port(entry)) is not None]
        if wildcard_ports:
            findings.append(
                Finding(
                    rule_id="CG006",
                    severity=Severity.MEDIUM,
                    service=service,
                    title="Port published on all network interfaces",
                    detail=f"Ports bound to all interfaces: {', '.join(wildcard_ports)}.",
                    remediation="Bind internal ports to '127.0.0.1' behind a reverse proxy.",
                    reference="CIS Docker Benchmark 5.13",
                )
            )

    # CG007: hardcoded secrets in environment
    env_map = normalize_environment(cfg.get("environment"))
    hardcoded_keys: list[str] = []
    for key, val in env_map.items():
        if not val or ENV_SUBSTITUTION_RE.match(val):
            continue
        if NON_SECRET_ENV_SUFFIX_RE.search(key) or val.strip().lower() in BOOLEAN_LITERALS:
            continue
        if SENSITIVE_ENV_RE.search(key):
            hardcoded_keys.append(key)
    if hardcoded_keys:
        keys_str = ", ".join(sorted(hardcoded_keys))
        findings.append(
            Finding(
                rule_id="CG007",
                severity=Severity.HIGH,
                service=service,
                title="Potential hardcoded secret in environment",
                detail=f"Literal value found for sensitive keys: {keys_str}.",
                remediation="Use 'env_file: .env' (chmod 600), secrets, or '${VAR}' syntax.",
                reference="CWE-798",
            )
        )

    # CG013: sensitive host directories mounted read-write
    if isinstance(volumes, list):
        bad_mounts = sorted(
            {m for v in volumes if (m := _writable_sensitive_host_mount(v)) is not None}
        )
        if bad_mounts:
            findings.append(
                Finding(
                    rule_id="CG013",
                    severity=Severity.CRITICAL,
                    service=service,
                    title="Sensitive host directory mounted read-write",
                    detail=f"Writable sensitive host paths mounted: {', '.join(bad_mounts)}.",
                    remediation="Mount host directories read-only (':ro') or narrow scope.",
                    reference="CIS Docker Benchmark 5.5",
                )
            )

    # CG008: mutable :latest or unpinned image tag
    image = str(cfg.get("image", "")).strip()
    if image:
        is_digest = "@sha256:" in image
        last_segment = image.rsplit("/", 1)[-1]
        has_tag = ":" in last_segment
        tag = last_segment.split(":", 1)[1] if has_tag else "latest"
        if not is_digest and tag == "latest":
            findings.append(
                Finding(
                    rule_id="CG008",
                    severity=Severity.LOW,
                    service=service,
                    title="Image uses mutable ':latest' or untagged reference",
                    detail=f"Image '{image}' is not pinned to a specific version or digest.",
                    remediation="Pin an explicit version tag (e.g. ':2.5.12') or digest.",
                    reference="CWE-1104",
                )
            )

    return findings
