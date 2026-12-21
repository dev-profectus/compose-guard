"""Exposure, secret hygiene, Docker socket, and image pinning rules (CG005-CG008, CG029)."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from compose_guard.models import Finding, Severity
from compose_guard.parser import normalize_environment

WILDCARD_IPV4 = "0.0.0.0"  # nosec B104 - used for detection only, not socket binding
SENSITIVE_ENV_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
    re.IGNORECASE,
)
# Full-value interpolation: $VAR, ${VAR}, ${VAR:?err}, ${VAR:-default}, ${VAR:+alt}.
ENV_BARE_VAR_RE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")
ENV_INTERPOLATION_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])(.*))?\}$", re.S)
# Container runtime API sockets / named pipes: any access (even ':ro') grants host root.
RUNTIME_SOCKET_RE = re.compile(
    r"(?:^|[/\\])(?:docker|containerd|podman|crio|cri-dockerd|buildkitd)\.sock(?:\.raw)?$"
    r"|pipe[/\\]docker_engine$",
    re.IGNORECASE,
)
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


# Host directories that hold a runtime socket: mounting them exposes the socket too.
RUNTIME_SOCKET_DIRS = frozenset(
    f"{run}{sub}"
    for run in ("/run", "/var/run")
    for sub in ("", "/docker", "/containerd", "/podman", "/crio", "/buildkit")
)


def _runtime_socket_mount(vol: Any) -> str | None:
    """Return the runtime socket path if the volume mounts one (read-only or not)."""
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) < 2:
            return None
        candidates = [parts[0].strip(), parts[1].strip()]
    elif isinstance(vol, dict):
        candidates = [str(vol.get("source", "")).strip(), str(vol.get("target", "")).strip()]
    else:
        return None
    for path in candidates:
        if RUNTIME_SOCKET_RE.search(path.rstrip("/")):
            return path
    source = posixpath.normpath(candidates[0]) if candidates[0].startswith("/") else ""
    return candidates[0] if source in RUNTIME_SOCKET_DIRS else None


def _env_literal(val: str) -> str | None:
    """Return the literal that would reach the container, or None if fully externalized."""
    if ENV_BARE_VAR_RE.match(val):
        return None
    match = ENV_INTERPOLATION_RE.match(val)
    if not match:
        return val
    op, fallback = match.group(2), match.group(3)
    if op is None or op.endswith("?"):
        return None
    # ${VAR:-default} / ${VAR-default} / ${VAR:+alt} / ${VAR+alt}: evaluate the literal.
    return _env_literal(fallback) if fallback else None


def _is_wildcard_port(port_entry: Any) -> str | None:
    if isinstance(port_entry, dict):
        host_ip = str(port_entry.get("host_ip", "")).strip()
        if host_ip not in ("", WILDCARD_IPV4, "::"):
            return None
        published = port_entry.get("published")
        if published:
            return f"{host_ip or WILDCARD_IPV4}:{published}"
        # Long syntax without "published": Docker picks a random host port on all interfaces.
        if port_entry.get("target"):
            return f"{host_ip or WILDCARD_IPV4}:<random>->{port_entry['target']}"
        return None

    raw = str(port_entry).strip()
    parts = raw.split(":")
    if len(parts) == 1 and raw:
        # Container-only short syntax ("8080"): random host port on all interfaces.
        return f"{WILDCARD_IPV4}:<random>->{raw}"
    if len(parts) == 2:
        return raw
    if len(parts) == 3 and parts[0] in ("", WILDCARD_IPV4):
        return raw
    if raw.startswith("[::]:"):
        return raw
    return None


SSH_PORT = 22


def _covers_ssh(container_port: Any) -> bool:
    """True when a container port, or a range of them, includes TCP 22."""
    text = str(container_port).strip().lower()
    text, _, protocol = text.partition("/")
    if protocol not in ("", "tcp"):
        return False
    first, _, last = text.partition("-")
    try:
        return int(first) <= SSH_PORT <= int(last or first)
    except ValueError:
        return False


def _ssh_port(entry: Any) -> str | None:
    """Return the entry when it publishes or announces container port 22."""
    if isinstance(entry, dict):
        return str(entry.get("target")) if _covers_ssh(entry.get("target")) else None
    raw = str(entry).strip()
    # "[::1]:2222:22" and "127.0.0.1:2222:22/tcp" both end with the container port.
    return raw if _covers_ssh(raw.rsplit(":", 1)[-1]) else None


def _ssh_ports(cfg: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key in ("ports", "expose"):
        entries = cfg.get(key)
        if isinstance(entries, list):
            found.extend(m for e in entries if (m := _ssh_port(e)) is not None)
    return sorted(set(found))


def check_exposure_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG005-CG008 exposure, secret, socket, and image tag rules."""
    findings: list[Finding] = []

    # CG005: container runtime socket mount (':ro' does not restrict API calls)
    volumes = cfg.get("volumes")
    sockets = (
        sorted({m for v in volumes if (m := _runtime_socket_mount(v)) is not None})
        if isinstance(volumes, list)
        else []
    )
    if sockets:
        findings.append(
            Finding(
                rule_id="CG005",
                severity=Severity.CRITICAL,
                service=service,
                title="Container runtime socket mounted",
                detail=(
                    f"Runtime API socket mounted: {', '.join(sockets)}. Even ':ro' allows "
                    "full API access, i.e. root-level host control."
                ),
                remediation="Remove the socket mount or use a filtering socket proxy.",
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
    for key, raw_val in env_map.items():
        val = _env_literal(raw_val.strip()) if raw_val else None
        if not val:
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

    # CG029: SSH port published or exposed
    ssh = _ssh_ports(cfg)
    if ssh:
        findings.append(
            Finding(
                rule_id="CG029",
                severity=Severity.MEDIUM,
                service=service,
                title="SSH port published by the container",
                detail=(
                    f"Container port 22 is declared as: {', '.join(ssh)}. A shell server inside "
                    "a container is a second way in that images do not patch or audit."
                ),
                remediation="Drop the port; use 'docker exec' or the host's own SSH instead.",
                reference="CIS Docker Benchmark 5.6",
            )
        )

    return findings
