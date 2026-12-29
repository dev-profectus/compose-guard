"""Exposure, secret hygiene, Docker socket, and image pinning rules (CG005-CG008, CG029)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from compose_guard.interpolation import is_variable, resolve_defaults
from compose_guard.models import Finding, Severity
from compose_guard.parser import is_enabled, normalize_environment
from compose_guard.short_syntax import normalize_host_path, read_only_mode, split_short

WILDCARD_IPV4 = "0.0.0.0"  # nosec B104 - used for detection only, not socket binding
SENSITIVE_ENV_RE = re.compile(
    r"(PASS(WORD|WD)?|[A-Z0-9]_PWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
    re.IGNORECASE,
)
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
        parts = split_short(vol)
        if len(parts) < 2:
            return None
        source = parts[0].strip()
        read_only = read_only_mode(parts[2]) if len(parts) >= 3 else False
    elif isinstance(vol, dict):
        source = str(vol.get("source", "")).strip()
        flag = vol.get("read_only")
        # A variable without a default: the value is externalized.
        read_only = is_enabled(flag) or str(flag).startswith("$")
    else:
        return None
    if read_only or not source.startswith("/"):
        return None
    if normalize_host_path(source) not in SENSITIVE_HOST_PATHS:
        return None
    return source.rstrip("/") or "/"


# Host directories that hold a runtime socket: mounting them exposes the socket too.
RUNTIME_SOCKET_DIRS = frozenset(
    f"{run}{sub}"
    for run in ("/run", "/var/run")
    for sub in ("", "/docker", "/containerd", "/podman", "/crio", "/buildkit")
)
# The same for a rootless engine, which keeps its socket in the user's runtime directory.
_USER_RUNTIME_DIR_RE = re.compile(r"(?:/var)?/run/user(?:/\d+(?:/(?:docker|podman))?)?", re.ASCII)


def _runtime_socket_mount(vol: Any) -> str | None:
    """Return the runtime socket path if the volume mounts one (read-only or not)."""
    if isinstance(vol, str):
        parts = split_short(vol)
        if len(parts) < 2:
            return None
        candidates = [parts[0].strip(), parts[1].strip()]
    elif isinstance(vol, dict):
        candidates = [str(vol.get("source", "")).strip(), str(vol.get("target", "")).strip()]
    else:
        return None
    for path in candidates:
        if RUNTIME_SOCKET_RE.search(normalize_host_path(path)):
            return path
    source = normalize_host_path(candidates[0])
    if source in RUNTIME_SOCKET_DIRS or _USER_RUNTIME_DIR_RE.fullmatch(source):
        return candidates[0]
    return None


def _env_literal(val: str) -> str | None:
    """Return the literal that would reach the container, or None if fully externalized."""
    literal = resolve_defaults(val)
    return None if not literal or is_variable(literal) else literal


# "scheme://user:password@host": the password is what follows the user's colon.
_URL_PASSWORD_RE = re.compile(r"://[^\s/@:]*:([^\s/@]+)@")
_VARIABLE_RE = re.compile(r"\$(?:\{[^{}]*\}|[A-Za-z_][A-Za-z0-9_]*)", re.ASCII)


def _has_url_password(literal: str) -> bool:
    """True when a URL carries a password that is not itself a variable."""
    passwords = _URL_PASSWORD_RE.findall(_VARIABLE_RE.sub("$", literal))
    return any(password != "$" for password in passwords)  # nosec B105 - a placeholder


def _is_wildcard_ip(raw: Any) -> bool:
    """True when the host address is missing or means every interface, however written."""
    text = str(raw).strip().removeprefix("[").removesuffix("]")
    if not text:
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_unspecified


def _is_wildcard_port(port_entry: Any) -> str | None:
    if isinstance(port_entry, dict):
        host_ip = str(port_entry.get("host_ip") or "").strip()
        if not _is_wildcard_ip(host_ip):
            return None
        published = port_entry.get("published")
        if published:
            return f"{host_ip or WILDCARD_IPV4}:{published}"
        # Long syntax without "published": Docker picks a random host port on all interfaces.
        if port_entry.get("target"):
            return f"{host_ip or WILDCARD_IPV4}:<random>->{port_entry['target']}"
        return None

    raw = str(port_entry).strip()
    parts = split_short(raw)
    if len(parts) == 1:
        # Container-only short syntax ("8080"): random host port on all interfaces.
        return f"{WILDCARD_IPV4}:<random>->{raw}" if raw else None
    # The last two parts are ports; an IPv6 address before them has colons of its own.
    return raw if _is_wildcard_ip(":".join(parts[:-2])) else None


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


# Ports below 1024 that a public service is expected to use.
WEB_PORTS = frozenset({80, 443})


def _privileged_host_port(entry: Any) -> str | None:
    """Return the entry when it publishes a host port below 1024 other than 80 and 443."""
    if isinstance(entry, dict):
        published = str(entry.get("published") or "")
    else:
        parts = split_short(str(entry).strip())
        published = parts[-2] if len(parts) >= 2 else ""
    first, _, last = published.strip().partition("-")
    try:
        low, high = max(int(first), 1), min(int(last or first), 1023)
    except ValueError:
        return None
    if not any(port not in WEB_PORTS for port in range(low, high + 1)):
        return None
    if isinstance(entry, dict):
        return f"{published}->{entry.get('target')}"
    return str(entry).strip()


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
        if _has_url_password(val):
            hardcoded_keys.append(key)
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

    # CG036: privileged host port
    entries = ports if isinstance(ports := cfg.get("ports"), list) else []
    low_ports = sorted({m for e in entries if (m := _privileged_host_port(e)) is not None})
    if low_ports:
        findings.append(
            Finding(
                rule_id="CG036",
                severity=Severity.LOW,
                service=service,
                title="Privileged host port published",
                detail=f"Host ports below 1024 published: {', '.join(low_ports)}.",
                remediation="Publish a port above 1023, or put a reverse proxy in front.",
                reference="CIS Docker Benchmark 5.7",
            )
        )

    # CG037: the default bridge, which every container without a network of its own shares
    # ('default' is what the engine calls the same network).
    mode = str(cfg.get("network_mode", "")).strip().lower()
    if mode in ("bridge", "default"):
        findings.append(
            Finding(
                rule_id="CG037",
                severity=Severity.LOW,
                service=service,
                title="Container attached to the default bridge network",
                detail=f"'network_mode: {mode}' joins docker0, where containers reach each other.",
                remediation="Remove 'network_mode' and use a network of the project.",
                reference="CIS Docker Benchmark 5.29",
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
