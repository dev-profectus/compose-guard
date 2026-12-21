"""Host credential mounts, tmpfs hardening and mount propagation rules (CG024-CG026, CG030)."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from compose_guard.models import Finding, Severity

CREDENTIAL_DIRS: frozenset[str] = frozenset({".ssh", ".aws", ".gnupg", ".kube"})
CREDENTIAL_FILES: frozenset[str] = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/passwd"})
_DRIVE_RE = re.compile(r"^[A-Za-z]:(?=[\\/])")
# Directories that hold credentials somewhere below them; their other subdirectories are fine.
CREDENTIAL_TREES: frozenset[str] = frozenset({"/", "/etc", "/root", "/home", "/Users"})
# A whole user home, however it is written.
_HOME_DIR_RE = re.compile(
    r"~|\$HOME|\$\{HOME(?::?[-?][^}]*)?\}|(?:[A-Za-z]:)?/(?:home|Users)(?:/[^/]+)?"
)


def _split_mount(raw: str) -> list[str]:
    """Split "source:target[:mode]", keeping "${VAR:-x}" and Windows drive letters whole."""
    drive = _DRIVE_RE.match(raw)
    prefix = drive.group(0) if drive else ""
    parts = [prefix]
    depth = 0
    for index in range(len(prefix), len(raw)):
        char = raw[index]
        if char == "{" and index and raw[index - 1] == "$":
            depth += 1
        elif char == "}" and depth:
            depth -= 1
        if char == ":" and not depth:
            parts.append("")
        else:
            parts[-1] += char
    return parts


def _is_credential_path(source: str) -> bool:
    path = posixpath.normpath(source.strip().replace("\\", "/"))
    if path.startswith("//"):
        path = path[1:]
    if path in CREDENTIAL_FILES or path in CREDENTIAL_TREES or _HOME_DIR_RE.fullmatch(path):
        return True
    segments = path.split("/")
    if CREDENTIAL_DIRS.intersection(segments):
        return True
    # The Docker client directory holds registry credentials in config.json. A project's own
    # relative "./.docker" folder is not that directory.
    if segments[-2:] == [".docker", "config.json"]:
        return True
    rooted = path.startswith(("/", "~", "$")) or bool(_DRIVE_RE.match(path))
    return rooted and segments[-1] == ".docker"


def _bind_source(vol: Any) -> str | None:
    """Return the host path of a bind mount, or None for anything else (named volumes too)."""
    if isinstance(vol, str):
        parts = _split_mount(vol.strip())
        if len(parts) < 2:
            return None
        source = parts[0].strip()
    elif isinstance(vol, dict):
        if str(vol.get("type", "bind")).strip().lower() != "bind":
            return None
        source = str(vol.get("source", "")).strip()
    else:
        return None
    # A bare word is a named volume, not a host path.
    if not source.startswith(("/", ".", "~", "$")) and not _DRIVE_RE.match(source):
        return None
    return source


def _credential_mount(vol: Any) -> str | None:
    """Return the host source when a bind mount exposes credentials (':ro' included)."""
    source = _bind_source(vol)
    return source if source is not None and _is_credential_path(source) else None


# Where the engine keeps every container's layers and volumes, and where the kernel keeps its
# modules. Whole trees: anything below them is part of the same data.
ENGINE_DATA_TREES: frozenset[str] = frozenset(
    {
        "/var/lib/docker",
        "/var/lib/containerd",
        "/var/lib/kubelet",
        "/var/lib/containers",
        "/lib/modules",
        "/usr/lib/modules",
    }
)
# Parents that hold them: mounting one of these exact directories exposes the same data.
ENGINE_DATA_PARENTS: frozenset[str] = frozenset({"/var", "/var/lib", "/lib", "/usr", "/usr/lib"})


def _engine_data_mount(vol: Any) -> str | None:
    """Return the host source when a bind mount reaches engine data or kernel modules."""
    source = _bind_source(vol)
    if source is None or not source.startswith("/"):
        return None
    path = posixpath.normpath(source)
    if path.startswith("//"):
        path = path[1:]
    if path in ENGINE_DATA_PARENTS or any(
        path == tree or path.startswith(f"{tree}/") for tree in ENGINE_DATA_TREES
    ):
        return source
    return None


def _hardened_tmpfs_options(options: str) -> bool:
    """True when noexec and nosuid are both set and not overridden later by exec/suid."""
    state = {"exec": False, "suid": False}
    declared: set[str] = set()
    for option in options.lower().split(","):
        name = option.strip()
        base = name.removeprefix("no")
        if base in state:
            state[base] = not name.startswith("no")
            declared.add(base)
    return declared == set(state) and not any(state.values())


def _weak_tmpfs_mounts(cfg: dict[str, Any]) -> list[str]:
    weak: list[str] = []
    raw = cfg.get("tmpfs")
    entries = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
    for entry in entries:
        parts = _split_mount(str(entry).strip())
        target = parts[0].strip()
        # A whole-value "${TMPFS}" is externalized: nothing to evaluate.
        if not target or (len(parts) == 1 and target.startswith("$") and "/" not in target):
            continue
        if not _hardened_tmpfs_options(",".join(parts[1:])):
            weak.append(target)
    volumes = cfg.get("volumes")
    if isinstance(volumes, list):
        # The long volume syntax has no way to pass mount flags.
        weak.extend(
            str(vol.get("target", "")).strip() or "<unknown>"
            for vol in volumes
            if isinstance(vol, dict) and str(vol.get("type", "")).strip().lower() == "tmpfs"
        )
    return sorted(set(weak))


SHARED_PROPAGATION: frozenset[str] = frozenset({"shared", "rshared"})


def _shared_propagation(vol: Any) -> str | None:
    """Return the container target when a bind mount propagates mounts back to the host."""
    if isinstance(vol, str):
        parts = _split_mount(vol.strip())
        if len(parts) < 3:
            return None
        options = {option.strip().lower() for option in parts[2].split(",")}
        return parts[1].strip() or "<unknown>" if options & SHARED_PROPAGATION else None
    if isinstance(vol, dict):
        bind = vol.get("bind")
        if not isinstance(bind, dict):
            return None
        mode = str(bind.get("propagation") or "").strip().lower()
        return str(vol.get("target") or "<unknown>").strip() if mode in SHARED_PROPAGATION else None
    return None


def check_mount_rules(service: str, cfg: dict[str, Any]) -> list[Finding]:
    """Evaluate CG024, CG025, CG026 and CG030 for a single service."""
    findings: list[Finding] = []

    volumes = cfg.get("volumes")
    exposed = (
        sorted({m for v in volumes if (m := _credential_mount(v)) is not None})
        if isinstance(volumes, list)
        else []
    )
    if exposed:
        findings.append(
            Finding(
                rule_id="CG024",
                severity=Severity.CRITICAL,
                service=service,
                title="Host credentials mounted into container",
                detail=(
                    f"Credential paths mounted: {', '.join(exposed)}. Read-only mounts still "
                    "let a compromised container copy them."
                ),
                remediation="Remove the mount; pass a scoped secret through 'secrets:' instead.",
                reference="CWE-200",
            )
        )

    weak = _weak_tmpfs_mounts(cfg)
    if weak:
        findings.append(
            Finding(
                rule_id="CG025",
                severity=Severity.LOW,
                service=service,
                title="tmpfs mount without noexec and nosuid",
                detail=(
                    f"Flags not declared for: {', '.join(weak)}. Docker Engine adds them by "
                    "default; declaring them does not depend on the runtime."
                ),
                remediation="Use the short 'tmpfs' syntax with '<path>:noexec,nosuid'.",
                reference="CIS Docker Benchmark 5.12",
            )
        )

    engine = (
        sorted({m for v in volumes if (m := _engine_data_mount(v)) is not None})
        if isinstance(volumes, list)
        else []
    )
    if engine:
        findings.append(
            Finding(
                rule_id="CG030",
                severity=Severity.HIGH,
                service=service,
                title="Container engine data or kernel modules mounted",
                detail=(
                    f"Host paths mounted: {', '.join(engine)}. They hold the layers, volumes and "
                    "secrets of every other container, or the modules the kernel loads; read-only "
                    "does not stop a compromised container from reading them."
                ),
                remediation="Mount only the one volume or file needed, or use the engine's API.",
                reference="CIS Docker Benchmark 5.5",
            )
        )

    shared = (
        sorted({m for v in volumes if (m := _shared_propagation(v)) is not None})
        if isinstance(volumes, list)
        else []
    )
    if shared:
        findings.append(
            Finding(
                rule_id="CG026",
                severity=Severity.MEDIUM,
                service=service,
                title="Bind mount with shared propagation",
                detail=(
                    f"Shared propagation on: {', '.join(shared)}. Mounts made inside the "
                    "container appear on the host and in every container sharing that path."
                ),
                remediation="Drop 'shared'/'rshared'; use the default 'rprivate' (or 'rslave').",
                reference="CIS Docker Benchmark 5.19",
            )
        )

    return findings
