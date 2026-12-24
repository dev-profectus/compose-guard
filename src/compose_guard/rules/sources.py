"""Configuration taken from files outside the scan (CG034)."""

from __future__ import annotations

import os
from collections.abc import Collection
from pathlib import Path
from typing import Any

from compose_guard.models import Finding, Severity


def included_files(raw: Any) -> list[str]:
    """Paths named by a top-level 'include', in its short and long forms."""
    files: list[str] = []
    for entry in raw if isinstance(raw, list) else [raw]:
        path = entry.get("path") if isinstance(entry, dict) else entry
        files.extend(p for p in (path if isinstance(path, list) else [path]) if isinstance(p, str))
    return files


def extended_file(cfg: dict[str, Any]) -> list[str]:
    """The file a container's 'extends' reads, or nothing when it names a service here."""
    extends = cfg.get("extends")
    file = extends.get("file") if isinstance(extends, dict) else None
    return [file] if isinstance(file, str) and file.strip() else []


def _is_scanned(file: str, compose: Path, scanned: Collection[Path]) -> bool:
    # Text only: asking the file system about a path from an untrusted file could make
    # Windows connect to the server it names.
    path = Path(os.path.normpath(os.path.join(compose.parent, file)))
    return path == compose or path in scanned


def check_source_files(
    name: str, files: list[str], compose: Path, scanned: Collection[Path]
) -> list[Finding]:
    """Evaluate CG034 for the files that an 'include' or an 'extends' brings in."""
    missing = sorted({f for f in files if not _is_scanned(f, compose, scanned)})
    if not missing:
        return []
    return [
        Finding(
            rule_id="CG034",
            severity=Severity.MEDIUM,
            service=name,
            title="Configuration from a file that was not scanned",
            detail=(
                f"Settings come from: {', '.join(missing)}. This report and its score do not "
                "cover what those files add."
            ),
            remediation="Scan them in the same run, or scan the output of 'docker compose config'.",
            reference="CWE-829",
        )
    ]
