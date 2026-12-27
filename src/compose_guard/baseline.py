"""Baseline files: hide the findings a repository already had, so that only new ones count."""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from dataclasses import replace
from pathlib import Path

from compose_guard.models import Finding, ScanReport

BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 5 * 1024 * 1024


class BaselineError(ValueError):
    """The baseline file cannot be read or is not one."""


def _relative_file(target: str, root: Path) -> str:
    """Path from the baseline's directory, the same whatever directory the scan starts in."""
    resolved = Path(target).resolve()
    try:
        return Path(os.path.relpath(resolved, root)).as_posix()
    except ValueError:  # another Windows drive
        return resolved.as_posix()


def fingerprint(file: str, finding: Finding) -> str:
    """Identify a finding by what it says, not by where in the report it appears.

    The detail is part of it: one more dangerous capability on a flagged service is new.
    """
    identity = json.dumps([file, finding.rule_id, finding.service, finding.detail])
    return hashlib.sha256(identity.encode("ascii")).hexdigest()


def write_baseline(path: Path, reports: list[ScanReport]) -> int:
    """Record every current finding in ``path`` and return how many there are."""
    # "--write-baseline a.yml b.yml" would otherwise replace a Compose file with JSON.
    if path.suffix.lower() in (".yml", ".yaml"):
        raise BaselineError(f"Will not overwrite a YAML file with a baseline: {path}")
    # A link committed to a repository would make the write land wherever it points.
    if path.is_symlink():
        raise BaselineError(f"Will not write a baseline through a symbolic link: {path}")
    root = path.resolve().parent
    entries = []
    for report in reports:
        file = _relative_file(report.target, root)
        entries += [
            {
                "fingerprint": fingerprint(file, f),
                "file": file,
                "rule_id": f.rule_id,
                "service": f.service,
            }
            for f in report.findings
        ]
    payload = {"tool": "compose-guard", "version": BASELINE_VERSION, "findings": entries}
    text = json.dumps(payload, indent=2) + "\n"
    if len(text) > MAX_BASELINE_BYTES:
        raise BaselineError(
            f"Too many findings: the baseline would be larger than {MAX_BASELINE_BYTES} bytes"
        )
    try:
        path.write_text(text, encoding="ascii")
    except OSError as exc:
        raise BaselineError(f"Cannot write baseline {path}: {exc.strerror or exc}") from exc
    return len(entries)


def load_baseline(path: Path) -> Counter[str]:
    """Return how many times each fingerprint is recorded."""
    # Opening a pipe would wait forever for a writer.
    if path.exists() and not path.is_file():
        raise BaselineError(f"Baseline {path} is not a regular file")
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BASELINE_BYTES + 1)
        if len(raw) > MAX_BASELINE_BYTES:
            raise BaselineError(f"Baseline {path} is larger than {MAX_BASELINE_BYTES} bytes")
        data = json.loads(raw.decode("utf-8-sig"))
    except OSError as exc:
        raise BaselineError(f"Cannot read baseline {path}: {exc.strerror or exc}") from exc
    except BaselineError:
        raise
    except (ValueError, RecursionError) as exc:  # also integers too long to convert
        raise BaselineError(f"Baseline {path} is not valid JSON") from exc
    entries = data.get("findings") if isinstance(data, dict) else None
    if (
        not isinstance(entries, list)
        or data.get("tool") != "compose-guard"
        or data.get("version") != BASELINE_VERSION
        or not all(isinstance(e, dict) and isinstance(e.get("fingerprint"), str) for e in entries)
    ):
        raise BaselineError(f"{path} is not a compose-guard baseline (see --write-baseline)")
    return Counter(e["fingerprint"] for e in entries)


def apply_baseline(
    reports: list[ScanReport], known: Counter[str], path: Path
) -> tuple[list[ScanReport], int]:
    """Drop the recorded findings, each as many times as recorded, and count the dropped."""
    root = path.resolve().parent
    left = Counter(known)
    remaining: list[ScanReport] = []
    hidden = 0
    for report in reports:
        file = _relative_file(report.target, root)
        new: list[Finding] = []
        for finding in report.findings:
            key = fingerprint(file, finding)
            if left[key] > 0:
                left[key] -= 1
                hidden += 1
            else:
                new.append(finding)
        remaining.append(replace(report, findings=new))
    return remaining, hidden
