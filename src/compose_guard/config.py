"""Optional .compose-guard.yml configuration loader."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class GuardConfig:
    """Declarative policy loaded from .compose-guard.yml."""

    ignore: set[str] = field(default_factory=set)
    ignore_services: dict[str, set[str]] = field(default_factory=dict)
    fail_on: str | None = None
    min_score: int | None = None


def discover_config(target: Path, explicit: Path | None) -> Path | None:
    """Return explicit config path or auto-discovered .compose-guard.yml."""
    if explicit is not None:
        return explicit
    search_dir = target if target.is_dir() else target.parent
    for candidate in (".compose-guard.yml", ".compose-guard.yaml"):
        cfg_path = search_dir / candidate
        if cfg_path.is_file():
            return cfg_path
    return None


def load_config(path: Path) -> GuardConfig:
    """Parse .compose-guard.yml into a normalized GuardConfig."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return GuardConfig()

    ignore_raw = raw.get("ignore", [])
    ignore = (
        {str(r).strip().upper() for r in ignore_raw if str(r).strip()}
        if isinstance(ignore_raw, list)
        else set()
    )

    ignore_services: dict[str, set[str]] = {}
    svc_raw = raw.get("ignore_services", {})
    if isinstance(svc_raw, dict):
        for svc_name, rules in svc_raw.items():
            if isinstance(rules, list):
                ignore_services[str(svc_name)] = {
                    str(r).strip().upper() for r in rules if str(r).strip()
                }

    fail_on = str(raw["fail_on"]).strip().lower() if raw.get("fail_on") else None
    min_score = int(raw["min_score"]) if raw.get("min_score") is not None else None
    return GuardConfig(
        ignore=ignore,
        ignore_services=ignore_services,
        fail_on=fail_on,
        min_score=min_score,
    )
