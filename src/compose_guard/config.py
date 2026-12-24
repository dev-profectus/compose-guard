"""Optional .compose-guard.yml configuration loader."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

VALID_FAIL_ON = frozenset({"low", "medium", "high", "critical", "none"})


class ConfigError(ValueError):
    """Raised when .compose-guard.yml cannot be read or contains invalid values."""


def _rule_set(value: object, where: str) -> set[str]:
    if not isinstance(value, list):
        raise ConfigError(f"'{where}' must be a list of rule IDs.")
    return {str(r).strip().upper() for r in value if str(r).strip()}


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
    """Parse .compose-guard.yml into a normalized GuardConfig (raises ConfigError)."""
    try:
        return _parse_config(path)
    except ConfigError:
        raise
    # ValueError: bad UTF-8, an impossible date, or a number too large to print.
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        raise ConfigError(f"Failed to parse config {path}: {exc}") from exc


def _parse_config(path: Path) -> GuardConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return GuardConfig()
    if not isinstance(raw, dict):
        raise ConfigError(f"Config {path} must be a YAML mapping.")

    ignore = _rule_set(raw.get("ignore") or [], "ignore")

    ignore_services: dict[str, set[str]] = {}
    svc_raw = raw.get("ignore_services") or {}
    if not isinstance(svc_raw, dict):
        raise ConfigError("'ignore_services' must be a mapping of service -> rule IDs.")
    for svc_name, rules in svc_raw.items():
        ignore_services[str(svc_name)] = _rule_set(rules, f"ignore_services.{svc_name}")

    fail_on: str | None = None
    if raw.get("fail_on") is not None:
        fail_on = str(raw["fail_on"]).strip().lower()
        if fail_on not in VALID_FAIL_ON:
            allowed = ", ".join(sorted(VALID_FAIL_ON))
            raise ConfigError(f"Invalid fail_on '{raw['fail_on']}' (allowed: {allowed}).")

    min_score: int | None = None
    if raw.get("min_score") is not None:
        value = raw["min_score"]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
            raise ConfigError(f"Invalid min_score '{value}' (expected integer 0-100).")
        min_score = value

    return GuardConfig(
        ignore=ignore,
        ignore_services=ignore_services,
        fail_on=fail_on,
        min_score=min_score,
    )
