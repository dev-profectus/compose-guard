"""Safe YAML loader and normalization helpers for Docker Compose definitions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class ComposeParseError(ValueError):
    """Raised when a Docker Compose file cannot be parsed cleanly."""


def load_compose_file(path: Path) -> dict[str, dict[str, Any]]:
    """Load a compose file with yaml.safe_load and return its services mapping."""
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ComposeParseError(f"{path} does not contain a valid YAML mapping.")

    services = data.get("services")
    if services is None:
        return {}
    if not isinstance(services, dict):
        raise ComposeParseError(f"{path} has a non-mapping 'services' section.")

    return {
        str(name): (cfg if isinstance(cfg, dict) else {})
        for name, cfg in services.items()
    }


def normalize_environment(raw_env: Any) -> dict[str, str]:
    """Normalize Compose environment blocks (dict or KEY=VAL list) into a dict."""
    result: dict[str, str] = {}
    if isinstance(raw_env, dict):
        for k, v in raw_env.items():
            result[str(k)] = "" if v is None else str(v)
    elif isinstance(raw_env, list):
        for item in raw_env:
            text = str(item)
            if "=" in text:
                k, v = text.split("=", 1)
                result[k.strip()] = v.strip()
            else:
                result[text.strip()] = ""
    return result


def normalize_str_list(raw: Any) -> list[str]:
    """Normalize list-like Compose fields into a list of strings."""
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        return [raw]
    return []
