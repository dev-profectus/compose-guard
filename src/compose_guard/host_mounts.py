"""Host paths that reach a container through a top-level 'volumes', 'configs' or 'secrets'.

A service only names them, so the path itself is somewhere else in the file. Each one is
rewritten as the bind mount Compose makes of it, and the mount rules then judge it as usual.
"""

from __future__ import annotations

import posixpath
from typing import Any

from compose_guard.short_syntax import read_only_mode


def _section(document: dict[str, Any], name: str) -> dict[Any, Any]:
    section = document.get(name)
    return section if isinstance(section, dict) else {}


def _bound_volumes(document: dict[str, Any]) -> dict[str, tuple[str, bool]]:
    """Map each named volume that is a bind mount in disguise to (host path, read-only)."""
    found: dict[str, tuple[str, bool]] = {}
    for name, volume in _section(document, "volumes").items():
        options = volume.get("driver_opts") if isinstance(volume, dict) else None
        if not isinstance(options, dict):
            continue
        flags = str(options.get("o") or "").replace(" ", "")
        device = options.get("device")
        if isinstance(device, str) and {"bind", "rbind"}.intersection(flags.split(",")):
            found[str(name)] = (device.strip(), read_only_mode(flags))
    return found


def _source_files(document: dict[str, Any], section: str) -> dict[str, str]:
    """Map each config or secret read from a file to that file."""
    return {
        str(name): entry["file"].strip()
        for name, entry in _section(document, section).items()
        if isinstance(entry, dict) and isinstance(entry.get("file"), str)
    }


def _expand_volume(volume: Any, bound: dict[str, tuple[str, bool]]) -> Any:
    if isinstance(volume, str):
        name, _, rest = volume.partition(":")
        target, _, mode = rest.partition(":")
        read_only = read_only_mode(mode)
        subpath = ""
    elif isinstance(volume, dict) and str(volume.get("type")).strip().lower() == "volume":
        name, target = str(volume.get("source")), volume.get("target")
        read_only = volume.get("read_only", False)
        nested = volume.get("volume")
        subpath = str(nested.get("subpath") or "") if isinstance(nested, dict) else ""
    else:
        return volume
    if name.strip() not in bound:
        return volume
    path, path_read_only = bound[name.strip()]
    return {
        "type": "bind",
        "source": posixpath.join(path, subpath) if subpath else path,
        "target": target,
        "read_only": True if path_read_only else read_only,
    }


class HostMounts:
    """Rewrites the mounts of a container that lead to a host path declared elsewhere."""

    def __init__(self, document: dict[str, Any]) -> None:
        self._volumes = _bound_volumes(document)
        self._files = {name: _source_files(document, name) for name in ("configs", "secrets")}

    def expand(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Return the container with its volumes, configs and secrets as bind mounts."""
        volumes = cfg.get("volumes")
        mounts: list[Any] = []
        if isinstance(volumes, list):
            mounts = [_expand_volume(volume, self._volumes) for volume in volumes]
        for section, files in self._files.items():
            entries = cfg.get(section)
            for entry in entries if isinstance(entries, list) else ():
                long_form = entry if isinstance(entry, dict) else {"source": entry}
                source = str(long_form.get("source"))
                if source in files:
                    mounts.append(
                        {
                            "type": "bind",
                            "source": files[source],
                            "target": long_form.get("target") or f"/run/{section}/{source}",
                            "read_only": True,
                        }
                    )
        return {**cfg, "volumes": mounts} if mounts else cfg
