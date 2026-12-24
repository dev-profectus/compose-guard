"""Compose short syntax ("source:target:mode", "ip:host:container") and host paths."""

from __future__ import annotations

import posixpath
import re

DRIVE_RE = re.compile(r"^[A-Za-z]:(?=[\\/])")
# "/proc/<pid>/root" is the root directory that process sees: the host's own for PID 1.
_PROC_ROOT_RE = re.compile(
    r"(?:/proc/(?:\d+|self|thread-self)(?:/task/\d+)?/root(?=/|$))+", re.ASCII
)


def split_short(raw: str) -> list[str]:
    """Split at ':', keeping "${VAR:-x}" and Windows drive letters whole."""
    drive = DRIVE_RE.match(raw)
    parts: list[str] = []
    start = depth = 0
    for index in range(drive.end() if drive else 0, len(raw)):
        char = raw[index]
        if char == "{" and index and raw[index - 1] == "$":
            depth += 1
        elif char == "}" and depth:
            depth -= 1
        elif char == ":" and not depth:
            parts.append(raw[start:index])
            start = index + 1
    parts.append(raw[start:])
    return parts


def read_only_mode(options: str) -> bool:
    """True when mount options end up read-only: the last of 'ro' and 'rw' wins.

    Any other spelling, such as 'RO', is an option Compose ignores.
    """
    state = False
    for option in options.split(","):
        if option in ("ro", "rw"):
            state = option == "ro"
    return state


def normalize_host_path(source: str) -> str:
    """Return the path the engine opens: no '//', '.', '..' or '/proc/<pid>/root'."""
    path = posixpath.normpath(source.strip())
    if path.startswith("//"):  # POSIX keeps exactly two leading slashes
        path = path[1:]
    match = _PROC_ROOT_RE.match(path)
    return (path[match.end() :] or "/") if match else path
