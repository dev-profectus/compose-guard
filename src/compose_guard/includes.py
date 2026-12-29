"""Follow the local files a top-level 'include' brings in, without leaving the project.

The project is the directory of the Compose file being scanned. The path comes from an
untrusted file, so it is judged as text before the file system is asked about it: on Windows
a lookup of "//server/share" would connect to that server. Whatever is not followed is
reported by CG034.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from compose_guard.interpolation import InterpolationError, resolve_tree
from compose_guard.parser import ComposeParseError, load_document

MAX_INCLUDED_FILES = 50
MAX_INCLUDE_DEPTH = 10
MAX_INCLUDED_BYTES = 1024 * 1024


@dataclass
class Source:
    """One file of the project: the scanned one, or one it includes."""

    path: Path
    document: dict[str, Any]
    label: str = ""  # empty for the scanned file itself
    refused: list[str] = field(default_factory=list)


def _entries(raw: Any) -> list[tuple[list[str], str | None]]:
    """(paths, project_directory) for every entry of an 'include', short or long form."""
    entries = []
    for entry in raw if isinstance(raw, list) else [raw]:
        long_form = isinstance(entry, dict)
        path = entry.get("path") if long_form else entry
        paths = [p for p in (path if isinstance(path, list) else [path]) if isinstance(p, str)]
        directory = entry.get("project_directory") if long_form else None
        if paths:
            entries.append((paths, directory if isinstance(directory, str) else None))
    return entries


def _inside(text: str, base: Path, root: Path) -> Path | None:
    """The absolute path 'text' names from 'base', or None unless it stays under 'root'."""
    foreign = not text.strip() or "\0" in text or "\\" in text or ":" in text
    if foreign or text.startswith(("/", "~")) or "$" in text:
        return None
    path = Path(os.path.normpath(os.path.join(base, text)))
    return path if path.is_relative_to(root) else None


# Python 3.11 has no way to ask: there a junction is only caught when it is a symbolic link.
_is_junction = getattr(os.path, "isjunction", lambda _path: False)


def _problem(path: Path, root: Path) -> str | None:
    """Why this path, already known to be under 'root', cannot be read."""
    if path == root:  # "." or "sub/..": there is no part to look at below
        return "not a file"
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        try:
            info = current.lstat()
        except (OSError, ValueError):
            return "not found"
        # A junction is a reparse point that Python does not call a symbolic link.
        if stat.S_ISLNK(info.st_mode) or _is_junction(current):
            return "symbolic link"
    if not stat.S_ISREG(info.st_mode):
        return "not a file"
    return "too large" if info.st_size > MAX_INCLUDED_BYTES else None


def follow_includes(path: Path, scanned: Collection[Path] = ()) -> list[Source]:
    """Return the scanned file and, after it, every file its includes lead to."""
    main = Source(path=path.resolve(), document=load_document(path))
    root = main.path.parent
    sources = [main]
    seen = {main.path}

    def walk(source: Source, base: Path, chain: tuple[Path, ...]) -> None:
        raw = source.document.get("include")
        try:
            entries = _entries(resolve_tree(raw))
        except InterpolationError as exc:
            raise ComposeParseError(f"Failed to parse {source.path}: {exc}") from exc
        # A variable can point somewhere else than its default: follow it, and still say so.
        if "$" in str(raw):
            source.refused.append("a path set by a variable (only its default was read)")
        for paths, directory in entries:
            if len(paths) > 1:
                source.refused.append(f"{', '.join(paths)} (several files merged)")
                continue
            text = paths[0]
            target = _inside(text, base, root)
            if target is None:
                # Scanned in the same run, such as a sibling folder's file: already covered.
                if Path(os.path.normpath(os.path.join(base, text))) not in scanned:
                    source.refused.append(f"{text} (outside the project)")
                continue
            if target in chain:
                source.refused.append(f"{text} (include cycle)")
                continue
            if target in seen:
                continue
            problem = _problem(target, root)
            if problem is None and len(sources) > MAX_INCLUDED_FILES:
                problem = "too many included files"
            if problem is None and len(chain) > MAX_INCLUDE_DEPTH:
                problem = "included too deeply"
            if problem is not None:
                source.refused.append(f"{text} ({problem})")
                continue
            try:
                document = load_document(target)
            except ComposeParseError:
                source.refused.append(f"{text} (cannot be parsed)")
                continue
            seen.add(target)
            child = Source(target, document, target.relative_to(root).as_posix())
            sources.append(child)
            next_base = target.parent
            if directory is not None:
                moved = _inside(directory, base, root)
                if moved is None:
                    child.refused.append(f"{directory} (project_directory outside the project)")
                next_base = moved or next_base
            walk(child, next_base, (*chain, target))

    walk(main, root, (main.path,))
    return sources
