"""Compose variable interpolation, evaluated without knowing any variable.

``privileged: ${DEBUG:-true}`` runs privileged on every machine that does not set DEBUG, so
the rules must judge the value written in the file. A variable without one stays as it is:
its value is unknown, and the rules treat it as externalized.
"""

from __future__ import annotations

import re
from typing import Any

# Real files nest one or two levels. The limit keeps a hostile value from recursing freely.
MAX_NESTING = 20

_EXPRESSION_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(:?[-?+])?", re.ASCII)
_BARE_VARIABLE_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
# Set in any session that runs Compose, so their default is never the value used.
_ALWAYS_SET = frozenset({"HOME", "PWD"})


class InterpolationError(ValueError):
    """Raised when a value nests more variables than MAX_NESTING."""


def _closing_brace(text: str, start: int) -> int:
    """Index of the '}' that closes the '${' at ``start``, or -1."""
    depth = 0
    index = start
    while index < len(text):
        if text.startswith("${", index):
            depth += 1
            index += 2
            continue
        if text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def resolve_defaults(text: str, _nesting: int = 0) -> str:
    """Replace '${VAR:-x}', '${VAR-x}', '${VAR:+x}' and '${VAR+x}' with 'x'."""
    if _nesting > MAX_NESTING:
        raise InterpolationError(f"variables nested more than {MAX_NESTING} levels deep")
    out: list[str] = []
    index = 0
    while (dollar := text.find("$", index)) != -1:
        out.append(text[index:dollar])
        index = dollar
        if text.startswith("$$", index):  # an escaped dollar
            out.append("$$")
            index += 2
            continue
        if not text.startswith("${", index):
            out.append("$")
            index += 1
            continue
        end = _closing_brace(text, index)
        if end == -1:  # never closed: Compose rejects the value
            break
        inner = text[index + 2 : end]
        match = _EXPRESSION_RE.match(inner)
        operator = match[2] if match else None
        if match and operator and operator[-1] in "-+" and match[1] not in _ALWAYS_SET:
            out.append(resolve_defaults(inner[match.end() :], _nesting + 1))
        else:
            out.append(text[index : end + 1])
        index = end + 1
    out.append(text[index:])
    return "".join(out)


def is_variable(text: str) -> bool:
    """True when the whole text is one variable whose value the file does not give."""
    if _BARE_VARIABLE_RE.fullmatch(text):
        return True
    return text.startswith("${") and _closing_brace(text, 0) == len(text) - 1


def resolve_tree(node: Any) -> Any:
    """Apply :func:`resolve_defaults` to every string value of a parsed YAML tree."""
    if isinstance(node, str):
        return resolve_defaults(node) if "$" in node else node
    if isinstance(node, dict):
        return {key: resolve_tree(value) for key, value in node.items()}
    if isinstance(node, list):
        return [resolve_tree(item) for item in node]
    return node
