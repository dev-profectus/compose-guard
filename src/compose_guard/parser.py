"""Safe YAML loader and normalization helpers for Docker Compose definitions."""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from compose_guard.host_mounts import HostMounts
from compose_guard.interpolation import InterpolationError, resolve_tree

# YAML 1.1 (PyYAML) resolves "22:22" to the base-60 int 1342, whereas Docker Compose
# (YAML 1.2) keeps it as the string "22:22". Drop the sexagesimal int/float forms.
_INT_TAG = "tag:yaml.org,2002:int"
_FLOAT_TAG = "tag:yaml.org,2002:float"
_INT_RE = re.compile(
    r"""^(?:[-+]?0b[0-1_]+
    |[-+]?0[0-7_]+
    |[-+]?(?:0|[1-9][0-9_]*)
    |[-+]?0x[0-9a-fA-F_]+)$""",
    re.X,
)
_FLOAT_RE = re.compile(
    r"""^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?
    |[-+]?\.[0-9_]+(?:[eE][-+][0-9]+)?
    |[-+]?\.(?:inf|Inf|INF)
    |\.(?:nan|NaN|NAN))$""",
    re.X,
)


_MERGE_TAG = "tag:yaml.org,2002:merge"


class ComposeLoader(yaml.SafeLoader):
    """SafeLoader without YAML 1.1 sexagesimal (base-60) number resolution.

    Duplicate keys are an error, as in Docker Compose: PyYAML would silently keep the last
    one, so the scan could judge a different value from the one a reviewer reads first.
    Keys brought in by a '<<' merge may still be overridden.
    """

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[tuple[str, str]] = set()
        for key_node, _value in node.value:
            if not isinstance(key_node, yaml.ScalarNode) or key_node.tag == _MERGE_TAG:
                continue
            key = (key_node.tag, key_node.value)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key_node.value!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


ComposeLoader.yaml_implicit_resolvers = {
    first: [
        (tag, _INT_RE if tag == _INT_TAG else _FLOAT_RE if tag == _FLOAT_TAG else regexp)
        for tag, regexp in resolvers
    ]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


class ComposeParseError(ValueError):
    """Raised when a Docker Compose file cannot be parsed cleanly."""


# Aliases are shared references: "a: &a [x, x]", "b: &b [*a, *a]"... loads instantly but
# doubles at every level, and every rule that walks or str()s it would hang ("billion
# laughs"). Real Compose files stay far below this; Compose itself rejects such aliasing.
MAX_YAML_NODES = 200_000
# Real files nest about ten levels. Python stops with an uncaught error near a thousand.
MAX_YAML_DEPTH = 100
# Python refuses to print an integer much longer than this. No Compose setting is that large.
MAX_INTEGER_BITS = 1024


def _check_expanded_size(data: Any) -> None:
    """Raise ComposeParseError when the document is too large, too deep, or not printable.

    Also stops self-referencing aliases, which would otherwise never end.
    """
    stack = [(data, 0)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        visited += 1
        if visited > MAX_YAML_NODES:
            raise ComposeParseError(
                f"YAML aliases expand to more than {MAX_YAML_NODES} nodes "
                "(alias bomb or self-reference)."
            )
        if depth > MAX_YAML_DEPTH:
            raise ComposeParseError(f"YAML nested more than {MAX_YAML_DEPTH} levels deep.")
        if isinstance(node, dict):
            stack.extend((item, depth + 1) for pair in node.items() for item in pair)
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node)
        elif isinstance(node, int) and node.bit_length() > MAX_INTEGER_BITS:
            raise ComposeParseError("a number is too large to be a Compose setting.")


def load_yaml_text(text: str) -> Any:
    """Parse YAML text with the Compose-compatible safe loader."""
    return yaml.load(text, Loader=ComposeLoader)  # nosec B506 - SafeLoader subclass


# Longest first: the UTF-32 LE BOM starts with the UTF-16 LE one.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_compose_bytes(raw: bytes) -> str:
    """Decode UTF-8, or UTF-16/32 when a BOM says so (as YAML and Compose accept).

    Windows PowerShell 5.1 writes UTF-16 LE with a BOM through '>' and Out-File.
    """
    for bom, encoding in _BOMS:
        if raw.startswith(bom):
            return raw.decode(encoding)
    return raw.decode("utf-8")


def resolve_container(cfg: dict[str, Any], host_mounts: HostMounts) -> dict[str, Any]:
    """Replace variables by the default the file gives them, and names by host paths.

    'environment' stays as written: CG007 tells a literal from an externalized value.
    """
    resolved: dict[str, Any] = {}
    for key, value in cfg.items():
        if key == "pre_start" and isinstance(value, list):  # steps are containers too
            value = [
                resolve_container(step, host_mounts) if isinstance(step, dict) else step
                for step in value
            ]
        elif key != "environment":
            value = resolve_tree(value)
        resolved[key] = value
    return host_mounts.expand(resolved)


def _containers(
    document: dict[str, Any], section: str, host_mounts: HostMounts, path: Path
) -> dict[str, dict[str, Any]]:
    """Return a section that maps names to container definitions, with defaults resolved."""
    containers = document.get(section)
    if containers is None:
        return {}
    if not isinstance(containers, dict):
        raise ComposeParseError(f"{path} has a non-mapping '{section}' section.")
    return {
        str(name): resolve_container(cfg, host_mounts) if isinstance(cfg, dict) else {}
        for name, cfg in containers.items()
    }


@dataclass(frozen=True)
class ComposeFile:
    """The parts of a Compose file that decide what its containers can reach."""

    services: dict[str, dict[str, Any]]
    jobs: dict[str, dict[str, Any]]


def load_compose(path: Path) -> ComposeFile:
    """Load one compose file with a safe YAML loader, without following includes."""
    document = load_document(path)
    try:
        host_mounts = host_mounts_of([document])
    except InterpolationError as exc:
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc
    return resolve_services(document, host_mounts, path)


def load_compose_file(path: Path) -> dict[str, dict[str, Any]]:
    """Load a compose file with a safe YAML loader and return its services mapping."""
    return load_compose(path).services


def load_document(path: Path) -> dict[str, Any]:
    """Read one YAML file safely and return its top-level mapping, as written."""
    try:
        raw_text = decode_compose_bytes(path.read_bytes())
        data = load_yaml_text(raw_text)
    except UnicodeDecodeError as exc:
        raise ComposeParseError(
            f"Failed to parse {path}: not valid UTF-8 (or UTF-16/32 with a BOM) "
            f"at byte {exc.start}."
        ) from exc
    except (OSError, yaml.YAMLError, ValueError) as exc:  # ValueError: an impossible date
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc
    except RecursionError as exc:
        raise ComposeParseError(f"Failed to parse {path}: YAML nesting too deep") from exc

    if not isinstance(data, dict):
        raise ComposeParseError(f"{path} does not contain a valid YAML mapping.")
    try:
        _check_expanded_size(data)
    except ComposeParseError as exc:
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc
    return data


def host_mounts_of(documents: list[dict[str, Any]]) -> HostMounts:
    """The named volumes, configs and secrets that any of these files declares.

    A service may mount one that an included file declares, and the other way round.
    """
    merged: dict[str, dict[Any, Any]] = {"volumes": {}, "configs": {}, "secrets": {}}
    for document in documents:
        for name, section in merged.items():
            declared = resolve_tree(document.get(name))
            if isinstance(declared, dict):
                # An empty declaration does not hide the one that says where it leads.
                section.update({k: v for k, v in declared.items() if v or k not in section})
    return HostMounts(merged)


def resolve_services(
    document: dict[str, Any], host_mounts: HostMounts, path: Path
) -> ComposeFile:
    """The services and jobs of one document, ready for the rules."""
    try:
        return ComposeFile(
            services=_containers(document, "services", host_mounts, path),
            jobs=_containers(document, "jobs", host_mounts, path),
        )
    except InterpolationError as exc:
        raise ComposeParseError(f"Failed to parse {path}: {exc}") from exc


def is_enabled(value: object) -> bool:
    """True for a Compose boolean that is on: Compose also accepts it written as a string."""
    return value is True or (
        isinstance(value, str) and value.strip().lower() in ("true", "yes", "on", "y")
    )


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
