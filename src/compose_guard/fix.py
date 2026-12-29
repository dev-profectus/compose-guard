"""Add missing hardening settings to a Compose file without rewriting the rest of it.

Lines are inserted into the text as written, so comments and layout survive. A setting that the
file already has is never changed, and the result is parsed again and compared with the original
plus the intended additions before anything is offered or written.
"""

from __future__ import annotations

import codecs
import contextlib
import copy
import difflib
import os
import re
import stat
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from compose_guard.models import Finding, ScanReport
from compose_guard.parser import ComposeLoader, decode_compose_bytes, load_yaml_text
from compose_guard.rules.exposure import SENSITIVE_ENV_RE, _has_url_password

NNP = "no-new-privileges:true"
# Keys of a service that the fixer adds when they are absent: (rule, key, value).
_SCALARS: tuple[tuple[str, str, object], ...] = (
    ("CG009", "read_only", True),
    ("CG010", "mem_limit", "512m"),
    ("CG018", "pids_limit", 256),
    ("CG021", "cpus", 1.0),
)
_LISTS: tuple[tuple[str, str, str], ...] = (
    ("CG004", "security_opt", NNP),
    ("CG020", "cap_drop", "ALL"),
)
FIXABLE_RULES = frozenset(rule for rule, _, _ in (*_SCALARS, *_LISTS))
# A limit written another way, even as "unlimited", is the author's choice. Compose also rejects
# a service limit next to a 'deploy.resources.limits' that does not repeat it, even an empty one.
_DEPLOY_LIMITS = ("deploy", "resources", "limits")
_ALTERNATIVES: dict[str, tuple[tuple[str, ...], ...]] = {
    "mem_limit": (
        _DEPLOY_LIMITS,
        ("mem_reservation",),
        ("memswap_limit",),
        ("deploy", "resources", "reservations", "memory"),
    ),
    "pids_limit": (_DEPLOY_LIMITS,),
    "cpus": (_DEPLOY_LIMITS, ("cpu_quota",)),
}
# A line that only opens a block, such as "secrets:".
_KEY_RE = re.compile(r"[\w.-]+:")
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)


class FixError(ValueError):
    """Raised when a file cannot be patched or written safely."""


@dataclass(frozen=True)
class Change:
    rule_id: str
    service: str
    text: str


@dataclass
class FixPlan:
    """What the fixer would do to one file."""

    path: Path
    original: bytes
    patched: bytes
    diff: list[str] = field(default_factory=list)
    applied: list[Change] = field(default_factory=list)
    skipped: list[Change] = field(default_factory=list)
    score_before: int = 100
    score_after: int = 100

    @property
    def changed(self) -> bool:
        return self.patched != self.original


def _read(path: Path) -> bytes:
    """Read a regular file; a symbolic link is refused rather than followed."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise FixError(f"{path} is a symbolic link or not a regular file: not fixed.")
        return path.read_bytes()
    except OSError as exc:
        raise FixError(f"Cannot read {path}: {exc}") from exc


def _node_uses(root: yaml.Node) -> Counter[int]:
    """How many places refer to each node: an anchored one is shared with its aliases."""
    uses: Counter[int] = Counter()
    stack = [root]
    while stack:
        node = stack.pop()
        uses[id(node)] += 1
        if uses[id(node)] > 1:
            continue
        if isinstance(node, yaml.MappingNode):
            stack.extend(item for pair in node.value for item in pair)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
    return uses


def _entries(node: yaml.MappingNode) -> dict[str, yaml.Node]:
    return {key.value: value for key, value in node.value if isinstance(key, yaml.ScalarNode)}


def _has(cfg: dict[str, Any], path: tuple[str, ...]) -> bool:
    current: Any = cfg
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return False
        current = current[key]
    return True


def _indent_before(text: str, mark: yaml.Mark, pattern: str) -> tuple[int, str] | None:
    """Offset of the line of ``mark`` and its indentation, if what precedes it fits ``pattern``."""
    start = mark.index - mark.column
    match = re.fullmatch(pattern, text[start : mark.index])
    return (start, match.group(1)) if match else None


def _above_comments(text: str, start: int) -> int:
    """Move an insertion point above the comment lines that head the next key."""
    while start > 0:
        previous = text.rfind("\n", 0, start - 1) + 1
        if not text[previous:start].lstrip().startswith("#"):
            break
        start = previous
    return start


def _scalar(value: object) -> str:
    return "true" if value is True else str(value)


class _Service:
    """Collects the insertions for one service and the values they must produce."""

    def __init__(
        self,
        name: str,
        node: yaml.MappingNode,
        cfg: dict[str, Any],
        text: str,
        uses: Counter[int],
    ) -> None:
        self.name, self.node, self.cfg, self.text, self.uses = name, node, cfg, text, uses
        self.newline = "\r\n" if "\r\n" in text else "\n"
        self.keys: list[tuple[str, str, object]] = []
        self.items: list[tuple[int, str]] = []
        self.expected: dict[str, Any] = {}

    def scalar(self, key: str, value: object) -> str | None:
        """Queue a new key; the returned text says why it was not."""
        if key in self.cfg:
            return f"'{key}' is already set"
        for other in _ALTERNATIVES.get(key, ()):
            if _has(self.cfg, other):
                return f"'{'.'.join(other)}' is already set"
        self.keys.append((key, _scalar(value), None))
        self.expected[key] = value
        return None

    def list_item(self, key: str, item: str) -> str | None:
        current = self.cfg.get(key)
        if key not in self.cfg:
            self.keys.append((key, "", item))
            self.expected[key] = [item]
            return None
        entries = _entries(self.node)
        node = entries.get(key)
        if not isinstance(node, yaml.SequenceNode) or not isinstance(current, list):
            return f"'{key}' is inherited through a merge key or is not a list"
        if self.uses[id(node)] > 1:
            return f"'{key}' is shared through a YAML anchor"
        if item == NNP and any(str(v).startswith("no-new-privileges") for v in current):
            return "'no-new-privileges' is explicitly set"
        if node.flow_style:
            quoted = f'"{item}"' if ":" in item else item
            at = node.start_mark.index
            if self.text[at : at + 1] != "[":
                return f"'{key}' is written in a form that is not edited"
            self.items.append((at + 1, f"{quoted}, " if node.value else quoted))
        else:
            found = _indent_before(self.text, node.value[0].start_mark, r"([ ]*)-[ ]+")
            if found is None:
                return f"'{key}' is written in a form that is not edited"
            start, indent = found
            self.items.append((start, f"{indent}- {item}{self.newline}"))
        self.expected[key] = [item, *current]
        return None

    def insertions(self) -> list[tuple[int, str]] | None:
        """Text to insert, or None when the service is laid out in a way that is not edited."""
        if not self.keys:
            return self.items
        first = self.node.value[0][0]
        found = _indent_before(self.text, first.start_mark, r"([ ]*)")
        if found is None:
            return None
        start, indent = found
        lines: list[str] = []
        for key, value, item in self.keys:
            if item is None:
                lines.append(f"{indent}{key}: {value}")
            else:
                lines.append(f"{indent}{key}:")
                lines.append(f"{indent}  - {item}")
        block = "".join(f"{line}{self.newline}" for line in lines)
        return [*self.items, (_above_comments(self.text, start), block)]


def _local(finding: Finding) -> bool:
    """True for a finding about a service as written in the file being fixed."""
    return not finding.detail.startswith(("In included file", "In 'pre_start'"))


def _wanted(findings: list[Finding]) -> dict[str, set[str]]:
    """Fixable rules by service."""
    wanted: dict[str, set[str]] = {}
    for f in findings:
        if f.rule_id in FIXABLE_RULES and _local(f):
            wanted.setdefault(f.service, set()).add(f.rule_id)
    return wanted


def _patch(text: str, findings: list[Finding], plan: FixPlan) -> str:
    """Return ``text`` with the missing settings and record them in ``plan``."""
    wanted = _wanted(findings)
    if not wanted:
        return text
    data = load_yaml_text(text)
    root = yaml.compose(text, Loader=ComposeLoader)
    uses = _node_uses(root)
    services = _entries(root).get("services")
    nodes = _entries(services) if isinstance(services, yaml.MappingNode) else {}
    expected = copy.deepcopy(data)
    insertions: list[tuple[int, str]] = []

    for name in sorted(wanted):
        rules = wanted[name]
        node = nodes.get(name)
        cfg = data["services"].get(name) if node is not None else None
        reason = None
        if not isinstance(cfg, dict):
            reason = "not a service written in this file (jobs are not fixed)"
        elif not isinstance(node, yaml.MappingNode) or not node.value or node.flow_style:
            reason = "the service is empty or written in flow style"
        elif uses[id(node)] > 1:
            reason = "the service is shared through a YAML anchor"
        elif "extends" in cfg:
            reason = "the service uses 'extends', which may already set it"
        if reason:
            plan.skipped += [Change(rule, name, reason) for rule in sorted(rules)]
            continue

        service = _Service(name, node, cfg, text, uses)
        applied: list[Change] = []
        for rule, key, item in _LISTS:
            if rule in rules:
                reason = service.list_item(key, item)
                (plan.skipped if reason else applied).append(
                    Change(rule, name, reason or f"{key}: {item}")
                )
        for rule, key, value in _SCALARS:
            if rule in rules:
                reason = service.scalar(key, value)
                (plan.skipped if reason else applied).append(
                    Change(rule, name, reason or f"{key}: {_scalar(value)}")
                )
        new = service.insertions()
        if new is None:
            plan.skipped += [
                Change(c.rule_id, name, "the service is laid out in a form that is not edited")
                for c in applied
            ]
            continue
        plan.applied += applied
        insertions += new
        expected["services"][name].update(service.expected)

    # From the end of the file, so that earlier offsets stay valid.
    for offset, piece in sorted(insertions, key=lambda i: i[0], reverse=True):
        text = text[:offset] + piece + text[offset:]
    try:
        result = load_yaml_text(text)
    except (yaml.YAMLError, ValueError) as exc:
        raise FixError(f"The patched {plan.path} does not parse: nothing changed.") from exc
    if result != expected:
        raise FixError(f"The patch of {plan.path} would change other settings: nothing changed.")
    return text


def _printable(line: str) -> str:
    """A diff line shows file content: it must not drive the terminal or a CI log."""
    line = "".join(ch if ch.isprintable() or ch == "\t" else "?" for ch in line)
    if line[1:].lstrip().startswith("::"):
        line = line.replace("::", ": :", 1)
    return line.replace("##[", "## [")


def _environment_lines(text: str) -> set[str]:
    """The lines that write an 'environment', wherever its parts (anchors, merges) are."""
    lines: set[str] = set()
    stack = [(yaml.compose(text, Loader=ComposeLoader), False)]
    seen: set[tuple[int, bool]] = set()
    while stack:
        node, inside = stack.pop()
        if (id(node), inside) in seen:
            continue
        seen.add((id(node), inside))
        if inside:
            start = node.start_mark.index - node.start_mark.column
            block = text[start : node.end_mark.index]
            lines.update(line.strip() for line in block.splitlines())
        if isinstance(node, yaml.SequenceNode):
            stack.extend((item, inside) for item in node.value)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                named = getattr(key, "value", None) == "environment"
                stack.append((value, inside or named))
    return lines - {""}


def _masked(line: str, environment: set[str]) -> str:
    """Hide a context line that may hold a secret: the diff ends up in terminals and CI logs."""
    body = line[1:]
    content = body.strip()
    a_key = _KEY_RE.fullmatch(content) and content not in environment
    if not line.startswith(" ") or a_key:
        return line
    if content in environment or SENSITIVE_ENV_RE.search(content) or _has_url_password(content):
        indent = body[: len(body) - len(body.lstrip())]
        return f" {indent}[hidden: may hold a secret]"
    return line


def plan_fix(path: Path, report: ScanReport) -> FixPlan:
    """Work out the patch for the findings of ``report``, without writing anything."""
    raw = _read(path)
    bom, encoding = next(((b, e) for b, e in _BOMS if raw.startswith(b)), (b"", "utf-8"))
    plan = FixPlan(path=path, original=raw, patched=raw, score_before=report.score)
    try:
        text = decode_compose_bytes(raw)
        patched = _patch(text, report.findings, plan)
    except (UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise FixError(f"Cannot patch {path}: {type(exc).__name__}") from exc

    done = {(c.rule_id, c.service) for c in plan.applied}
    left = [f for f in report.findings if not _local(f) or (f.rule_id, f.service) not in done]
    plan.score_after = ScanReport(str(path), report.services_scanned, left).score
    if patched != text:
        plan.patched = bom + patched.encode(encoding)
        name = path.as_posix()
        environment = _environment_lines(text)
        plan.diff = [
            _printable(_masked(line.rstrip("\r\n"), environment))
            for line in difflib.unified_diff(
                text.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                f"a/{name}",
                f"b/{name}",
            )
        ]
    return plan


def write_fix(plan: FixPlan) -> None:
    """Replace the file by the patched one, atomically and only if it is still as read."""
    if not plan.changed:
        return
    if _read(plan.path) != plan.original:
        raise FixError(f"{plan.path} changed while it was being fixed: not written.")
    temporary: str | None = None
    try:
        current = plan.path.lstat()
        handle, temporary = tempfile.mkstemp(dir=plan.path.parent, prefix=".compose-guard-")
        with os.fdopen(handle, "wb") as out:
            out.write(plan.patched)
        os.chmod(temporary, stat.S_IMODE(current.st_mode))
        if hasattr(os, "chown"):  # keep the owner when run as root
            with contextlib.suppress(OSError):
                os.chown(temporary, current.st_uid, current.st_gid)
        # Replaces the name itself: a link put there meanwhile is not written through.
        os.replace(temporary, plan.path)
        temporary = None
    except OSError as exc:
        raise FixError(f"Cannot write {plan.path}: {exc}") from exc
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                Path(temporary).unlink()
