"""Regression tests for the findings listed in SECURITY_AUDIT.md."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.models import ScanReport
from compose_guard.rules import scan_compose_file

# Scores 100/100 on its own; each test adds the setting under test.
HARDENED = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cpus: "0.5"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck: {test: ["CMD", "true"]}
    logging: {options: {max-size: "10m"}}
"""


def _scan(tmp_path: Path, text: str, name: str = "docker-compose.yml") -> ScanReport:
    compose = tmp_path / name
    compose.write_text(text, encoding="utf-8")
    return scan_compose_file(compose)


def _service(extra: str = "", top: str = "", without: str = "") -> str:
    body = "".join(
        line
        for line in HARDENED.splitlines(keepends=True)
        if not without or not line.strip().startswith(f"{without}:")
    )
    body += "".join(f"    {line}\n" for line in extra.splitlines())
    return f"services:\n  app:\n{body}{top}"


def _rules(tmp_path: Path, extra: str = "", top: str = "", without: str = "") -> list[str]:
    return [f.rule_id for f in _scan(tmp_path, _service(extra, top, without)).findings]


def test_the_hardened_service_has_no_findings(tmp_path: Path) -> None:
    assert _rules(tmp_path) == []


# --- G1: "${VAR:-default}" is judged by its default ------------------------------------------


@pytest.mark.parametrize(
    ("setting", "rule"),
    [
        ("privileged: ${P:-true}", "CG001"),
        ("privileged: ${P-true}", "CG001"),
        ("privileged: ${P:+true}", "CG001"),
        ("privileged: ${P:-${Q:-true}}", "CG001"),
        ("network_mode: ${N:-host}", "CG002"),
        ("cap_add: ['${C:-SYS_ADMIN}']", "CG003"),
        ("volumes: ['${S:-/var/run/docker.sock}:/s']", "CG005"),
        ("ports: ['${PORT:-8080}:80']", "CG006"),
        ("ports: ['${BIND:-0.0.0.0}:8080:80']", "CG006"),
        ("pid: ${N:-host}", "CG011"),
        ("volumes: ['${S:-/}:/host']", "CG013"),
        ("volumes: [{type: bind, source: '${S:-/}', target: /host}]", "CG013"),
        ("user: '${U:-0}'", "CG015"),
        ("devices: ['${D:-/dev/sda}:/dev/x']", "CG017"),
    ],
)
def test_a_default_is_judged_like_the_value_itself(
    tmp_path: Path, setting: str, rule: str
) -> None:
    assert rule in _rules(tmp_path, setting)


@pytest.mark.parametrize(
    "setting",
    [
        "privileged: ${P}",
        "privileged: ${P:-false}",
        "privileged: ${P:?set it}",
        "network_mode: ${N:-bridge}",
        "user: '${U:-10001}'",
        "volumes: ['${DATA}:/data']",
        "volumes: ['${DATA:-./data}:/data']",
        "ports: ['${BIND:-127.0.0.1}:8080:80']",
        # "$$" is an escaped dollar: this is a literal, not a variable with a default.
        "command: 'echo $${P:-true}'",
        # Always set, so its default is never used.
        "volumes: ['${HOME:-/etc}/data:/data']",
    ],
)
def test_harmless_or_unknown_values_stay_clean(tmp_path: Path, setting: str) -> None:
    assert _rules(tmp_path, setting) == []


def test_a_default_image_tag_is_judged(tmp_path: Path) -> None:
    assert _rules(tmp_path, "image: nginx:${TAG:-latest}", without="image") == ["CG008"]


def test_hardening_set_through_a_default_counts(tmp_path: Path) -> None:
    assert _rules(tmp_path, "mem_limit: ${MEM:-128m}", without="mem_limit") == []
