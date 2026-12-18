"""Positive and negative cases for the v1.5.0 rules (CG026 onwards)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.models import Severity
from compose_guard.rules import scan_compose_file
from compose_guard.sarif import reports_to_sarif

# Passes CG001-CG025; each test adds the setting under test.
BASE_SERVICE = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cpus: "0.5"
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
    logging:
      options:
        max-size: "10m"
"""


def _write(tmp_path: Path, extra: str = "") -> Path:
    body = "".join(f"    {line}\n" for line in extra.splitlines() if line.strip())
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n{BASE_SERVICE}{body}", encoding="utf-8")
    return compose


def _findings(tmp_path: Path, extra: str = "") -> dict[str, object]:
    return {f.rule_id: f for f in scan_compose_file(_write(tmp_path, extra)).findings}


def test_hardened_base_scores_100(tmp_path: Path) -> None:
    assert _findings(tmp_path) == {}


# --- CG026: shared mount propagation (CIS 5.19) ---------------------------------------------


@pytest.mark.parametrize(
    ("extra", "target"),
    [
        ("volumes:\n  - /srv/data:/data:shared", "/data"),
        ("volumes:\n  - /srv/data:/data:ro,rshared", "/data"),
        ("volumes:\n  - ./data:/data:z,SHARED", "/data"),
        ("volumes:\n  - ${DATA_DIR:-/srv/data}:/data:rshared", "/data"),
        (
            "volumes:\n  - type: bind\n    source: /srv/data\n    target: /data\n"
            "    bind:\n      propagation: rshared",
            "/data",
        ),
    ],
)
def test_cg026_flags_shared_propagation(tmp_path: Path, extra: str, target: str) -> None:
    finding = _findings(tmp_path, extra)["CG026"]
    assert finding.severity is Severity.MEDIUM
    assert finding.reference == "CIS Docker Benchmark 5.19"
    assert target in finding.detail


@pytest.mark.parametrize(
    "extra",
    [
        "volumes:\n  - /srv/data:/data",
        "volumes:\n  - /srv/data:/data:ro",
        "volumes:\n  - /srv/data:/data:rslave",
        "volumes:\n  - /srv/data:/data:rprivate",
        "volumes:\n  - shared:/data",
        "volumes:\n  - /srv/shared:/shared:ro",
        "volumes:\n  - type: bind\n    source: /srv\n    target: /srv\n    bind:\n"
        "      propagation: slave",
        "volumes:\n  - type: volume\n    source: data\n    target: /data",
        "volumes:\n  - type: bind\n    source: /srv\n    target: /srv\n    bind: shared",
        "volumes: /srv/data:/data:shared",
        "volumes:\n  - 42\n  - null",
    ],
)
def test_cg026_ignores_private_and_odd_entries(tmp_path: Path, extra: str) -> None:
    assert "CG026" not in _findings(tmp_path, extra)


def test_cg026_in_sarif_list_rules_and_ignore(tmp_path: Path, capsys) -> None:
    compose = _write(tmp_path, "volumes:\n  - /srv/data:/data:rshared")
    sarif = reports_to_sarif([scan_compose_file(compose)], base_dir=tmp_path)
    [rule] = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert rule["id"] == "CG026"
    assert rule["properties"]["security-severity"] == "5.5"

    assert main([str(compose), "--fail-on", "medium"]) == 1
    assert main([str(compose), "--ignore", "CG026", "--fail-on", "low"]) == 0
    capsys.readouterr()
    assert main(["--list-rules", "--format", "json"]) == 0
    rules = {r["id"]: r for r in json.loads(capsys.readouterr().out)["rules"]}
    assert rules["CG026"] == {
        "id": "CG026",
        "severity": "MEDIUM",
        "title": "Shared mount propagation",
        "reference": "CIS 5.19",
    }


# --- CG027: OOM killer disabled (CWE-400) -----------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "unbounded"),
    [
        ("oom_kill_disable: true", False),
        ('oom_kill_disable: "true"', False),
        ("oom_kill_disable: True", False),
    ],
)
def test_cg027_flags_disabled_oom_killer(tmp_path: Path, extra: str, unbounded: bool) -> None:
    finding = _findings(tmp_path, extra)["CG027"]
    assert finding.severity is Severity.MEDIUM
    assert finding.reference == "CWE-400"
    assert ("no memory limit" in finding.detail) is unbounded


def test_cg027_mentions_a_missing_memory_limit(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  app:\n    image: nginx:1.27.3\n    oom_kill_disable: true\n",
        encoding="utf-8",
    )
    findings = {f.rule_id: f for f in scan_compose_file(compose).findings}
    assert "no memory limit caps it" in findings["CG027"].detail
    assert "CG010" in findings


@pytest.mark.parametrize(
    "extra",
    [
        "oom_kill_disable: false",
        'oom_kill_disable: "false"',
        "oom_kill_disable: null",
        "oom_kill_disable: 0",
        "oom_kill_disable: [true]",
        "oom_score_adj: 500",
    ],
)
def test_cg027_ignores_enabled_oom_killer(tmp_path: Path, extra: str) -> None:
    assert "CG027" not in _findings(tmp_path, extra)


def test_cg027_in_list_rules_and_ignore(tmp_path: Path, capsys) -> None:
    compose = _write(tmp_path, "oom_kill_disable: true")
    assert main([str(compose), "--fail-on", "medium"]) == 1
    assert main([str(compose), "--ignore", "CG027", "--fail-on", "low"]) == 0
    capsys.readouterr()
    assert main(["--list-rules", "--format", "json"]) == 0
    rules = {r["id"]: r for r in json.loads(capsys.readouterr().out)["rules"]}
    assert rules["CG027"]["severity"] == "MEDIUM"
    assert rules["CG027"]["reference"] == "CWE-400"
