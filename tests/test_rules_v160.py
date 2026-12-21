"""Positive and negative cases for the rules added after v1.5.0 (CG028 onwards)."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.models import Severity
from compose_guard.rules import RULE_CATALOG, scan_compose_file

# Passes CG001-CG027; each test adds the setting under test.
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


def test_hardened_base_stays_clean(tmp_path: Path) -> None:
    assert _findings(tmp_path) == {}


# --- CG028: custom cgroup parent (CIS 5.24) -------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "cgroup_parent: /custom.slice",
        "cgroup_parent: system.slice",
        'cgroup_parent: "  /unlimited  "',
        "cgroup_parent: ${CGROUP_PARENT}",
    ],
)
def test_cg028_flags_a_cgroup_parent(tmp_path: Path, extra: str) -> None:
    finding = _findings(tmp_path, extra)["CG028"]
    assert finding.severity is Severity.MEDIUM
    assert finding.reference == "CIS Docker Benchmark 5.24"
    assert "cgroup_parent" in finding.detail


@pytest.mark.parametrize(
    "extra", ["cgroup_parent:", 'cgroup_parent: ""', "cgroup_parent: null", "cgroup: private"]
)
def test_cg028_ignores_an_unset_parent(tmp_path: Path, extra: str) -> None:
    assert "CG028" not in _findings(tmp_path, extra)


def test_cg028_is_ignorable_and_listed(tmp_path: Path) -> None:
    compose = _write(tmp_path, "cgroup_parent: /custom.slice")
    assert [f.rule_id for f in scan_compose_file(compose).findings] == ["CG028"]
    assert not scan_compose_file(compose, ignore_rules={"cg028"}).findings
    assert "CG028" in {rule["id"] for rule in RULE_CATALOG}
    assert main([str(compose), "--fail-on", "medium"]) == 1
    assert main([str(compose), "--fail-on", "high"]) == 0
