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


# --- CG029: SSH port published (CIS 5.6) ----------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        'ports:\n  - "127.0.0.1:2222:22"',
        'ports:\n  - "2222:22/tcp"',
        'ports:\n  - "22"',
        'ports:\n  - "[::1]:2222:22"',
        'ports:\n  - "2220-2230:20-30"',
        "ports:\n  - 2222:22",
        "ports:\n  - target: 22\n    published: 2222\n    host_ip: 127.0.0.1",
        "expose:\n  - 22",
        'expose:\n  - "22/tcp"',
    ],
)
def test_cg029_flags_container_port_22(tmp_path: Path, extra: str) -> None:
    finding = _findings(tmp_path, extra)["CG029"]
    assert finding.severity is Severity.MEDIUM
    assert finding.reference == "CIS Docker Benchmark 5.6"
    assert "22" in finding.detail


@pytest.mark.parametrize(
    "extra",
    [
        'ports:\n  - "127.0.0.1:22:2222"',
        'ports:\n  - "127.0.0.1:2222:2222"',
        'ports:\n  - "2222:22/udp"',
        'ports:\n  - "8000-8010:8000-8010"',
        'ports:\n  - "127.0.0.1:8080:80"',
        'ports:\n  - "${SSH_PORT}:2222"',
        'ports:\n  - "222:222"',
        "ports:\n  - target: 2222\n    published: 22\n    host_ip: 127.0.0.1",
        "expose:\n  - 2222",
        "ports: []",
    ],
)
def test_cg029_ignores_other_ports(tmp_path: Path, extra: str) -> None:
    assert "CG029" not in _findings(tmp_path, extra)


def test_cg029_names_every_declaration_once(tmp_path: Path) -> None:
    extra = 'ports:\n  - "127.0.0.1:2222:22"\n  - "127.0.0.1:2222:22"\nexpose:\n  - 22'
    detail = _findings(tmp_path, extra)["CG029"].detail
    assert detail.count("127.0.0.1:2222:22") == 1


def test_cg029_sits_beside_cg006_and_can_be_ignored(tmp_path: Path) -> None:
    compose = _write(tmp_path, 'ports:\n  - "2222:22"')
    assert {"CG006", "CG029"} <= {f.rule_id for f in scan_compose_file(compose).findings}
    ignored = scan_compose_file(compose, ignore_rules={"CG029"})
    assert "CG029" not in {f.rule_id for f in ignored.findings}
