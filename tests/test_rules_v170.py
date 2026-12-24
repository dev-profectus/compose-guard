"""Gaps closed after CG030: long-syntax devices, CG001 as a string and CG031 onwards."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.models import Severity
from compose_guard.rules import scan_compose_file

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


# --- CG017: long "devices" syntax -----------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "devices:\n  - source: /dev/sda\n    target: /dev/sda",
        "devices:\n  - source: /dev/mem\n    permissions: rwm",
        "devices: [{source: /dev/nvme0n1, target: /dev/data}]",
    ],
)
def test_cg017_reads_the_long_devices_syntax(tmp_path: Path, extra: str) -> None:
    finding = _findings(tmp_path, extra)["CG017"]
    assert finding.severity is Severity.HIGH
    assert "/dev/" in finding.detail and "source" not in finding.detail


@pytest.mark.parametrize(
    "extra",
    [
        "devices: [{source: /dev/ttyUSB0, target: /dev/sda}]",
        "devices: [{target: /dev/sda}]",
        "devices: [{source: \"${DEVICE}\"}]",
    ],
)
def test_cg017_ignores_a_harmless_long_device(tmp_path: Path, extra: str) -> None:
    assert "CG017" not in _findings(tmp_path, extra)


# --- CG001: "privileged" written as a string ------------------------------------------------


@pytest.mark.parametrize("extra", ['privileged: "true"', "privileged: 'True'", 'privileged: "yes"'])
def test_cg001_flags_privileged_written_as_a_string(tmp_path: Path, extra: str) -> None:
    assert _findings(tmp_path, extra)["CG001"].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "extra", ["privileged: false", 'privileged: "false"', 'privileged: "${PRIVILEGED:-false}"']
)
def test_cg001_ignores_a_service_that_is_not_privileged(tmp_path: Path, extra: str) -> None:
    assert "CG001" not in _findings(tmp_path, extra)


# --- CG031: the engine API socket handed over by Compose itself -----------------------------


@pytest.mark.parametrize("extra", ["use_api_socket: true", 'use_api_socket: "true"'])
def test_cg031_flags_use_api_socket(tmp_path: Path, extra: str) -> None:
    finding = _findings(tmp_path, extra)["CG031"]
    assert finding.severity is Severity.CRITICAL
    assert finding.reference == "CIS Docker Benchmark 5.31"


@pytest.mark.parametrize("extra", ["use_api_socket: false", 'use_api_socket: "false"'])
def test_cg031_ignores_a_socket_left_alone(tmp_path: Path, extra: str) -> None:
    assert "CG031" not in _findings(tmp_path, extra)


# --- CG032: device access granted through cgroup rules ---------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        "a *:* rwm",
        "a",
        "b *:* rwm",
        "b 8:* r",
        "b 259:0 rw",
        "c *:* rmw",
        "c 1:1 r",
        "c 1:2 rw",
        "c 1:4 rwm",
        "c 1:* rwm",
    ],
)
def test_cg032_flags_access_to_disks_or_host_memory(tmp_path: Path, rule: str) -> None:
    finding = _findings(tmp_path, f"device_cgroup_rules: ['{rule}']")["CG032"]
    assert finding.severity is Severity.HIGH
    assert rule in finding.detail


@pytest.mark.parametrize(
    "rule",
    [
        "c 1:3 rwm",  # /dev/null
        "c 1:9 r",  # /dev/urandom
        "c 188:* rmw",  # USB serial adapters
        "c 189:* rmw",
        "c 81:* rmw",  # video capture
        "c 226:* rw",  # GPU render nodes
        "b 8:* m",  # creating the node alone does not open it
        "${DEVICE_RULE}",
        "nonsense",
    ],
)
def test_cg032_ignores_ordinary_device_rules(tmp_path: Path, rule: str) -> None:
    assert "CG032" not in _findings(tmp_path, f"device_cgroup_rules: ['{rule}']")
