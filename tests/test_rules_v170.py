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
