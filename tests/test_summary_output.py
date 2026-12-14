"""Tests for the compact --summary output and its exit codes."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.cli import format_summary_report, main
from compose_guard.models import ScanReport

HARDENED = """\
services:
  app:
    image: nginx:1.27.0
    user: "1000"
    read_only: true
    restart: unless-stopped
    mem_limit: 128m
    cpus: 0.5
    pids_limit: 100
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      test: ["CMD", "true"]
    logging:
      options:
        max-size: 10m
"""
PRIVILEGED = HARDENED + "    privileged: true\n"


def _write(folder: Path, name: str, content: str) -> Path:
    path = folder / name
    path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.parametrize("flag", [["--summary"], ["--format", "summary"]])
def test_single_file_is_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: list[str]
) -> None:
    path = _write(tmp_path, "compose.yml", HARDENED)
    assert main([str(path), *flag]) == 0
    assert capsys.readouterr().out == f"{path}: 100/100 A C=0 H=0 M=0 L=0\n"


def test_multiple_files_get_one_line_each_and_the_worst_sets_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, "a-compose.yml", HARDENED)
    _write(tmp_path, "b-compose.yml", PRIVILEGED)
    assert main([str(tmp_path), "--summary"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0].endswith("a-compose.yml: 100/100 A C=0 H=0 M=0 L=0")
    assert "b-compose.yml: 75/100 B C=1 H=0 M=0 L=0" in lines[1]


@pytest.mark.parametrize(
    ("options", "code"),
    [
        (["--fail-on", "none"], 0),
        (["--fail-on", "critical"], 1),
        (["--fail-on", "none", "--min-score", "75"], 0),
        (["--fail-on", "none", "--min-score", "76"], 1),
    ],
)
def test_summary_keeps_fail_on_and_min_score(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], options: list[str], code: int
) -> None:
    path = _write(tmp_path, "compose.yml", PRIVILEGED)
    assert main([str(path), "--summary", *options]) == code
    assert len(capsys.readouterr().out.splitlines()) == 1


def test_summary_cannot_be_combined_with_another_format(tmp_path: Path) -> None:
    path = _write(tmp_path, "compose.yml", HARDENED)
    with pytest.raises(SystemExit) as error:
        main([str(path), "--summary", "--format", "json"])
    assert error.value.code == 2


def test_control_characters_in_a_path_cannot_add_lines() -> None:
    report = ScanReport(target="a\n::error::x\x1b[31m.yml", services_scanned=0)
    assert format_summary_report([report]) == "a?::error::x?[31m.yml: 100/100 A C=0 H=0 M=0 L=0"
