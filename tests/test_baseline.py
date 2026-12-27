"""--baseline: only findings that the repository did not already have are reported."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from compose_guard.cli import main

LEGACY = "services:\n  web:\n    image: nginx:1.27\n    cap_add: [NET_ADMIN]\n"


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "compose.yml").write_text(LEGACY)
    monkeypatch.chdir(tmp_path)
    assert main(["compose.yml", "--write-baseline", "baseline.json"]) == 0
    return tmp_path


def _scan(capsys, *extra: str) -> tuple[int, list[tuple[str, str]]]:
    capsys.readouterr()
    rc = main([*(extra or ("compose.yml",)), "--baseline", "baseline.json", "--format", "json"])
    reports = json.loads(capsys.readouterr().out)["reports"]
    return rc, [(f["rule_id"], f["service"]) for r in reports for f in r["findings"]]


def test_known_findings_pass_and_are_counted(repo: Path, capsys) -> None:
    capsys.readouterr()
    assert main(["compose.yml", "--baseline", "baseline.json", "--min-score", "100"]) == 0
    assert "known finding(s) not reported" in capsys.readouterr().err


def test_a_new_setting_is_reported(repo: Path, capsys) -> None:
    (repo / "compose.yml").write_text(LEGACY + "    privileged: true\n")
    assert _scan(capsys) == (1, [("CG001", "web")])


def test_a_worse_value_of_a_known_finding_is_new(repo: Path, capsys) -> None:
    (repo / "compose.yml").write_text(LEGACY.replace("NET_ADMIN", "NET_ADMIN, SYS_ADMIN"))
    assert _scan(capsys) == (1, [("CG003", "web")])


def test_the_scan_directory_does_not_change_the_fingerprints(
    repo: Path, capsys, monkeypatch
) -> None:
    (repo / "sub").mkdir()
    monkeypatch.chdir(repo / "sub")
    capsys.readouterr()
    assert main(["../compose.yml", "--baseline", "../baseline.json", "--min-score", "100"]) == 0


def test_the_same_findings_in_another_file_are_new(repo: Path, capsys) -> None:
    (repo / "other").mkdir()
    (repo / "other" / "compose.yml").write_text(LEGACY)
    rc, found = _scan(capsys, ".")
    assert rc == 1
    assert ("CG003", "web") in found


@pytest.mark.parametrize(
    "content",
    ["", "[]", "{}", '{"tool": "compose-guard", "version": 2, "findings": []}',
     '{"tool": "compose-guard", "version": 1, "findings": [1]}', "[" * 100_000],
)
def test_a_bad_baseline_is_an_error_not_an_empty_one(repo: Path, capsys, content: str) -> None:
    (repo / "baseline.json").write_text(content)
    assert main(["compose.yml", "--baseline", "baseline.json"]) == 2
    assert capsys.readouterr().err.startswith("Error: ")


def test_missing_baseline_is_an_error(repo: Path) -> None:
    assert main(["compose.yml", "--baseline", "nope.json"]) == 2


def test_baseline_holds_no_values_from_the_file(repo: Path) -> None:
    (repo / "compose.yml").write_text(LEGACY + "    environment:\n      DB_PASSWORD: hunter2\n")
    assert main(["compose.yml", "--write-baseline", "baseline.json"]) == 0
    recorded = (repo / "baseline.json").read_text()
    assert "hunter2" not in recorded and "NET_ADMIN" not in recorded


def test_a_compose_file_is_never_overwritten_by_a_baseline(repo: Path, capsys) -> None:
    (repo / "other.yml").write_text(LEGACY)
    assert main(["--write-baseline", "compose.yml", "other.yml"]) == 2
    assert (repo / "compose.yml").read_text() == LEGACY
    assert "Will not overwrite" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        "[" * 100_000,
        '{"tool":"compose-guard","version":1,"findings":[],"x":' + "9" * 10_000 + "}",
        '{"tool":"compose-guard","version":1,"findings":[' + " " * (5 * 1024 * 1024) + "]}",
    ],
    ids=["deeply-nested", "huge-integer", "over-the-size-limit"],
)
def test_a_hostile_baseline_is_a_clean_error(repo: Path, capsys, content: str) -> None:
    (repo / "baseline.json").write_text(content)
    assert main(["compose.yml", "--baseline", "baseline.json"]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_a_baseline_that_could_not_be_read_back_is_not_written(
    repo: Path, capsys, monkeypatch
) -> None:
    before = (repo / "baseline.json").read_bytes()
    monkeypatch.setattr("compose_guard.baseline.MAX_BASELINE_BYTES", 40)
    assert main(["compose.yml", "--write-baseline", "baseline.json"]) == 2
    assert (repo / "baseline.json").read_bytes() == before


def _link(link: Path, to: Path) -> None:
    try:
        link.symlink_to(to)
    except OSError:
        pytest.skip("this system does not allow symlinks")


@pytest.mark.parametrize("victim", ["compose.yml", "outside.txt"])
def test_a_baseline_is_never_written_through_a_symlink(repo: Path, capsys, victim: str) -> None:
    (repo / "outside.txt").write_text("keep me\n")
    _link(repo / "linked.json", repo / victim)
    before = (repo / victim).read_bytes()
    assert main(["compose.yml", "--write-baseline", "linked.json"]) == 2
    assert (repo / victim).read_bytes() == before


def test_a_baseline_that_is_not_a_regular_file_is_refused(repo: Path, capsys) -> None:
    (repo / "folder.json").mkdir()
    assert main(["compose.yml", "--baseline", "folder.json"]) == 2
