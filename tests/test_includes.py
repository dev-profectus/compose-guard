"""Local 'include' files are followed inside the project, and only there."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from compose_guard import includes
from compose_guard.models import ScanReport
from compose_guard.rules import scan_compose_file

# Scores 100/100 on its own.
SAFE = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cpus: "0.5"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck: {test: ["CMD", "true"]}
    logging: {options: {max-size: "10m"}}
"""


def _write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _service(name: str, extra: str = "", top: str = "") -> str:
    return f"{top}services:\n  {name}:\n{SAFE}" + (f"    {extra}\n" if extra else "")


def _found(report: ScanReport) -> list[tuple[str, str]]:
    return [(f.rule_id, f.service) for f in report.findings]


def test_included_services_are_judged_by_every_rule(tmp_path: Path) -> None:
    _write(tmp_path, "db/compose.yml", _service("db", "privileged: true", "include: [c.yml]\n"))
    _write(tmp_path, "db/c.yml", _service("cache", "network_mode: host"))
    main = _write(tmp_path, "compose.yml", _service("web", top="include: [db/compose.yml]\n"))
    report = scan_compose_file(main)
    assert _found(report) == [("CG001", "db"), ("CG002", "cache")]
    assert report.services_scanned == 3
    assert report.findings[1].detail.startswith("In included file 'db/c.yml': ")


@pytest.mark.parametrize(
    "path",
    [
        "../outside.yml",
        "sub/../../outside.yml",
        "/etc/passwd",
        "//host.example/share/a.yml",
        "\\\\\\\\host\\\\share\\\\a.yml",
        "C:/outside.yml",
        "~/outside.yml",
        "https://example.com/a.yml",
    ],
)
def test_a_path_out_of_the_project_is_not_read(tmp_path: Path, path: str) -> None:
    _write(tmp_path, "outside.yml", _service("secret", "privileged: true"))
    main = _write(
        tmp_path, "project/compose.yml", _service("web", top=f'include: ["{path}"]\n')
    )
    report = scan_compose_file(main)
    assert _found(report) == [("CG034", "include")]
    assert report.services_scanned == 1


def test_a_link_is_not_followed(tmp_path: Path) -> None:
    outside = _write(tmp_path, "outside.yml", _service("secret", "privileged: true"))
    main = _write(tmp_path, "project/compose.yml", _service("web", top="include: [in.yml]\n"))
    try:
        os.symlink(outside, main.parent / "in.yml")
    except OSError:
        pytest.skip("symbolic links need a privilege here")
    report = scan_compose_file(main)
    assert _found(report) == [("CG034", "include")]
    assert "symbolic link" in report.findings[0].detail


def test_cycles_end(tmp_path: Path) -> None:
    _write(tmp_path, "b.yml", _service("b", top="include: [compose.yml, b.yml]\n"))
    main = _write(tmp_path, "compose.yml", _service("a", top="include: [b.yml]\n"))
    report = scan_compose_file(main)
    assert _found(report) == [("CG034", "include")]
    assert report.findings[0].detail.count("include cycle") == 2
    assert report.services_scanned == 2


def test_a_file_included_twice_is_read_once(tmp_path: Path) -> None:
    _write(tmp_path, "c.yml", _service("c", "privileged: true"))
    _write(tmp_path, "b.yml", "include: [c.yml]\n")
    main = _write(tmp_path, "compose.yml", "include: [b.yml, c.yml, ./c.yml]\n")
    assert _found(scan_compose_file(main)) == [("CG001", "c")]


@pytest.mark.parametrize(
    ("limit", "value", "reason"),
    [
        ("MAX_INCLUDED_FILES", 2, "too many included files"),
        ("MAX_INCLUDE_DEPTH", 2, "included too deeply"),
        ("MAX_INCLUDED_BYTES", 5, "too large"),
    ],
)
def test_the_limits_stop_the_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, reason: str
) -> None:
    for number in range(1, 5):
        _write(tmp_path, f"f{number}.yml", f"include: [f{number + 1}.yml]\n")
    main = _write(tmp_path, "compose.yml", "include: [f1.yml]\n")
    monkeypatch.setattr(includes, limit, value)
    assert reason in scan_compose_file(main).findings[0].detail


@pytest.mark.parametrize(
    ("include", "reason"),
    [
        ("[missing.yml]", "not found"),
        ("[folder]", "not a file"),
        ("[broken.yml]", "cannot be parsed"),
        ("[{path: [ok.yml, ok2.yml]}]", "several files merged"),
    ],
)
def test_what_cannot_be_followed_is_reported(tmp_path: Path, include: str, reason: str) -> None:
    (tmp_path / "folder").mkdir()
    _write(tmp_path, "broken.yml", "a: [")
    main = _write(tmp_path, "compose.yml", f"include: {include}\n")
    assert reason in scan_compose_file(main).findings[0].detail


def test_a_variable_path_is_read_and_still_reported(tmp_path: Path) -> None:
    _write(tmp_path, "a.yml", _service("a", "privileged: true"))
    main = _write(tmp_path, "compose.yml", "include: ['${EXTRA:-a.yml}']\n")
    assert _found(scan_compose_file(main)) == [("CG001", "a"), ("CG034", "include")]


@pytest.mark.parametrize("declared_in", ["main", "included"])
def test_a_host_path_behind_a_volume_of_another_file(tmp_path: Path, declared_in: str) -> None:
    volume = "volumes: {data: {driver_opts: {o: bind, device: /etc}}}\n"
    mount = 'volumes: ["data:/x"]'
    main_is_owner = declared_in == "main"
    _write(tmp_path, "a.yml", _service("a", mount) if main_is_owner else volume)
    main = _write(
        tmp_path,
        "compose.yml",
        "include: [a.yml]\n" + volume
        if main_is_owner
        else _service("web", mount, "include: [a.yml]\n"),
    )
    assert "CG013" in {f.rule_id for f in scan_compose_file(main).findings}


def test_project_directory_moves_the_base_of_nested_includes(tmp_path: Path) -> None:
    _write(tmp_path, "base/n.yml", _service("nested", "privileged: true"))
    _write(tmp_path, "sub/a.yml", "include: [n.yml]\n")
    main = _write(
        tmp_path, "compose.yml", "include: [{path: sub/a.yml, project_directory: base}]\n"
    )
    assert _found(scan_compose_file(main)) == [("CG001", "nested")]


def test_a_target_of_the_run_is_not_judged_twice(tmp_path: Path) -> None:
    other = _write(tmp_path, "a.yml", _service("a", "privileged: true"))
    main = _write(tmp_path, "compose.yml", "include: [a.yml]\n")
    assert scan_compose_file(main, scanned={main.resolve(), other.resolve()}).findings == []


@pytest.mark.parametrize(
    ("ports", "flagged"),
    [
        ('["127.0.0.1:25:25"]', True),
        ('["127.0.0.1:1000-1100:1000-1100"]', True),
        ('[{published: "53", target: 53, host_ip: 127.0.0.1}]', True),
        ('["127.0.0.1:80:8080", "127.0.0.1:443:8443"]', False),
        ('["127.0.0.1:8080:80", "127.0.0.1::80", "127.0.0.1:0:80"]', False),
        ('["127.0.0.1:${PORT}:80"]', False),
    ],
)
def test_privileged_host_ports(tmp_path: Path, ports: str, flagged: bool) -> None:
    main = _write(tmp_path, "compose.yml", _service("web", f"ports: {ports}"))
    assert ("CG036" in {f.rule_id for f in scan_compose_file(main).findings}) is flagged


@pytest.mark.parametrize("mode", ["bridge", "default", '"${MODE:-default}"'])
def test_the_default_bridge(tmp_path: Path, mode: str) -> None:
    main = _write(tmp_path, "compose.yml", _service("web", f"network_mode: {mode}"))
    assert _found(scan_compose_file(main)) == [("CG037", "web")]


@pytest.mark.parametrize("path", [".", "./", "sub/.."])
def test_the_project_folder_itself_is_not_a_file(tmp_path: Path, path: str) -> None:
    main = _write(tmp_path, "compose.yml", _service("web", top=f'include: ["{path}"]\n'))
    [finding] = scan_compose_file(main).findings
    assert finding.rule_id == "CG034"
    assert "not a file" in finding.detail
