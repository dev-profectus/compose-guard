"""--fix: add missing hardening settings, show a diff, write only when asked."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest

from compose_guard import fix as fix_module
from compose_guard.cli import main
from compose_guard.parser import load_yaml_text
from compose_guard.rules import scan_compose_file

SAMPLE = """\
# demo
services:
  web:
    # the image
    image: nginx:1.27
    cap_drop: [NET_RAW]
    security_opt:
      - seccomp:default
  db:
    image: postgres:16
    read_only: false
    mem_limit: 0
"""


def _write(tmp_path: Path, text: str, name: str = "compose.yml") -> Path:
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8"))
    return path


def _rules(path: Path, service: str) -> set[str]:
    return {f.rule_id for f in scan_compose_file(path).findings if f.service == service}


@pytest.mark.parametrize("flag", ["--fix", "--fix-diff"])
def test_the_default_shows_a_diff_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    path = _write(tmp_path, SAMPLE)

    assert main([str(path), flag]) == 0

    out, err = capsys.readouterr()
    assert "+    read_only: true" in out
    assert "-    cap_drop: [NET_RAW]" in out and "+    cap_drop: [ALL, NET_RAW]" in out
    assert "not written" in err
    assert path.read_bytes() == SAMPLE.encode()


def test_write_adds_only_what_is_missing_and_keeps_the_rest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(tmp_path, SAMPLE)
    before = scan_compose_file(path).score

    assert main([str(path), "--fix", "--write"]) == 0

    err = capsys.readouterr().err
    fixed = path.read_text(encoding="utf-8")
    services = load_yaml_text(fixed)["services"]
    assert services["web"]["cap_drop"] == ["ALL", "NET_RAW"]
    assert services["web"]["security_opt"] == ["no-new-privileges:true", "seccomp:default"]
    assert services["web"]["read_only"] is True
    assert services["web"]["mem_limit"] == "512m"
    # What the author set is left as it is, however weak.
    assert services["db"]["read_only"] is False
    assert services["db"]["mem_limit"] == 0
    assert "skipped CG009 (db)" in err
    for line in SAMPLE.splitlines():
        if "cap_drop" not in line:
            assert line in fixed.splitlines()
    assert _rules(path, "web").isdisjoint(fix_module.FIXABLE_RULES)
    after = scan_compose_file(path).score
    assert after > before
    assert f"score {before} -> {after} (written)" in err


def test_a_second_run_changes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(tmp_path, SAMPLE)
    main([str(path), "--fix", "--write"])
    once = path.read_bytes()
    capsys.readouterr()

    assert main([str(path), "--fix", "--write"]) == 0

    out, err = capsys.readouterr()
    assert out == ""
    assert "nothing to add" in err
    assert path.read_bytes() == once


@pytest.mark.parametrize(
    ("encoding", "newline"), [("utf-8-sig", "\r\n"), ("utf-16", "\r\n"), ("utf-8", "\n")]
)
def test_encoding_and_line_endings_are_kept(tmp_path: Path, encoding: str, newline: str) -> None:
    path = tmp_path / "compose.yml"
    path.write_bytes(SAMPLE.replace("\n", newline).encode(encoding))
    bom = path.read_bytes()[:2]

    assert main([str(path), "--fix", "--write"]) == 0

    raw = path.read_bytes()
    text = raw.decode(encoding)
    assert raw[:2] == bom
    assert text.count("\n") == text.count(newline)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("  web: {image: nginx}\n", "flow style"),
        ("  web: &web\n    image: nginx\n  copy: *web\n", "anchor"),
        ("  web:\n    extends: {file: base.yml, service: web}\n", "extends"),
    ],
)
def test_layouts_that_are_not_edited(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], body: str, reason: str
) -> None:
    _write(tmp_path, "services:\n  web:\n    image: nginx\n", "base.yml")
    path = _write(tmp_path, "services:\n" + body)

    assert main([str(path), "--fix", "--write"]) == 0

    assert reason in capsys.readouterr().err
    assert path.read_bytes() == ("services:\n" + body).encode()


def test_a_shared_or_merged_list_is_not_edited(tmp_path: Path) -> None:
    text = (
        "x-defaults: &defaults\n  cap_drop: [NET_RAW]\n"
        "x-opts: &opts\n  - seccomp:default\n"
        "services:\n  web:\n    <<: *defaults\n    image: nginx\n    security_opt: *opts\n"
    )
    path = _write(tmp_path, text)

    assert main([str(path), "--fix", "--write"]) == 0

    data = load_yaml_text(path.read_text(encoding="utf-8"))
    assert data["x-defaults"] == {"cap_drop": ["NET_RAW"]}
    assert data["x-opts"] == ["seccomp:default"]
    assert data["services"]["web"]["cap_drop"] == ["NET_RAW"]
    assert data["services"]["web"]["read_only"] is True


@pytest.mark.parametrize(
    "setting",
    [
        "deploy: {resources: {limits: {memory: 1g, cpus: '2', pids: 50}}}",
        "deploy: {resources: {reservations: {memory: 1g}}}",
        "mem_reservation: 1g\n    cpu_quota: 50000\n    pids_limit: 0",
        "memswap_limit: 256m",
    ],
)
def test_a_limit_written_another_way_is_not_contradicted(tmp_path: Path, setting: str) -> None:
    path = _write(tmp_path, f"services:\n  web:\n    image: nginx\n    {setting}\n")

    assert main([str(path), "--fix", "--write"]) == 0

    web = load_yaml_text(path.read_text(encoding="utf-8"))["services"]["web"]
    assert "mem_limit" not in web


def test_no_service_limit_is_added_next_to_deploy_limits(tmp_path: Path) -> None:
    """Compose rejects 'cpus' beside 'deploy.resources.limits' that only sets 'memory'."""
    path = _write(
        tmp_path,
        "services:\n  web:\n    image: nginx\n    deploy: {resources: {limits: {memory: 1g}}}\n",
    )

    assert main([str(path), "--fix", "--write"]) == 0

    web = load_yaml_text(path.read_text(encoding="utf-8"))["services"]["web"]
    assert {"mem_limit", "cpus", "pids_limit"}.isdisjoint(web)
    assert web["cap_drop"] == ["ALL"]


def test_ignored_rules_are_not_fixed(tmp_path: Path) -> None:
    path = _write(tmp_path, "services:\n  web:\n    image: nginx\n")

    assert main([str(path), "--fix", "--write", "--ignore", "CG009,CG021"]) == 0

    web = load_yaml_text(path.read_text(encoding="utf-8"))["services"]["web"]
    assert "read_only" not in web and "cpus" not in web
    assert web["cap_drop"] == ["ALL"]


def test_the_diff_does_not_print_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(
        tmp_path,
        "services:\n"
        "  web:\n"
        "    image: nginx\n"
        "    environment:\n"
        "      DB_PASSWORD: hunter2-value\n"
        "      HARMLESS_NAME: other-value\n"
        "  db:\n"
        "    command: run --password=cmd-value\n"
        "    image: postgres\n",
    )

    assert main([str(path), "--fix"]) == 0

    out = capsys.readouterr().out
    assert "hidden" in out
    for value in ("hunter2-value", "other-value", "cmd-value"):
        assert value not in out


@pytest.mark.parametrize(
    "text",
    [
        # Merged into 'environment' from somewhere else in the file.
        "x-env: &env\n  GREETING: other-value\nservices:\n  web:\n    image: nginx\n"
        "    environment:\n      <<: *env\n",
        "services:\n  web:\n    image: nginx\n    environment:\n      - GREETING=other-value:\n",
        "services:\n  web:\n    image: nginx\n    environment:\n      GREETING: >-\n"
        "        other-value:\n  db:\n    image: postgres\n",
    ],
    ids=["merge-key", "ends-with-colon", "folded"],
)
def test_the_diff_hides_an_environment_however_it_is_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    assert main([str(_write(tmp_path, text)), "--fix"]) == 0

    out = capsys.readouterr().out
    assert "+    read_only: true" in out
    assert "other-value" not in out


def test_the_diff_cannot_drive_the_ci_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(
        tmp_path,
        "services:\n  web:\n    # ##[error]x \x9b31m\n    image: nginx\n",
    )

    main([str(path), "--fix"])

    out = capsys.readouterr().out
    assert "##[" not in out and "\x9b" not in out


def test_a_symlinked_file_is_not_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = _write(tmp_path, SAMPLE, "real.yml")
    link = tmp_path / "compose.yml"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available")

    assert main([str(link), "--fix", "--write"]) == 2

    assert "symbolic link" in capsys.readouterr().err
    assert target.read_bytes() == SAMPLE.encode()
    assert link.is_symlink()


def test_a_non_regular_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same refusal where the platform cannot create symlinks."""
    path = _write(tmp_path, SAMPLE)
    report = scan_compose_file(path)
    monkeypatch.setattr(fix_module.stat, "S_ISREG", lambda _mode: False)

    with pytest.raises(fix_module.FixError, match="symbolic link"):
        fix_module.plan_fix(path, report)


def test_a_file_changed_meanwhile_is_not_overwritten(tmp_path: Path) -> None:
    path = _write(tmp_path, SAMPLE)
    plan = fix_module.plan_fix(path, scan_compose_file(path))
    path.write_bytes(b"services: {}\n")

    with pytest.raises(fix_module.FixError, match="changed"):
        fix_module.write_fix(plan)

    assert path.read_bytes() == b"services: {}\n"


def test_a_failed_write_leaves_the_file_and_no_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(tmp_path, SAMPLE)

    def _fail(*_args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _fail)

    assert main([str(path), "--fix", "--write"]) == 2

    assert "Cannot write" in capsys.readouterr().err
    assert path.read_bytes() == SAMPLE.encode()
    assert [p.name for p in tmp_path.iterdir()] == ["compose.yml"]


@pytest.mark.parametrize(
    "extra",
    [
        ["--write"],
        ["--fix-diff", "--write"],
        ["--fix", "--format", "json"],
        ["--fix", "--fail-on", "low"],
        ["--fix", "--min-score", "90"],
    ],
)
def test_options_that_do_not_go_together(tmp_path: Path, extra: list[str]) -> None:
    path = _write(tmp_path, SAMPLE)

    assert main([str(path), *extra]) == 2

    assert path.read_bytes() == SAMPLE.encode()


def test_a_non_string_service_name_does_not_crash(tmp_path: Path) -> None:
    path = _write(tmp_path, "services:\n  123:\n    image: nginx\n")

    assert main([str(path), "--fix", "--write"]) == 0


def test_included_files_are_not_edited_through_the_root_file(tmp_path: Path) -> None:
    other = _write(tmp_path, "services:\n  api:\n    image: nginx\n", "other.yml")
    root = _write(tmp_path, "include: [other.yml]\nservices:\n  web:\n    image: nginx\n")

    assert main([str(root), "--fix", "--write"]) == 0

    assert other.read_text(encoding="utf-8") == "services:\n  api:\n    image: nginx\n"
    assert "read_only: true" in root.read_text(encoding="utf-8")


DOCKER = shutil.which("docker")


@pytest.mark.skipif(DOCKER is None, reason="needs Docker Compose (runs in CI)")
def test_docker_compose_accepts_the_patched_file(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        SAMPLE + "  worker:\n    image: redis:7\n    deploy:\n      resources:\n"
        "        limits:\n          memory: 1g\n  cache:\n    image: redis:7\n"
        "    mem_reservation: 1g\n  queue:\n    image: redis:7\n    deploy:\n      replicas: 2\n"
        "      resources:\n        reservations:\n          memory: 1g\n",
    )
    assert main([str(path), "--fix", "--write"]) == 0

    result = subprocess.run(  # nosec B603
        [str(DOCKER), "compose", "-f", str(path), "config", "-q"],
        capture_output=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )

    assert result.returncode == 0, result.stderr
