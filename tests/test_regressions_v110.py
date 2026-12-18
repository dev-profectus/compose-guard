"""Regression tests for the v1.1.0 P1 fixes (audit items #1-#7)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from compose_guard import __version__
from compose_guard.cli import main
from compose_guard.config import ConfigError, load_config
from compose_guard.parser import ComposeParseError, load_compose_file
from compose_guard.rules import scan_compose_file
from compose_guard.sarif import reports_to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]

HARDENED_SERVICE = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cap_drop: [ALL]
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    cpus: "0.5"
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
"""


def _compose(tmp_path: Path, extra: str = "", name: str = "docker-compose.yml") -> Path:
    path = tmp_path / name
    path.write_text("services:\n  app:\n" + HARDENED_SERVICE + extra, encoding="utf-8")
    return path


def _rule_ids(path: Path) -> set[str]:
    return {f.rule_id for f in scan_compose_file(path).findings}


# --- #1 version bump -------------------------------------------------------------------


def test_version_is_consistent_across_package_and_action() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    action = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert __version__ == "1.5.0"
    assert pyproject["project"]["version"] == __version__
    assert f"ghcr.io/dev-profectus/compose-guard:{__version__}" in action


# --- #2 multiple targets (pre-commit) --------------------------------------------------


def test_cli_accepts_multiple_files(tmp_path: Path, capsys) -> None:
    clean = _compose(tmp_path, name="docker-compose.yml")
    risky = _compose(tmp_path, "    privileged: true\n", name="compose.override.yml")

    rc = main([str(clean), str(risky), str(clean), "--format", "json"])
    data = json.loads(capsys.readouterr().out)

    assert rc == 1
    assert len(data["reports"]) == 2  # duplicate path scanned once
    assert data["reports"][0]["score"] == 100


def test_cli_multiple_clean_files_pass(tmp_path: Path, capsys) -> None:
    a = _compose(tmp_path, name="a-compose.yml")
    b = _compose(tmp_path, name="b-compose.yml")
    assert main([str(a), str(b)]) == 0


def test_pre_commit_hook_metadata() -> None:
    hook = (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "CG001-CG023" in hook
    assert "compose-guard" in hook


# --- #3 SARIF ------------------------------------------------------------------------


def test_sarif_numeric_severity_and_relative_uri(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sub = tmp_path / "stacks"
    sub.mkdir()
    compose = _compose(sub, "    privileged: true\n    cap_add: [SYS_ADMIN]\n")
    monkeypatch.chdir(tmp_path)

    sarif = reports_to_sarif([scan_compose_file(compose)])
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    severities = {r["id"]: r["properties"]["security-severity"] for r in rules}
    location = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]

    assert severities["CG001"] == "9.5"
    assert severities["CG003"] == "8.0"
    assert all(0.0 <= float(v) <= 10.0 for v in severities.values())
    assert location == {"uri": "stacks/docker-compose.yml", "uriBaseId": "%SRCROOT%"}
    assert run["tool"]["driver"]["version"] == __version__


def test_sarif_uri_outside_workspace_is_file_uri(tmp_path: Path) -> None:
    compose = _compose(tmp_path, "    privileged: true\n")
    sarif = reports_to_sarif([scan_compose_file(compose)], base_dir=tmp_path / "elsewhere")
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert loc["uri"].startswith("file://")
    assert "uriBaseId" not in loc


# --- #4 YAML 1.2-like numbers ----------------------------------------------------------


@pytest.mark.parametrize("port", ["22:22", "2222:22", "53:53"])
def test_sexagesimal_port_is_not_coerced_to_int(tmp_path: Path, port: str) -> None:
    compose = _compose(tmp_path, f"    ports:\n      - {port}\n")
    services = load_compose_file(compose)
    assert services["app"]["ports"] == [port]
    assert "CG006" in _rule_ids(compose)


def test_regular_numbers_still_resolve(tmp_path: Path) -> None:
    compose = _compose(tmp_path, "    ports:\n      - 8080\n    stop_grace_period: 1.5\n")
    cfg = load_compose_file(compose)["app"]
    assert cfg["ports"] == [8080]
    assert cfg["stop_grace_period"] == 1.5
    assert cfg["read_only"] is True


# --- #5 CG005 runtime sockets ----------------------------------------------------------


@pytest.mark.parametrize(
    "volume",
    [
        "/var/run/docker.sock:/var/run/docker.sock:ro",
        "/var/run/docker.sock:/var/run/docker.sock",
        "/run/containerd/containerd.sock:/run/containerd/containerd.sock:ro",
        "/run/podman/podman.sock:/var/run/docker.sock:ro",
        "/var/run/docker.sock.raw:/var/run/docker.sock",
        "//./pipe/docker_engine://./pipe/docker_engine",
    ],
)
def test_cg005_flags_runtime_socket_even_read_only(tmp_path: Path, volume: str) -> None:
    compose = _compose(tmp_path, f"    volumes:\n      - {volume}\n")
    assert "CG005" in _rule_ids(compose)


def test_cg005_flags_long_syntax_read_only_socket(tmp_path: Path) -> None:
    compose = _compose(
        tmp_path,
        "    volumes:\n"
        "      - type: bind\n"
        "        source: /var/run/docker.sock\n"
        "        target: /var/run/docker.sock\n"
        "        read_only: true\n",
    )
    findings = [f for f in scan_compose_file(compose).findings if f.rule_id == "CG005"]
    assert findings and "proxy" in findings[0].remediation
    assert ":ro" not in findings[0].remediation


def test_cg005_ignores_unrelated_sockets_and_volumes(tmp_path: Path) -> None:
    compose = _compose(
        tmp_path,
        "    volumes:\n"
        "      - /var/run/mysqld/mysqld.sock:/var/run/mysqld/mysqld.sock\n"
        "      - ./data:/data\n"
        "      - dockerdata:/var/lib/data\n",
    )
    assert "CG005" not in _rule_ids(compose)


# --- #6 CG007 interpolation defaults ---------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "${DB_PASSWORD:-SuperS3cretValue}",
        "${DB_PASSWORD-SuperS3cretValue}",
        "${DB_PASSWORD:+SuperS3cretValue}",
        "${DB_PASSWORD:-${OTHER:-SuperS3cretValue}}",
    ],
)
def test_cg007_flags_literal_interpolation_default(tmp_path: Path, value: str) -> None:
    compose = _compose(tmp_path, f'    environment:\n      DB_PASSWORD: "{value}"\n')
    assert "CG007" in _rule_ids(compose)


@pytest.mark.parametrize(
    "value",
    ["${DB_PASSWORD}", "$DB_PASSWORD", "${DB_PASSWORD:?must be set}", "${DB_PASSWORD?err}",
     "${DB_PASSWORD:-}", "${DB_PASSWORD:-${VAULT_PASSWORD}}"],
)
def test_cg007_accepts_externalized_values(tmp_path: Path, value: str) -> None:
    compose = _compose(tmp_path, f'    environment:\n      - "DB_PASSWORD={value}"\n')
    assert "CG007" not in _rule_ids(compose)


# --- #7 resilience & config validation ---------------------------------------------------


def test_non_utf8_compose_returns_2(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_bytes(b"services:\n  app:\n    image: caf\xe9\n")
    with pytest.raises(ComposeParseError):
        load_compose_file(compose)
    assert main([str(compose), "--fail-on", "none"]) == 2
    assert "Error:" in capsys.readouterr().err


def test_deeply_nested_yaml_returns_2(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("a: " + "[" * 20000 + "]" * 20000 + "\n", encoding="utf-8")
    assert main([str(compose), "--fail-on", "none"]) == 2
    assert "too deep" in capsys.readouterr().err


@pytest.mark.parametrize(
    "config",
    [
        "fail_on: hgh\n",
        "min_score: abc\n",
        "min_score: 101\n",
        "min_score: true\n",
        "ignore: CG001\n",
        "ignore_services: [CG001]\n",
        "ignore_services:\n  web: CG001\n",
        "ignore: [CG001\n",
        "- just\n- a list\n",
    ],
)
def test_invalid_config_returns_2(tmp_path: Path, capsys, config: str) -> None:
    (tmp_path / ".compose-guard.yml").write_text(config, encoding="utf-8")
    _compose(tmp_path)
    with pytest.raises(ConfigError):
        load_config(tmp_path / ".compose-guard.yml")
    assert main([str(tmp_path), "--fail-on", "none"]) == 2
    assert "Error:" in capsys.readouterr().err


def test_valid_and_empty_config_load(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".compose-guard.yml"
    cfg_path.write_text("", encoding="utf-8")
    assert load_config(cfg_path).fail_on is None

    cfg_path.write_text(
        "ignore: [cg009]\nignore_services:\n  web: [CG002]\nfail_on: CRITICAL\nmin_score: 0\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.ignore == {"CG009"}
    assert cfg.ignore_services == {"web": {"CG002"}}
    assert cfg.fail_on == "critical"
    assert cfg.min_score == 0
