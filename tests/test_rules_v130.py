"""Unit, SARIF and --list-rules tests for the v1.3.0 rules CG021-CG023."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.models import Severity
from compose_guard.rules import RULE_CATALOG, scan_compose_file
from compose_guard.sarif import reports_to_sarif

# Passes CG001-CG020; CPU and logging settings are added by each test.
BASE_SERVICE = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
"""
CPU_OK = 'cpus: "0.5"'
LOG_OK = 'logging:\n  options:\n    max-size: "10m"\n    max-file: "3"'

NEW_RULES = {
    "CG021": (Severity.LOW, "CIS Docker Benchmark 5.11", "3.0", "note"),
    "CG022": (Severity.HIGH, "CWE-250", "8.0", "error"),
    "CG023": (Severity.LOW, "CIS Docker Benchmark 5.x", "3.0", "note"),
}


def _write(tmp_path: Path, *extras: str, header: str = "") -> Path:
    body = "".join(
        f"    {line}\n" for extra in extras for line in extra.splitlines() if line.strip()
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"{header}services:\n  app:\n{BASE_SERVICE}{body}", encoding="utf-8")
    return compose


def _findings(tmp_path: Path, *extras: str, header: str = "") -> dict[str, object]:
    report = scan_compose_file(_write(tmp_path, *extras, header=header))
    return {f.rule_id: f for f in report.findings}


def test_fully_hardened_service_scores_100(tmp_path: Path) -> None:
    report = scan_compose_file(_write(tmp_path, CPU_OK, LOG_OK))
    assert report.findings == []
    assert report.score == 100


@pytest.mark.parametrize("version", ['version: "2.4"\n', 'version: "3.9"\n', ""])
def test_all_new_rules_apply_to_v2_v3_and_unversioned_files(
    tmp_path: Path, version: str
) -> None:
    findings = _findings(tmp_path, "group_add: [docker]", header=version)
    assert set(findings) == set(NEW_RULES)
    for rule_id, (severity, reference, _score, _level) in NEW_RULES.items():
        assert findings[rule_id].severity is severity
        assert findings[rule_id].reference == reference


# --- CG021: CPU limit ------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "cpus: 0.5",
        "cpus: 2",
        'cpus: "1.5"',
        'cpus: "${CPU_LIMIT}"',
        "cpu_quota: 50000",
        'deploy:\n  resources:\n    limits:\n      cpus: "0.50"',
    ],
)
def test_cg021_accepts_a_real_cpu_cap(tmp_path: Path, extra: str) -> None:
    assert "CG021" not in _findings(tmp_path, extra, LOG_OK)


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "cpus: 0",
        'cpus: "0.0"',
        "cpus: -1",
        "cpus: true",
        'cpus: ""',
        "cpus: lots",
        "cpu_shares: 512",  # relative weight, not a cap
        "cpu_count: 2",
        "cpuset: '0,1'",
        'deploy:\n  resources:\n    reservations:\n      cpus: "0.5"',
        "deploy:\n  resources:\n    limits:\n      memory: 128m",
    ],
)
def test_cg021_flags_missing_or_unbounded_cpu(tmp_path: Path, extra: str) -> None:
    assert set(_findings(tmp_path, extra, LOG_OK)) == {"CG021"}


# --- CG022: privileged group_add -------------------------------------------------------


@pytest.mark.parametrize(
    "group", ["root", "0", "docker", "wheel", "sudo", "disk", "shadow", "adm", "' Docker '"]
)
def test_cg022_flags_each_privileged_group(tmp_path: Path, group: str) -> None:
    findings = _findings(tmp_path, CPU_OK, LOG_OK, f"group_add:\n  - {group}")
    assert set(findings) == {"CG022"}


def test_cg022_reports_sorted_unique_groups_once(tmp_path: Path) -> None:
    findings = _findings(
        tmp_path, CPU_OK, LOG_OK, "group_add: [docker, 0, DOCKER, 1001, audio]"
    )
    assert findings["CG022"].detail.endswith(": 0, docker.")


@pytest.mark.parametrize(
    "extra",
    [
        "group_add: [audio, video]",
        "group_add: [1001]",
        "group_add: ['dockerusers']",  # substring is not the docker group
        "group_add: []",
        "group_add: docker",  # invalid scalar form, rejected by Compose itself
        "",
    ],
)
def test_cg022_ignores_unprivileged_or_absent_groups(tmp_path: Path, extra: str) -> None:
    assert "CG022" not in _findings(tmp_path, CPU_OK, LOG_OK, extra)


# --- CG023: log rotation ---------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "logging: {}",
        "logging:\n  driver: json-file",
        "logging:\n  driver: local",
        'logging:\n  options:\n    max-file: "3"',  # ignored by Docker without max-size
        'logging:\n  options:\n    max-size: "0"',
        'logging:\n  options:\n    max-size: "0m"',
        'logging:\n  options:\n    max-size: "-1"',
        'logging:\n  options:\n    max-size: ""',
        "logging: none",  # invalid scalar form
    ],
)
def test_cg023_flags_unbounded_logs(tmp_path: Path, extra: str) -> None:
    assert set(_findings(tmp_path, CPU_OK, extra)) == {"CG023"}


@pytest.mark.parametrize(
    "extra",
    [
        LOG_OK,
        'logging:\n  driver: json-file\n  options:\n    max-size: "1g"',
        'logging:\n  driver: local\n  options:\n    max-size: "500k"',
        'logging:\n  options:\n    max-size: "${LOG_MAX_SIZE}"',
        "logging:\n  driver: none",
        "logging:\n  driver: 'none'",
        "logging:\n  driver: journald",
        "logging:\n  driver: syslog",
        "logging:\n  driver: fluentd",
    ],
)
def test_cg023_accepts_bounded_or_external_logging(tmp_path: Path, extra: str) -> None:
    assert "CG023" not in _findings(tmp_path, CPU_OK, extra)


# --- SARIF, --list-rules and suppression ------------------------------------------------


def test_sarif_export_describes_new_rules(tmp_path: Path) -> None:
    compose = _write(tmp_path, "group_add: [docker]")
    sarif = reports_to_sarif([scan_compose_file(compose)], base_dir=tmp_path)

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = {r["ruleId"]: r for r in run["results"]}
    assert set(rules) == set(results) == set(NEW_RULES)

    for rule_id, (_severity, reference, security_severity, level) in NEW_RULES.items():
        assert rules[rule_id]["properties"]["security-severity"] == security_severity
        assert reference in rules[rule_id]["properties"]["tags"]
        assert results[rule_id]["level"] == level
        assert results[rule_id]["message"]["text"].startswith("[app] ")


def test_cli_sarif_and_exit_codes(tmp_path: Path, capsys) -> None:
    compose = _write(tmp_path, "group_add: [docker]")
    assert main([str(compose), "--format", "sarif", "--fail-on", "high"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == set(NEW_RULES)
    assert main([str(compose), "--ignore", "CG022", "--fail-on", "medium"]) == 0


def test_ignore_suppresses_new_rules(tmp_path: Path) -> None:
    compose = _write(tmp_path, "group_add: [docker]")
    report = scan_compose_file(compose, ignore_rules={"cg021", "CG022", "CG023"})
    assert report.findings == []


def test_list_rules_includes_cg021_to_cg023(capsys) -> None:
    ids = [r["id"] for r in RULE_CATALOG]
    assert ids == [f"CG{i:03d}" for i in range(1, len(ids) + 1)]
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "CG021 [LOW     ] Missing container CPU limit (CIS 5.11)" in out
    assert "CG022 [HIGH    ] Privileged supplementary group (CWE-250)" in out
    assert "CG023 [LOW     ] Unbounded container logging (CIS 5.x)" in out

    assert main(["--list-rules", "--format", "json"]) == 0
    rules = {r["id"]: r for r in json.loads(capsys.readouterr().out)["rules"]}
    assert rules["CG022"]["severity"] == "HIGH"
