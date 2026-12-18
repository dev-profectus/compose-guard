"""Unit, SARIF and --list-rules tests for the v1.2.0 rules CG018-CG020."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.models import Severity
from compose_guard.rules import RULE_CATALOG, scan_compose_file
from compose_guard.sarif import reports_to_sarif

# Every rule passes except the ones a test adds on top of this service.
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

# Same service without pids_limit / cap_drop, so CG018 and CG020 can be exercised in isolation.
BASE_SERVICE = """    image: nginx:1.27.3
    cpus: "0.5"
    logging:
      options:
        max-size: "10m"
    read_only: true
    mem_limit: 128m
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
"""

NEW_RULES = {
    "CG018": (Severity.LOW, "CIS Docker Benchmark 5.28", "3.0", "note"),
    "CG019": (Severity.HIGH, "CIS Docker Benchmark 5.2", "8.0", "error"),
    "CG020": (Severity.MEDIUM, "CIS Docker Benchmark 5.3", "5.5", "warning"),
}


def _indent(body: str) -> str:
    return "".join(f"    {line}\n" for line in body.strip("\n").splitlines())


def _write(tmp_path: Path, service: str, extra: str = "") -> Path:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n" + service + _indent(extra), encoding="utf-8")
    return compose


def _findings(tmp_path: Path, service: str, extra: str = "") -> dict[str, object]:
    return {f.rule_id: f for f in scan_compose_file(_write(tmp_path, service, extra)).findings}


def test_hardened_service_passes_new_rules(tmp_path: Path) -> None:
    report = scan_compose_file(_write(tmp_path, HARDENED_SERVICE))
    assert report.findings == []
    assert report.score == 100


# --- CG018: pids_limit (CIS Docker 5.28) -----------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "pids_limit: -1",  # explicit unlimited
        "pids_limit: 0",  # unlimited as well
        'pids_limit: "0"',
        "pids_limit: true",  # boolean is not a limit
        'pids_limit: ""',
        "deploy:\n  resources:\n    limits:\n      memory: 128m",
        "deploy:\n  resources:\n    limits:\n      pids: 0",
        "deploy:\n  resources:\n    reservations:\n      pids: 100",  # reservation is no cap
    ],
)
def test_cg018_flags_missing_or_unbounded_pids_limit(tmp_path: Path, extra: str) -> None:
    findings = _findings(tmp_path, BASE_SERVICE, "cap_drop: [ALL]\n" + extra)
    assert set(findings) == {"CG018"}
    finding = findings["CG018"]
    assert finding.severity is Severity.LOW
    assert finding.reference == "CIS Docker Benchmark 5.28"
    assert finding.service == "app"


@pytest.mark.parametrize(
    "extra",
    [
        "pids_limit: 100",
        'pids_limit: "256"',
        'pids_limit: "${PIDS_LIMIT}"',  # externalized via interpolation
        "deploy:\n  resources:\n    limits:\n      pids: 50",
        "deploy:\n  resources:\n    limits:\n      pids: '50'",
    ],
)
def test_cg018_accepts_positive_pids_limit(tmp_path: Path, extra: str) -> None:
    assert "CG018" not in _findings(tmp_path, BASE_SERVICE, "cap_drop: [ALL]\n" + extra)


# --- CG019: dangerous sysctls (CIS Docker 5.2) -----------------------------------------


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ("sysctls:\n  - net.ipv4.ip_forward=1", "net.ipv4.ip_forward"),
        ("sysctls:\n  net.ipv4.ip_forward: 1", "net.ipv4.ip_forward"),
        ("sysctls:\n  - kernel.shmmax=68719476736", "kernel.shmmax"),
        ("sysctls:\n  kernel.core_pattern: '|/tmp/x'", "kernel.core_pattern"),
        ("sysctls:\n  - fs.mqueue.msg_max=10", "fs.mqueue.msg_max"),
        ("sysctls:\n  vm.overcommit_memory: 1", "vm.overcommit_memory"),
        ("sysctls:\n  - net.core.somaxconn=1024", "net.core.somaxconn"),
        ("sysctls:\n  net.ipv6.conf.all.forwarding: 1", "net.ipv6.conf.all.forwarding"),
        ("sysctls:\n  - net.ipv4.conf.eth0.forwarding=1", "net.ipv4.conf.eth0.forwarding"),
        ("sysctls:\n  - net/ipv4/ip_forward=1", "net.ipv4.ip_forward"),  # slash form
        ("sysctls:\n  - KERNEL.SEM=250 32000 100 128", "kernel.sem"),  # case-insensitive
        ("sysctls:\n  - ' vm.swappiness = 10 '", "vm.swappiness"),
        ("sysctls:\n  - kernel.msgmax", "kernel.msgmax"),  # bare key without value
    ],
)
def test_cg019_flags_dangerous_sysctls_in_list_and_map(
    tmp_path: Path, extra: str, expected: str
) -> None:
    finding = _findings(tmp_path, HARDENED_SERVICE, extra)["CG019"]
    assert finding.severity is Severity.HIGH
    assert finding.reference == "CIS Docker Benchmark 5.2"
    assert expected in finding.detail


def test_cg019_reports_each_dangerous_key_once_and_sorted(tmp_path: Path) -> None:
    extra = (
        "sysctls:\n"
        "  - vm.swappiness=10\n"
        "  - net.ipv4.tcp_syncookies=1\n"
        "  - kernel.shmmax=1\n"
        "  - net/core/somaxconn=1024\n"
        "  - net.core.somaxconn=2048\n"
    )
    findings = _findings(tmp_path, HARDENED_SERVICE, extra)
    assert set(findings) == {"CG019"}
    assert findings["CG019"].detail.endswith(": kernel.shmmax, net.core.somaxconn, vm.swappiness.")


@pytest.mark.parametrize(
    "extra",
    [
        "sysctls:\n  - net.ipv4.ip_unprivileged_port_start=0",
        "sysctls:\n  net.ipv4.tcp_keepalive_time: 600",
        "sysctls:\n  net.ipv4.ping_group_range: '0 2147483647'",
        "sysctls:\n  - net.ipv4.ip_forward_use_pmtu=1",  # look-alike of ip_forward
        "sysctls:\n  - net.ipv6.conf.all.disable_ipv6=1",
        "sysctls: []",
        "sysctls: {}",
        "sysctls: kernel.shmmax",  # invalid scalar form is ignored
        "",
    ],
)
def test_cg019_ignores_safe_or_absent_sysctls(tmp_path: Path, extra: str) -> None:
    assert "CG019" not in _findings(tmp_path, HARDENED_SERVICE, extra)


# --- CG020: cap_drop ALL (CIS Docker 5.3) ----------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "cap_drop: []",
        "cap_drop:\n  - NET_RAW\n  - MKNOD",
        "cap_drop: NET_RAW",
        "cap_drop: [ALLOW]",  # substring is not ALL
        "cap_add: [NET_BIND_SERVICE]",
    ],
)
def test_cg020_flags_missing_cap_drop_all(tmp_path: Path, extra: str) -> None:
    findings = _findings(tmp_path, BASE_SERVICE, "pids_limit: 100\n" + extra)
    assert set(findings) == {"CG020"}
    assert findings["CG020"].severity is Severity.MEDIUM
    assert findings["CG020"].reference == "CIS Docker Benchmark 5.3"


@pytest.mark.parametrize(
    "extra",
    [
        "cap_drop:\n  - ALL",
        "cap_drop: [all]",
        "cap_drop: [' All ']",
        "cap_drop: ALL",  # scalar string form
        "cap_drop: [CAP_ALL]",
        "cap_drop: [NET_RAW, ALL]\ncap_add: [NET_BIND_SERVICE]",
    ],
)
def test_cg020_accepts_cap_drop_all_case_insensitive(tmp_path: Path, extra: str) -> None:
    assert "CG020" not in _findings(tmp_path, BASE_SERVICE, "pids_limit: 100\n" + extra)


def test_cg020_and_cg003_are_independent(tmp_path: Path) -> None:
    findings = _findings(tmp_path, HARDENED_SERVICE, "cap_add: [SYS_ADMIN]")
    assert set(findings) == {"CG003"}


# --- SARIF 2.1.0 and --list-rules --------------------------------------------------------

ALL_NEW_RULES_SERVICE = """    image: nginx:1.27.3
    cpus: "0.5"
    logging:
      options:
        max-size: "10m"
    read_only: true
    mem_limit: 128m
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
    sysctls:
      net.ipv4.ip_forward: 1
"""


def test_sarif_export_describes_new_rules(tmp_path: Path) -> None:
    compose = _write(tmp_path, ALL_NEW_RULES_SERVICE)
    sarif = reports_to_sarif([scan_compose_file(compose)], base_dir=tmp_path)

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = {r["ruleId"]: r for r in run["results"]}
    assert set(rules) == set(NEW_RULES)
    assert set(results) == set(NEW_RULES)

    for rule_id, (_severity, reference, security_severity, level) in NEW_RULES.items():
        rule = rules[rule_id]
        assert rule["properties"]["security-severity"] == security_severity
        assert reference in rule["properties"]["tags"]
        assert reference in rule["help"]["text"]
        result = results[rule_id]
        assert result["level"] == level
        assert result["message"]["text"].startswith("[app] ")
        location = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert location == {"uri": "docker-compose.yml", "uriBaseId": "%SRCROOT%"}


def test_cli_sarif_output_includes_new_rules(tmp_path: Path, capsys) -> None:
    compose = _write(tmp_path, ALL_NEW_RULES_SERVICE)

    rc = main([str(compose), "--format", "sarif", "--fail-on", "high"])
    sarif = json.loads(capsys.readouterr().out)

    assert rc == 1  # CG019 is HIGH
    assert sarif["version"] == "2.1.0"
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == set(NEW_RULES)


def test_cli_fail_on_medium_passes_when_only_cg018_remains(tmp_path: Path) -> None:
    compose = _write(tmp_path, BASE_SERVICE, "cap_drop: [ALL]")
    assert main([str(compose), "--fail-on", "medium"]) == 0
    assert main([str(compose), "--fail-on", "low"]) == 1


def test_ignore_suppresses_new_rules(tmp_path: Path) -> None:
    compose = _write(tmp_path, ALL_NEW_RULES_SERVICE)
    report = scan_compose_file(compose, ignore_rules={"cg018", "CG019", "CG020"})
    assert report.findings == []


def test_list_rules_text_includes_new_rules(capsys) -> None:
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "CG018 [LOW     ] Missing container PIDs limit (CIS 5.28)" in out
    assert "CG019 [HIGH    ] Dangerous kernel sysctls (CIS 5.2)" in out
    assert "CG020 [MEDIUM  ] Missing cap_drop ALL (CIS 5.3)" in out


def test_list_rules_json_matches_findings(capsys) -> None:
    assert main(["--list-rules", "--format", "json"]) == 0
    rules = {r["id"]: r for r in json.loads(capsys.readouterr().out)["rules"]}

    assert [r["id"] for r in RULE_CATALOG] == [f"CG{i:03d}" for i in range(1, 28)]
    for rule_id, (severity, reference, _score, _level) in NEW_RULES.items():
        assert rules[rule_id]["severity"] == severity.value
        assert rules[rule_id]["reference"] == "CIS " + reference.rsplit(" ", 1)[1]
