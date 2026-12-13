"""Integration tests for the compose-guard CLI."""

from __future__ import annotations

import json
from pathlib import Path

from compose_guard.cli import main


def test_cli_json_output_and_exit_code_on_hardened(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  web:
    image: caddy:2.9.1-alpine
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cap_drop: [ALL]
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    cpus: "0.5"
    ports:
      - "127.0.0.1:8080:80"
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
""",
        encoding="utf-8",
    )

    rc = main([str(compose), "--format", "json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)

    assert rc == 0
    assert data["reports"][0]["score"] == 100
    assert data["reports"][0]["grade"] == "A"


def test_cli_sarif_output_is_valid_2_1_0(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  bad:
    image: nginx:1.27
    privileged: true
""",
        encoding="utf-8",
    )

    rc = main([str(compose), "--format", "sarif", "--fail-on", "high"])
    captured = capsys.readouterr()
    sarif = json.loads(captured.out)

    assert rc == 1
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "CG001" in rule_ids


def test_cli_ignore_allows_passing_gate(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  proxy:
    image: caddy:2.9.1-alpine
    network_mode: host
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
""",
        encoding="utf-8",
    )

    rc = main([str(compose), "--ignore", "CG002", "--fail-on", "high"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "100/100" in captured.out


def test_cli_returns_2_on_missing_path(capsys) -> None:
    rc = main(["/nonexistent/path/docker-compose.yml"])
    captured = capsys.readouterr()

    assert rc == 2
    assert "Error:" in captured.err


def test_cli_markdown_output(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  bad:
    image: nginx:1.27
    privileged: true
""",
        encoding="utf-8",
    )
    rc = main([str(compose), "--format", "markdown", "--fail-on", "none"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "## compose-guard Security Report" in captured.out
    assert "| `CRITICAL` | `CG001` |" in captured.out


def test_cli_config_file_per_service_ignore_and_min_score(tmp_path: Path, capsys) -> None:
    (tmp_path / ".compose-guard.yml").write_text(
        """
ignore_services:
  caddy:
    - CG002
min_score: 95
fail_on: critical
""",
        encoding="utf-8",
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  caddy:
    image: caddy:2.9.1-alpine
    network_mode: host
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
""",
        encoding="utf-8",
    )
    rc = main([str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "100/100" in captured.out

    rc_fail = main([str(compose), "--min-score", "101"])
    assert rc_fail == 1

def test_cli_list_rules_text_and_json(capsys) -> None:
    rc_txt = main(["--list-rules"])
    out_txt = capsys.readouterr().out
    assert rc_txt == 0
    assert "CG016" in out_txt

    rc_json = main(["--list-rules", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert len(payload["rules"]) == 25
