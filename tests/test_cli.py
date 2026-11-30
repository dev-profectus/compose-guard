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
    ports:
      - "127.0.0.1:8080:80"
    security_opt:
      - no-new-privileges:true
""",
        encoding="utf-8",
    )

    rc = main([str(compose), "--format", "json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)

    assert rc == 0
    assert data["reports"][0]["score"] == 100
    assert data["reports"][0]["grade"] == "A"


def test_cli_fails_when_threshold_exceeded(tmp_path: Path, capsys) -> None:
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

    rc = main([str(compose), "--fail-on", "high"])
    captured = capsys.readouterr()

    assert rc == 1
    assert "CG001" in captured.out


def test_cli_returns_2_on_missing_path(capsys) -> None:
    rc = main(["/nonexistent/path/docker-compose.yml"])
    captured = capsys.readouterr()

    assert rc == 2
    assert "Error:" in captured.err
