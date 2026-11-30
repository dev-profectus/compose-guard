"""Unit tests for compose-guard security rules CG001-CG008."""

from __future__ import annotations

from pathlib import Path

from compose_guard.models import Severity
from compose_guard.rules import scan_compose_file

HARDENED_COMPOSE = """
services:
  app:
    image: nginx:1.27.3-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      APP_TOKEN: ${APP_TOKEN}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
"""

VULNERABLE_COMPOSE = """
services:
  risky:
    image: nginx:latest
    privileged: true
    network_mode: host
    cap_add:
      - SYS_ADMIN
    ports:
      - "8080:80"
    environment:
      DB_PASSWORD: "changeme-demo-value"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""


def test_hardened_compose_scores_100(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(HARDENED_COMPOSE, encoding="utf-8")

    report = scan_compose_file(compose)

    assert report.services_scanned == 1
    assert report.findings == []
    assert report.score == 100
    assert report.grade == "A"


def test_vulnerable_compose_triggers_all_rules(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(VULNERABLE_COMPOSE, encoding="utf-8")

    report = scan_compose_file(compose)
    rule_ids = {f.rule_id for f in report.findings}

    assert rule_ids == {"CG001", "CG002", "CG003", "CG004", "CG005", "CG006", "CG007", "CG008"}
    assert report.score == 0
    assert report.grade == "F"
    assert report.has_at_least(Severity.CRITICAL)


def test_env_list_substitution_is_allowed(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  api:
    image: python:3.13-slim
    security_opt:
      - no-new-privileges:true
    environment:
      - API_SECRET=${API_SECRET}
""",
        encoding="utf-8",
    )

    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == []


def test_digest_pinned_image_passes_cg008(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  worker:
    image: alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    security_opt:
      - no-new-privileges:true
""",
        encoding="utf-8",
    )

    report = scan_compose_file(compose)
    assert report.findings == []
