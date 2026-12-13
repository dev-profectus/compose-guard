"""Unit tests for compose-guard security rules CG001-CG012."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.models import Severity
from compose_guard.rules import scan_compose_file

HARDENED_COMPOSE = """
services:
  app:
    image: nginx:1.27.3-alpine
    restart: unless-stopped
    read_only: true
    mem_limit: 256m
    pids_limit: 100
    ports:
      - "127.0.0.1:8080:80"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    cpus: "0.5"
    environment:
      APP_TOKEN: ${APP_TOKEN}
    volumes:
      - ./config:/etc/app:ro
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:80/"]
      interval: 30s
      retries: 3
"""

VULNERABLE_COMPOSE = """
services:
  risky:
    image: nginx:latest
    privileged: true
    network_mode: host
    pid: host
    ipc: host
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


def test_vulnerable_compose_triggers_all_12_rules_cg018_and_cg020(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(VULNERABLE_COMPOSE, encoding="utf-8")

    report = scan_compose_file(compose)
    rule_ids = {f.rule_id for f in report.findings}

    assert rule_ids == {f"CG{i:03d}" for i in range(1, 13)} | {"CG018", "CG020", "CG021", "CG023"}
    assert report.score == 0
    assert report.grade == "F"
    assert report.has_at_least(Severity.CRITICAL)


def test_ignore_rules_suppresses_accepted_risks(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(VULNERABLE_COMPOSE, encoding="utf-8")

    report = scan_compose_file(compose, ignore_rules={"CG001", "CG002", "CG011"})
    rule_ids = {f.rule_id for f in report.findings}

    assert "CG001" not in rule_ids
    assert "CG002" not in rule_ids
    assert "CG011" not in rule_ids
    assert "CG005" in rule_ids


def test_env_list_and_deploy_memory_limit_pass(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  api:
    image: python:3.13-slim
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop: [all]
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    cpus: "0.5"
    deploy:
      resources:
        limits:
          memory: 512M
          pids: 100
    environment:
      - API_SECRET=${API_SECRET}
    healthcheck:
      test: ["CMD", "python", "-c", "print(1)"]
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

    report = scan_compose_file(compose)
    assert report.findings == []


def test_cg007_ignores_boolean_flags_and_secret_file_paths(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  vault:
    image: vaultwarden/server:1.33.2
    read_only: true
    mem_limit: 256m
    pids_limit: 100
    cap_drop: [ALL]
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    cpus: "0.5"
    security_opt:
      - no-new-privileges:true
    environment:
      - SHOW_PASSWORD_HINT=false
      - POSTGRES_PASSWORD_FILE=/run/secrets/db_password
      - TOKEN_AUTH_ENABLED=true
    healthcheck:
      test: ["CMD", "true"]
""",
        encoding="utf-8",
    )

    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == []


def test_cg013_flags_writable_sensitive_host_mounts(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  bad:
    image: alpine:3.21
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
    volumes:
      - /etc:/host-etc
      - /proc:/host-proc:ro
    healthcheck:
      test: ["CMD", "true"]
""",
        encoding="utf-8",
    )
    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == ["CG013", "CG024"]


def test_cg014_flags_unconfined_seccomp_or_apparmor(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  bad:
    image: alpine:3.21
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
      - seccomp:unconfined
    healthcheck:
      test: ["CMD", "true"]
""",
        encoding="utf-8",
    )
    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == ["CG014"]


def test_cg015_flags_explicit_root_user(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  rooty:
    image: alpine:3.21
    user: "0:0"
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
    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == ["CG015"]


def test_per_service_ignore_only_suppresses_target_service(tmp_path: Path) -> None:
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
  app:
    image: alpine:3.21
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
    report = scan_compose_file(compose, ignore_services={"caddy": {"CG002"}})
    assert len(report.findings) == 1
    assert report.findings[0].service == "app"
    assert report.findings[0].rule_id == "CG002"

def test_cg016_flags_shared_uts_cgroup_or_user_namespace(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  leaky:
    image: alpine:3.21
    uts: host
    cgroup: host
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
    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == ["CG016"]

def test_cg017_flags_dangerous_host_device_passthrough(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  rawdisk:
    image: alpine:3.21
    devices:
      - /dev/sda:/dev/sda
      - /dev/mem:/dev/mem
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
    report = scan_compose_file(compose)
    assert [f.rule_id for f in report.findings] == ["CG017"]


def _rule_ids_for(tmp_path: Path, service_body: str) -> set[str]:
    """Scan a single-service compose file whose service keys are given as YAML text."""
    compose = tmp_path / "docker-compose.yml"
    body = "".join(f"    {line}\n" for line in service_body.strip("\n").splitlines())
    compose.write_text(f"services:\n  app:\n    image: nginx:1.27\n{body}", encoding="utf-8")
    return {f.rule_id for f in scan_compose_file(compose).findings}


@pytest.mark.parametrize(
    ("opt", "flagged"),
    [
        ("no-new-privileges", False),
        ("no-new-privileges:true", False),
        ("no-new-privileges=true", False),
        ("no-new-privileges:false", True),
    ],
)
def test_cg004_accepts_bare_no_new_privileges_flag(
    tmp_path: Path, opt: str, flagged: bool
) -> None:
    rule_ids = _rule_ids_for(tmp_path, f"security_opt:\n  - {opt}")
    assert ("CG004" in rule_ids) is flagged


@pytest.mark.parametrize(
    "opt", ["label=disable", "label:disable", "systempaths=unconfined", "seccomp=unconfined"]
)
def test_cg014_flags_selinux_label_disable_and_systempaths(tmp_path: Path, opt: str) -> None:
    assert "CG014" in _rule_ids_for(tmp_path, f"security_opt:\n  - {opt}")


def test_cg014_ignores_custom_profiles(tmp_path: Path) -> None:
    body = "security_opt:\n  - label=type:svirt_apache_t\n  - seccomp=./profile.json"
    assert "CG014" not in _rule_ids_for(tmp_path, body)


@pytest.mark.parametrize("cap", ["DAC_READ_SEARCH", "cap_sys_boot", "BPF", "CAP_PERFMON"])
def test_cg003_flags_additional_breakout_capabilities(tmp_path: Path, cap: str) -> None:
    assert "CG003" in _rule_ids_for(tmp_path, f"cap_add:\n  - {cap}")


def test_cg003_ignores_low_risk_capabilities(tmp_path: Path) -> None:
    assert "CG003" not in _rule_ids_for(tmp_path, "cap_add:\n  - NET_BIND_SERVICE\n  - CHOWN")


@pytest.mark.parametrize(
    "ports",
    [
        'ports:\n  - "8080"',
        "ports:\n  - 8080",
        'ports:\n  - "9000-9010/udp"',
        "ports:\n  - target: 80",
        "ports:\n  - target: 80\n    host_ip: 0.0.0.0",
    ],
)
def test_cg006_flags_random_host_port_on_all_interfaces(tmp_path: Path, ports: str) -> None:
    assert "CG006" in _rule_ids_for(tmp_path, ports)


@pytest.mark.parametrize(
    "ports",
    [
        'ports:\n  - "127.0.0.1::80"',
        "ports:\n  - target: 80\n    host_ip: 127.0.0.1",
        'ports:\n  - "127.0.0.1:8080:80"',
    ],
)
def test_cg006_ignores_loopback_bindings(tmp_path: Path, ports: str) -> None:
    assert "CG006" not in _rule_ids_for(tmp_path, ports)

