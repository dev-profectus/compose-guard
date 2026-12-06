"""Edge cases for runtime-socket mounts (CG005) and host port exposure (CG006)."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.rules import scan_compose_file


def _rule_ids(tmp_path: Path, service_body: str) -> set[str]:
    compose = tmp_path / "docker-compose.yml"
    body = "".join(f"    {line}\n" for line in service_body.strip("\n").splitlines())
    compose.write_text(f"services:\n  app:\n    image: nginx:1.27\n{body}", encoding="utf-8")
    return {f.rule_id for f in scan_compose_file(compose).findings}


@pytest.mark.parametrize(
    "volume",
    [
        "/run/user/1000/podman/podman.sock:/var/run/docker.sock",  # rootless Podman
        "/run/containerd/containerd.sock:/run/containerd/containerd.sock",
        "/var/run/crio/crio.sock:/crio.sock:ro",
        "/var/run/docker.sock/:/var/run/docker.sock",  # trailing slash
        "/Users/dev/.docker/run/docker.sock.raw:/var/run/docker.sock",  # Docker Desktop
        "/var/run/DOCKER.SOCK:/docker.sock",  # case-insensitive filesystems
        "//./pipe/docker_engine://./pipe/docker_engine",  # Windows named pipe
        "/srv/sock:/var/run/docker.sock",  # innocuous source, socket target
    ],
)
def test_cg005_flags_alternative_runtime_sockets(tmp_path: Path, volume: str) -> None:
    assert "CG005" in _rule_ids(tmp_path, f'volumes:\n  - "{volume}"')


def test_cg005_flags_long_syntax_socket_target_only(tmp_path: Path) -> None:
    body = "volumes:\n  - type: bind\n    source: /srv/runtime\n    target: /run/podman/podman.sock"
    assert "CG005" in _rule_ids(tmp_path, body)


@pytest.mark.parametrize(
    "volume",
    [
        "/var/run/docker.socket.d:/x:ro",  # systemd drop-in dir, not a socket
        "/var/run/mysqld/mysqld.sock:/var/run/mysqld/mysqld.sock",
        "./docker.sock.bak:/backup/docker.sock.bak",
        "dockersock:/data",  # named volume
    ],
)
def test_cg005_ignores_lookalike_paths(tmp_path: Path, volume: str) -> None:
    assert "CG005" not in _rule_ids(tmp_path, f'volumes:\n  - "{volume}"')


@pytest.mark.parametrize(
    "ports",
    [
        'ports:\n  - "0.0.0.0:8080:80"',
        'ports:\n  - ":8080:80"',
        'ports:\n  - "[::]:8080:80"',
        "ports:\n  - target: 80\n    published: 8080\n    host_ip: '::'",
        "ports:\n  - target: 80\n    published: '8080'",
    ],
)
def test_cg006_flags_wildcard_bindings(tmp_path: Path, ports: str) -> None:
    assert "CG006" in _rule_ids(tmp_path, ports)


@pytest.mark.parametrize(
    "ports",
    [
        'ports:\n  - "127.0.0.1:8000-8010:8000-8010"',
        'ports:\n  - "192.0.2.10:443:443/udp"',
        "ports:\n  - target: 80\n    published: 8080\n    host_ip: 127.0.0.1",
        "ports: []",
    ],
)
def test_cg006_ignores_specific_interface_bindings(tmp_path: Path, ports: str) -> None:
    assert "CG006" not in _rule_ids(tmp_path, ports)
