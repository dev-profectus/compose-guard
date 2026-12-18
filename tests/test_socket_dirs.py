"""CG005: mounting the directory that holds a runtime socket exposes the socket too."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.rules import scan_compose_file


def _findings(tmp_path: Path, volumes: str) -> dict[str, object]:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  app:\n    image: nginx:1.27.3\n    volumes:\n{volumes}", encoding="utf-8"
    )
    return {f.rule_id: f for f in scan_compose_file(compose).findings}


@pytest.mark.parametrize(
    ("volumes", "source"),
    [
        ("      - /var/run:/var/run:ro\n", "/var/run"),
        ("      - /run:/host/run\n", "/run"),
        ("      - /run/:/run\n", "/run/"),
        ("      - /var/run/docker:/docker\n", "/var/run/docker"),
        ("      - /run/containerd:/run/containerd:ro\n", "/run/containerd"),
        ("      - /run/podman:/podman\n", "/run/podman"),
        (
            "      - type: bind\n        source: /var/run\n        target: /host-run\n"
            "        read_only: true\n",
            "/var/run",
        ),
    ],
)
def test_cg005_flags_runtime_socket_directories(tmp_path: Path, volumes: str, source: str) -> None:
    finding = _findings(tmp_path, volumes)["CG005"]
    assert source in finding.detail


@pytest.mark.parametrize(
    "volumes",
    [
        "      - /run/secrets/app:/run/secrets/app:ro\n",
        "      - /var/run/app:/var/run/app\n",
        "      - ./run:/run\n",
        "      - run:/var/run\n",
        "      - /srv/var/run:/data\n",
        "      - type: volume\n        source: run\n        target: /run\n",
    ],
)
def test_cg005_ignores_other_run_paths(tmp_path: Path, volumes: str) -> None:
    assert "CG005" not in _findings(tmp_path, volumes)
