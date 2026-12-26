"""CG035: a 'build' section that gives RUN steps access to the host."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.rules import scan_compose_file


def _cg035(tmp_path: Path, build: str) -> list[str]:
    path = tmp_path / "compose.yml"
    path.write_text(f"services:\n  app:\n    build:{build}\n")
    return [f.detail for f in scan_compose_file(path).findings if f.rule_id == "CG035"]


@pytest.mark.parametrize(
    ("build", "shown"),
    [
        ("\n      privileged: true", "privileged: true"),
        ("\n      privileged: 'yes'", "privileged: true"),
        ("\n      privileged: ${BUILD_PRIV:-true}", "privileged: true"),
        ("\n      entitlements: [security.insecure]", "entitlements: security.insecure"),
        ("\n      entitlements: [' Network.Host ']", "entitlements: network.host"),
        ("\n      network: host", "network: host"),
    ],
)
def test_host_access_during_the_build_is_reported(tmp_path: Path, build: str, shown: str) -> None:
    details = _cg035(tmp_path, build)
    assert len(details) == 1 and shown in details[0]


@pytest.mark.parametrize(
    "build",
    [
        " .",
        "\n      context: .",
        "\n      privileged: false",
        "\n      network: none",
        "\n      network: hostnet",
        "\n      entitlements: []",
        "\n      args: {privileged: 'true'}",
    ],
)
def test_ordinary_builds_pass(tmp_path: Path, build: str) -> None:
    assert _cg035(tmp_path, build) == []
