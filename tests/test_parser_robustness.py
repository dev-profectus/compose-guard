"""Parser robustness: alias bombs, self-references and other hostile YAML."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.parser import MAX_YAML_NODES, ComposeParseError, load_compose_file


def _alias_bomb(levels: int, field: str = "security_opt") -> str:
    lines = ["x0: &a0 [no-new-privileges:true, x]"]
    lines += [f"x{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, levels + 1)]
    return (
        "\n".join(lines) + f"\nservices:\n  web:\n    image: nginx:1.27\n    {field}: *a{levels}\n"
    )


@pytest.mark.parametrize("field", ["security_opt", "volumes", "ports", "environment", "cap_add"])
def test_alias_bomb_is_rejected_quickly(tmp_path: Path, field: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(_alias_bomb(30, field), encoding="utf-8")
    start = time.monotonic()
    with pytest.raises(ComposeParseError, match="alias"):
        load_compose_file(compose)
    assert time.monotonic() - start < 5


def test_alias_bomb_in_an_unused_extension_is_rejected_too(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    bomb = _alias_bomb(30).split("services:")[0]
    compose.write_text(bomb + "services:\n  web:\n    image: nginx:1.27\n", encoding="utf-8")
    with pytest.raises(ComposeParseError, match="alias"):
        load_compose_file(compose)


def test_self_referencing_alias_is_rejected(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("x: &loop\n  - *loop\nservices:\n  web:\n    volumes: *loop\n", "utf-8")
    with pytest.raises(ComposeParseError, match="alias"):
        load_compose_file(compose)


def test_cli_reports_alias_bomb_as_parse_error(tmp_path: Path, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(_alias_bomb(30), encoding="utf-8")
    assert main([str(compose)]) == 2
    assert "alias" in capsys.readouterr().err


def test_moderate_anchor_reuse_still_loads(tmp_path: Path) -> None:
    # 2**12 shared leaves: far above real Compose files, far below the limit.
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(_alias_bomb(12), encoding="utf-8")
    assert 2**13 < MAX_YAML_NODES
    assert set(load_compose_file(compose)) == {"web"}
