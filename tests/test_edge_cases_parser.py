"""YAML 1.2 / Compose parsing edge cases: anchors, unsafe tags, odd shapes."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.parser import (
    ComposeParseError,
    load_compose_file,
    load_yaml_text,
    normalize_environment,
    normalize_str_list,
)
from compose_guard.rules import scan_compose_file

HARDENED = """
x-hardened: &hardened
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


def test_merge_keys_propagate_hardening_from_anchors(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        HARDENED + "services:\n  app:\n    <<: *hardened\n    image: alpine:3.21\n",
        encoding="utf-8",
    )
    report = scan_compose_file(compose)
    assert report.findings == []


def test_merge_key_risks_are_still_detected(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "x-bad: &bad\n  privileged: true\n"
        "services:\n  app:\n    <<: *bad\n    image: alpine:3.21\n",
        encoding="utf-8",
    )
    assert "CG001" in {f.rule_id for f in scan_compose_file(compose).findings}


@pytest.mark.parametrize(
    "payload",
    [
        "!!python/object/apply:os.system ['true']",
        "!!python/name:os.system",
    ],
)
def test_unsafe_python_tags_are_rejected(tmp_path: Path, payload: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(f"services:\n  app:\n    image: {payload}\n", encoding="utf-8")
    with pytest.raises(ComposeParseError):
        load_compose_file(compose)


@pytest.mark.parametrize("value", ["1:30", "190:20:30", "8080:80", "0:0"])
def test_colon_numbers_stay_strings(value: str) -> None:
    assert load_yaml_text(f"v: {value}\n") == {"v": value}


@pytest.mark.parametrize(
    ("text", "expected"),
    [("v: 0o755", "0o755"), ("v: 0755", 493), ("v: 1_000", 1000), ("v: 0x1F", 31)],
)
def test_non_sexagesimal_numbers_keep_pyyaml_semantics(text: str, expected: object) -> None:
    assert load_yaml_text(text) == {"v": expected}


@pytest.mark.parametrize(
    ("text", "services"),
    [
        ("version: '3.9'\n", {}),
        ("services:\n", {}),
        ("services:\n  app:\n", {"app": {}}),
        ("services:\n  app: just-a-string\n", {"app": {}}),
    ],
)
def test_odd_but_valid_service_shapes(tmp_path: Path, text: str, services: dict) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, encoding="utf-8")
    assert load_compose_file(compose) == services


@pytest.mark.parametrize("text", ["", "- a\n- b\n", "services: [a, b]\n", "just text\n"])
def test_non_mapping_documents_raise(tmp_path: Path, text: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, encoding="utf-8")
    with pytest.raises(ComposeParseError):
        load_compose_file(compose)


def test_normalize_environment_handles_none_and_bare_keys() -> None:
    assert normalize_environment({"A": None, "B": 1}) == {"A": "", "B": "1"}
    assert normalize_environment(["A", " B = x=y "]) == {"A": "", "B": "x=y"}
    assert normalize_environment("A=1") == {}


def test_normalize_str_list_variants() -> None:
    assert normalize_str_list("ALL") == ["ALL"]
    assert normalize_str_list([1, "x"]) == ["1", "x"]
    assert normalize_str_list(None) == []
