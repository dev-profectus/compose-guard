"""Parser robustness: alias bombs, self-references and other hostile YAML."""

from __future__ import annotations

import codecs
import time
from pathlib import Path

import pytest

from compose_guard.cli import main
from compose_guard.parser import MAX_YAML_NODES, ComposeParseError, load_compose_file
from compose_guard.rules import scan_compose_file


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


@pytest.mark.parametrize(
    "text",
    [
        "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n    privileged: false\n",
        "services:\n  web:\n    image: a:1\n  web:\n    image: b:1\n",
        "services: {}\nservices:\n  web:\n    privileged: true\n",
    ],
    ids=["service-key", "service-name", "top-level"],
)
def test_duplicate_keys_are_rejected_like_compose(tmp_path: Path, text: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, encoding="utf-8")
    with pytest.raises(ComposeParseError, match="duplicate key"):
        load_compose_file(compose)


def test_merge_keys_may_still_be_overridden(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "x-base: &base\n  privileged: true\n  image: a:1\n"
        "services:\n  web:\n    <<: *base\n    privileged: false\n",
        encoding="utf-8",
    )
    assert load_compose_file(compose)["web"] == {"privileged": False, "image": "a:1"}


def test_same_text_with_different_types_is_not_a_duplicate(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    sysctls:\n      1: a\n      '1': b\n", "utf-8")
    assert load_compose_file(compose)["web"]["sysctls"] == {1: "a", "1": "b"}


PRIVILEGED = "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n"


@pytest.mark.parametrize(
    "encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le-bom", "utf-16-be-bom", "utf-32"]
)
def test_utf8_and_bom_marked_unicode_files_are_scanned(tmp_path: Path, encoding: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    if encoding.endswith("-bom"):
        codec = encoding.removesuffix("-bom")
        bom = codecs.BOM_UTF16_LE if codec == "utf-16-le" else codecs.BOM_UTF16_BE
        compose.write_bytes(bom + PRIVILEGED.encode(codec))
    else:
        compose.write_bytes(PRIVILEGED.encode(encoding))
    assert load_compose_file(compose)["web"]["privileged"] is True


@pytest.mark.parametrize(
    "raw",
    [
        b"services:\n  web:\n    image: caf\xe9:1\n",  # Latin-1
        PRIVILEGED.encode("utf-16-le"),  # UTF-16 without a BOM
        b"\xff\xfe\x00",  # truncated UTF-16
        b"\x00\x01\x02\xff",
    ],
    ids=["latin-1", "utf-16-no-bom", "truncated-utf-16", "binary"],
)
def test_undecodable_files_are_a_clean_parse_error(tmp_path: Path, raw: bytes, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_bytes(raw)
    with pytest.raises(ComposeParseError, match="Failed to parse"):
        load_compose_file(compose)
    assert main([str(compose)]) == 2
    assert "Traceback" not in capsys.readouterr().err


ODD_VALUES = [
    "null",
    "true",
    "0",
    "-1",
    "3.5",
    '""',
    '":::"',
    "[]",
    "[null]",
    "[1, [2]]",
    "[{}]",
    "{}",
    "{a: null}",
    "{a: [1]}",
    "[{source: null, target: 5, type: null}]",
    '["a=b", null, 5]',
    "[{published: x, host_ip: null}]",
    ".nan",
]
ODD_FIELDS = [
    "ports",
    "volumes",
    "environment",
    "security_opt",
    "cap_add",
    "cap_drop",
    "devices",
    "tmpfs",
    "sysctls",
    "group_add",
    "logging",
    "deploy",
    "image",
    "user",
]


@pytest.mark.parametrize("field", ODD_FIELDS)
def test_unexpected_value_types_never_crash_a_scan(tmp_path: Path, field: str) -> None:
    compose = tmp_path / "docker-compose.yml"
    services = "".join(
        f"  s{i}:\n    image: nginx:1.27\n    {field}: {value}\n"
        for i, value in enumerate(ODD_VALUES)
    )
    if field == "image":
        services = services.replace("    image: nginx:1.27\n", "", len(ODD_VALUES))
    compose.write_text(f"services:\n{services}", encoding="utf-8")
    report = scan_compose_file(compose)
    assert report.services_scanned == len(ODD_VALUES)
    assert 0 <= report.score <= 100


@pytest.mark.parametrize(
    "text",
    ["", "\n\n", "# only a comment\n", "---\n", "...\n", "\ufeff"],
    ids=["empty", "blank-lines", "comment", "document-start", "document-end", "bom-only"],
)
def test_empty_documents_exit_2_with_a_message(tmp_path: Path, text: str, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, encoding="utf-8")
    assert main([str(compose)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("Error:") and "Traceback" not in err


@pytest.mark.parametrize(
    "text",
    [
        "services:\n  web:\n    image: [unclosed\n",
        "services:\n\tweb:\n    image: a:1\n",
        "services:\n  web:\n    <<: *missing\n",
        "x: &s scalar\nservices:\n  web:\n    <<: *s\n",
        "services:\n  web: !!python/object/apply:os.system [id]\n",
    ],
    ids=["unclosed-flow", "tab-indent", "unknown-alias", "scalar-merge", "python-tag"],
)
def test_malformed_yaml_exits_2_without_traceback(tmp_path: Path, text: str, capsys) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, encoding="utf-8")
    assert main([str(compose)]) == 2
    assert "Traceback" not in capsys.readouterr().err
