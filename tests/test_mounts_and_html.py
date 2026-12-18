"""Tests for CG024, CG025 and the XSS-safe HTML report."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest
import yaml

from compose_guard.cli import main
from compose_guard.html_report import reports_to_html
from compose_guard.models import Finding, ScanReport, Severity
from compose_guard.rules import RULE_CATALOG, scan_compose_file

PAYLOAD = '<script>alert("x")</script>'


def _write(tmp_path: Path, service: dict, name: str = "app") -> Path:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        yaml.safe_dump({"services": {name: {"image": "nginx:1.27.3", **service}}}),
        encoding="utf-8",
    )
    return compose


def _findings(tmp_path: Path, service: dict) -> dict[str, Finding]:
    return {f.rule_id: f for f in scan_compose_file(_write(tmp_path, service)).findings}


@pytest.mark.parametrize(
    "volume",
    [
        "~/.ssh:/root/.ssh:ro",
        "/home/deploy/.aws/credentials:/aws:ro",
        "${HOME}/.gnupg:/gnupg",
        "${HOME:-/root}/.kube:/kube:ro",
        "~/.docker:/root/.docker:ro",
        "~/.docker/config.json:/cfg.json:ro",
        "./.docker/config.json:/cfg.json",
        "C:\\Users\\dev\\.ssh:/keys:ro",
        "/etc/shadow:/host/shadow:ro",
        "/etc/gshadow:/host/gshadow:ro",
        "//etc/passwd:/etc/passwd:ro",
        "/:/host:ro",
        "/etc:/host/etc:ro",
        "/etc/:/host/etc",
        "/root:/backup:ro",
        "/home:/homes:ro",
        "/home/deploy:/data:ro",
        "/Users/dev:/data:ro",
        "C:\\Users\\dev:/data:ro",
        "~:/data:ro",
        "~/:/data",
        "$HOME:/data:ro",
        "${HOME}:/data:ro",
        "${HOME:-/root}:/data:ro",
        {"type": "bind", "source": "/root/.ssh", "target": "/keys", "read_only": True},
    ],
)
def test_cg024_flags_credential_mounts_even_read_only(tmp_path: Path, volume: object) -> None:
    finding = _findings(tmp_path, {"volumes": [volume]})["CG024"]
    assert finding.severity is Severity.CRITICAL
    assert finding.reference == "CWE-200"


@pytest.mark.parametrize(
    "volume",
    [
        "./data:/data",
        "./.docker:/build",
        "./.docker/nginx.conf:/etc/nginx/nginx.conf:ro",
        "./config:/root/.ssh",
        "/etc/passwd.d:/x",
        "/etc/localtime:/etc/localtime:ro",
        "/etc/nginx:/etc/nginx:ro",
        "/root/app:/app",
        "/home/deploy/project:/app:ro",
        "~/project:/app",
        "${HOME}/data:/data",
        "${HOMEDIR}:/data",
        ".:/app",
        "/rootfs:/x:ro",
        "/srv/my.ssh:/x",
        "kube:/root/.kube",
        "/root/.ssh",
        {"type": "volume", "source": "/root/.ssh", "target": "/x"},
    ],
)
def test_cg024_ignores_other_mounts(tmp_path: Path, volume: object) -> None:
    assert "CG024" not in _findings(tmp_path, {"volumes": [volume]})


@pytest.mark.parametrize(
    "service",
    [
        {"tmpfs": "/tmp"},
        {"tmpfs": ["/tmp:noexec"]},
        {"tmpfs": ["/tmp:nosuid,size=64m"]},
        {"tmpfs": ["/tmp:noexec,nosuid,exec"]},
        {"volumes": [{"type": "tmpfs", "target": "/tmp"}]},
    ],
)
def test_cg025_flags_tmpfs_without_both_flags(tmp_path: Path, service: dict) -> None:
    finding = _findings(tmp_path, service)["CG025"]
    assert finding.severity is Severity.LOW
    assert "/tmp" in finding.detail


@pytest.mark.parametrize(
    "service",
    [
        {},
        {"tmpfs": "/tmp:noexec,nosuid"},
        {"tmpfs": ["/tmp:rw,NOSUID,NOEXEC,size=64m", "/run:noexec,nosuid"]},
        {"tmpfs": ["${TMPFS_SPEC}"]},
        {"volumes": ["data:/tmp"]},
    ],
)
def test_cg025_accepts_hardened_or_absent_tmpfs(tmp_path: Path, service: dict) -> None:
    assert "CG025" not in _findings(tmp_path, service)


def test_new_rules_are_listed_and_exported_to_sarif(tmp_path: Path, capsys) -> None:
    assert [r["id"] for r in RULE_CATALOG] == [f"CG{i:03d}" for i in range(1, 28)]
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "CG024 [CRITICAL] Host credential mount (CWE-200)" in out
    assert "CG025 [LOW     ] tmpfs without noexec/nosuid (CIS 5.12)" in out

    compose = _write(tmp_path, {"volumes": ["~/.ssh:/k:ro"], "tmpfs": "/tmp"})
    assert main([str(compose), "--format", "sarif", "--fail-on", "none"]) == 0
    run = json.loads(capsys.readouterr().out)["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert (levels["CG024"], levels["CG025"]) == ("error", "note")
    assert rules["CG024"]["properties"]["security-severity"] == "9.5"


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attributes: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes.update(name for name, _ in attrs)


ALLOWED_TAGS = set(
    "html head meta title style body main h1 h2 h3 p section div b table "
    "thead tbody tr th td code span br ul li".split()
)


def test_html_escapes_every_dynamic_field() -> None:
    finding = Finding(
        rule_id=PAYLOAD,
        severity=Severity.HIGH,
        service='"><img src=x onerror=alert(1)>',
        title=PAYLOAD,
        detail=PAYLOAD,
        remediation=PAYLOAD,
        reference=PAYLOAD,
    )
    document = reports_to_html([ScanReport(target=PAYLOAD, services_scanned=1, findings=[finding])])
    parsed = _Tags()
    parsed.feed(document)
    assert parsed.tags <= ALLOWED_TAGS
    assert not {a for a in parsed.attributes if a.startswith("on") or a in ("src", "href")}
    assert "&lt;script&gt;" in document
    assert "default-src 'none'" in document


def test_cli_html_report_with_hostile_service_name(tmp_path: Path, capsys) -> None:
    compose = _write(tmp_path, {"privileged": True}, name=f"{PAYLOAD} café")
    assert main([str(compose), "--format", "html"]) == 1
    document = capsys.readouterr().out
    assert document.startswith("<!DOCTYPE html>")
    assert "<script" not in document
    assert "&lt;script&gt;" in document
    assert "caf&#233;" in document
    assert document.isascii()
    assert "score / 100" in document and "CG001" in document and "Recommendations" in document


def test_html_report_without_findings() -> None:
    document = reports_to_html([ScanReport(target="a.yml", services_scanned=0)])
    assert "No security issues detected." in document
    assert "<table" not in document
