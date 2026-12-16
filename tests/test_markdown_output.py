"""Tests for the Markdown report used in GitHub Step Summaries and PR comments."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from compose_guard.cli import format_markdown_report, main
from compose_guard.models import Finding, ScanReport, Severity

# A cell separator is a pipe that is not escaped by a backslash.
SEPARATOR = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _finding(service: str = "web", title: str = "Title", severity=Severity.HIGH) -> Finding:
    return Finding("CG001", severity, service, title, "detail", "fix", "CIS 1")


def _rows(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.startswith("| CG")]


def test_clean_file() -> None:
    markdown = format_markdown_report([ScanReport(target="compose.yml", services_scanned=1)])
    assert "Score **100/100** (Grade **A**)" in markdown
    assert "**CRITICAL** 0 · **HIGH** 0 · **MEDIUM** 0 · **LOW** 0" in markdown
    assert "No security issues detected." in markdown
    assert "| Rule ID |" not in markdown


def test_findings_are_counted_and_listed() -> None:
    findings = [_finding(severity=Severity.CRITICAL), _finding(severity=Severity.LOW)]
    markdown = format_markdown_report([ScanReport("compose.yml", 1, findings)])
    assert "**CRITICAL** 1 · **HIGH** 0 · **MEDIUM** 0 · **LOW** 1" in markdown
    assert "| Rule ID | Severity | Service | Message |" in markdown
    assert _rows(markdown)[0] == "| CG001 | CRITICAL | web | Title (CIS 1) |"
    assert len(_rows(markdown)) == 2


@pytest.mark.parametrize(
    "hostile",
    ["a|b", "a\\|b", "a\nb", "a\r\n| CG999 | x", "a b", "a`b|c`", "trailing\\"],
)
def test_untrusted_text_cannot_break_the_table(hostile: str) -> None:
    report = ScanReport("compose.yml", 1, [_finding(service=hostile, title=hostile)])
    rows = _rows(format_markdown_report([report]))
    assert len(rows) == 1
    assert len(SEPARATOR.findall(rows[0])) == 5


def test_html_and_mentions_are_neutralized() -> None:
    report = ScanReport("a`\nb.yml", 1, [_finding(service="<img src=x> @someone [l](u)")])
    markdown = format_markdown_report([report])
    assert "<img" not in markdown
    assert "@someone" not in markdown
    assert "[l](u)" not in markdown
    assert "### `a' b.yml`" in markdown


def test_cli_writes_the_markdown_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose = tmp_path / "compose.yml"
    compose.write_text(
        'services:\n  "a|b":\n    image: nginx:1.27.0\n    privileged: true\n', encoding="utf-8"
    )
    assert main([str(compose), "--format", "markdown"]) == 1
    markdown = capsys.readouterr().out
    assert "| CG001 | CRITICAL | a\\|b |" in markdown
    assert all(len(SEPARATOR.findall(row)) == 5 for row in _rows(markdown))
