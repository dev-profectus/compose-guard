"""Edge cases for `--format markdown`: clean scans and unusual service names."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from compose_guard.cli import format_markdown_report, main
from compose_guard.models import Finding, ScanReport, Severity

SEPARATOR = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _report(service: str, target: str = "compose.yml") -> ScanReport:
    finding = Finding("CG001", Severity.HIGH, service, "Title", "detail", "fix", "CIS 1")
    return ScanReport(target, 1, [finding])


def _rows(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.startswith("| CG")]


def test_zero_findings_has_counts_but_no_table_and_no_trailing_blank() -> None:
    markdown = format_markdown_report([ScanReport("compose.yml", 3)])
    assert markdown.splitlines() == [
        "## compose-guard Security Report",
        "",
        "### `compose.yml` — Score **100/100** (Grade **A**)",
        "",
        "**CRITICAL** 0 · **HIGH** 0 · **MEDIUM** 0 · **LOW** 0",
        "",
        "No security issues detected.",
    ]


def test_no_reports_renders_only_the_title() -> None:
    assert format_markdown_report([]) == "## compose-guard Security Report"


def test_clean_and_dirty_files_keep_separate_sections() -> None:
    markdown = format_markdown_report([ScanReport("clean.yml", 1), _report("web", "dirty.yml")])
    clean, dirty = markdown.split("### `dirty.yml`")
    assert "No security issues detected." in clean
    assert "| Rule ID |" not in clean
    assert "| CG001 | HIGH | web | Title (CIS 1) |" in dirty
    assert markdown.count("| Rule ID | Severity | Service | Message |") == 1


@pytest.mark.parametrize(
    ("service", "cell"),
    [
        ("café-ñandú", "café-ñandú"),
        ("服务-🚀", "服务-🚀"),
        ("**bold**_it_~del~", "\\*\\*bold\\*\\*\\_it\\_\\~del\\~"),
        ("a&lt;b", "a&amp;lt;b"),
        ("<script>", "&lt;script&gt;"),
        ("x\x1b[31mred", "x \\[31mred"),
        ("line\u2028sep", "line sep"),
        ("# heading", "# heading"),
        ("a@b", "a@\u200bb"),
    ],
)
def test_special_service_names_render_as_literal_text(service: str, cell: str) -> None:
    rows = _rows(format_markdown_report([_report(service)]))
    assert rows == [f"| CG001 | HIGH | {cell} | Title (CIS 1) |"]
    assert len(SEPARATOR.findall(rows[0])) == 5


def test_target_with_backticks_and_newlines_stays_one_heading() -> None:
    markdown = format_markdown_report([ScanReport("dir\n`x`/compose.yml", 1)])
    headings = [line for line in markdown.splitlines() if line.startswith("### ")]
    assert headings == ["### `dir 'x'/compose.yml` — Score **100/100** (Grade **A**)"]


def test_cli_markdown_with_no_findings_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose = tmp_path / "compose.yml"
    compose.write_text("services: {}\n", encoding="utf-8")
    assert main([str(compose), "--format", "markdown"]) == 0
    markdown = capsys.readouterr().out
    assert "No security issues detected." in markdown
    assert "| Rule ID |" not in markdown
