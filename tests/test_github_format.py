"""--format github: GitHub Actions annotations that a scanned file cannot forge."""

from __future__ import annotations

from compose_guard.cli import format_github_report, main
from compose_guard.models import Finding, ScanReport, Severity


def _report(service: str, detail: str, severity: Severity = Severity.HIGH) -> ScanReport:
    finding = Finding("CG002", severity, service, "Title", detail, "Fix it.", "CIS 5.9")
    return ScanReport(target="compose.yml", services_scanned=1, findings=[finding])


def test_levels_follow_severity() -> None:
    levels = {
        s: format_github_report([_report("web", "d", s)]).split(" ", 1)[0] for s in Severity
    }
    assert levels == {
        Severity.CRITICAL: "::error",
        Severity.HIGH: "::error",
        Severity.MEDIUM: "::warning",
        Severity.LOW: "::notice",
    }


def test_hostile_text_stays_inside_one_command() -> None:
    hostile = "web\n::add-mask::x\r::stop-commands::t\x1b[2J %0A"
    out = format_github_report([_report(hostile, hostile)])
    assert out.splitlines() == [out]
    assert out.startswith("::error file=compose.yml,title=compose-guard CG002 (HIGH)::")
    assert "%0A::add-mask::x%0D::stop-commands::t" in out
    assert "%250A" in out  # a literal "%0A" is not turned into a line break
    assert "\x1b" not in out


def test_file_property_cannot_add_properties() -> None:
    report = _report("web", "d")
    report.target = "a,line=1::b\n.yml"
    command = format_github_report([report])
    assert command.startswith("::error file=a%2Cline=1%3A%3Ab%0A.yml,title=")


def test_cli_prints_relative_paths_and_keeps_the_exit_code(tmp_path, monkeypatch, capsys) -> None:
    (tmp_path / "stack").mkdir()
    compose = tmp_path / "stack" / "compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx:1.27\n    privileged: true\n")
    monkeypatch.chdir(tmp_path)
    assert main([str(compose), "--format", "github"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines and all(line.startswith("::") for line in lines)
    assert any(line.startswith("::error file=stack/compose.yml,") for line in lines)
