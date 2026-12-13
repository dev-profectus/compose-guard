"""Self-contained HTML security report.

Every dynamic value goes through :func:`_e`: file names, service names and finding
details come from untrusted Compose files. The page has no script, loads nothing
and its CSP forbids both.
"""

from __future__ import annotations

from html import escape

from compose_guard import __version__
from compose_guard.models import SEVERITY_RANK, Finding, ScanReport, Severity

_STYLE = """
:root { color-scheme: dark; }
body { margin: 0; padding: 2rem 1rem; background: #0b101b; color: #e2e8f0;
       font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 70rem; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
h2 { font-size: 1.05rem; margin: 0; word-break: break-all; }
h3 { font-size: .9rem; color: #94a3b8; margin: 1.25rem 0 .5rem; }
.muted { color: #94a3b8; }
section { background: #111827; border: 1px solid #1e293b; border-radius: 12px;
          padding: 1.25rem; margin-top: 1.25rem; }
.summary { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: .75rem; }
.stat { border: 1px solid #1e293b; border-radius: 8px; padding: .5rem .9rem; }
.stat b { display: block; font-size: 1.35rem; }
.wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: .45rem .6rem;
         border-bottom: 1px solid #1e293b; }
th { color: #94a3b8; font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.CRITICAL { color: #f87171; } .HIGH { color: #fb923c; }
.MEDIUM { color: #fbbf24; } .LOW { color: #7dd3fc; }
"""

_SEVERITIES = sorted(Severity, key=SEVERITY_RANK.__getitem__, reverse=True)


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _stat(label: str, value: object, css: str = "") -> str:
    return f'<div class="stat"><b class="{css}">{_e(value)}</b>{_e(label)}</div>'


def _severity(finding: Finding) -> str:
    return f'<span class="{finding.severity.value}">{_e(finding.severity.value)}</span>'


def _findings_table(findings: list[Finding]) -> str:
    rows = "".join(
        f"<tr><td>{_severity(f)}</td><td><code>{_e(f.rule_id)}</code></td>"
        f"<td><code>{_e(f.service)}</code></td>"
        f"<td>{_e(f.title)}<br><span class=\"muted\">{_e(f.detail)}</span></td></tr>"
        for f in findings
    )
    return (
        '<div class="wrap"><table><thead><tr><th>Severity</th><th>Rule</th>'
        f"<th>Service</th><th>Finding</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _recommendations(findings: list[Finding]) -> str:
    # One entry per rule, in the order of the (severity-sorted) findings.
    by_rule = {f.rule_id: f for f in findings}
    items = "".join(
        f"<li>{_severity(f)} <code>{_e(f.rule_id)}</code> {_e(f.remediation)} "
        f'<span class="muted">({_e(f.reference)})</span></li>'
        for f in by_rule.values()
    )
    return f"<h3>Recommendations</h3><ul>{items}</ul>"


def _report_section(report: ScanReport) -> str:
    stats = [
        _stat(f"score / 100 (grade {report.grade})", report.score),
        _stat("services", report.services_scanned),
    ]
    stats += [
        _stat(
            severity.value.lower(),
            sum(f.severity is severity for f in report.findings),
            severity.value,
        )
        for severity in _SEVERITIES
    ]
    body = (
        _findings_table(report.findings) + _recommendations(report.findings)
        if report.findings
        else "<p>No security issues detected.</p>"
    )
    return (
        f"<section><h2>{_e(report.target)}</h2>"
        f'<div class="summary">{"".join(stats)}</div>{body}</section>'
    )


def reports_to_html(reports: list[ScanReport]) -> str:
    """Render the reports as one standalone, ASCII-only HTML document."""
    document = (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>compose-guard security report</title><style>{_STYLE}</style></head><body><main>"
        "<h1>compose-guard security report</h1>"
        f'<p class="muted">Version {_e(__version__)} &middot; {len(reports)} file(s) scanned</p>'
        + "".join(_report_section(report) for report in reports)
        + "</main></body></html>"
    )
    # Character references keep the output identical on any console encoding.
    return document.encode("ascii", "xmlcharrefreplace").decode("ascii")
