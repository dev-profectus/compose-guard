"""Command-line interface for compose-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from compose_guard import __version__
from compose_guard.models import ScanReport, Severity
from compose_guard.parser import ComposeParseError
from compose_guard.rules import scan_compose_file
from compose_guard.sarif import reports_to_sarif


def discover_compose_files(target: Path) -> list[Path]:
    """Return compose files from a single file path or recursively from a directory."""
    if target.is_file():
        return [target]
    if target.is_dir():
        matches = sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yml", ".yaml") and "compose" in p.name.lower()
        )
        return matches
    raise FileNotFoundError(f"Path not found: {target}")


def format_text_report(reports: list[ScanReport]) -> str:
    """Render human-readable terminal output."""
    lines: list[str] = []
    for report in reports:
        lines.append(f"=== {report.target} ===")
        lines.append(
            f"Services: {report.services_scanned} | "
            f"Score: {report.score}/100 (Grade {report.grade}) | "
            f"Findings: {len(report.findings)}"
        )
        if not report.findings:
            lines.append("  [OK] No security issues detected.")
        for f in report.findings:
            lines.append(f"  [{f.severity.value:<8}] {f.rule_id} ({f.service}): {f.title}")
            lines.append(f"             Detail: {f.detail}")
            lines.append(f"             Fix:    {f.remediation} [{f.reference}]")
        lines.append("")
    return "\n".join(lines).rstrip()


def format_markdown_report(reports: list[ScanReport]) -> str:
    """Render GitHub-Flavored Markdown tables for PR comments and Job Summaries."""
    lines: list[str] = ["## compose-guard Security Report", ""]
    for report in reports:
        lines.append(
            f"### `{report.target}` — Score **{report.score}/100** (Grade **{report.grade}**)"
        )
        lines.append("")
        if not report.findings:
            lines.append("No security issues detected.")
            lines.append("")
            continue
        lines.append("| Severity | Rule | Service | Finding | Reference |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report.findings:
            lines.append(
                f"| `{f.severity.value}` | `{f.rule_id}` | `{f.service}` | "
                f"{f.title} | {f.reference} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compose-guard",
        description="Static security analyzer and hardening linter for docker-compose.yml files.",
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Path to a docker-compose.yml file or directory to scan recursively.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="Output format: text, json, sarif, or markdown (default: text).",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to ignore for accepted risks (e.g. CG002,CG009).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        files = discover_compose_files(args.target)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not files:
        print(f"Error: No compose YAML files found under {args.target}", file=sys.stderr)
        return 2

    ignore_rules = {r.strip().upper() for r in args.ignore.split(",") if r.strip()}
    reports: list[ScanReport] = []
    for file_path in files:
        try:
            reports.append(scan_compose_file(file_path, ignore_rules=ignore_rules))
        except ComposeParseError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.format == "json":
        payload = {"reports": [r.to_dict() for r in reports]}
        print(json.dumps(payload, indent=2))
    elif args.format == "sarif":
        print(json.dumps(reports_to_sarif(reports), indent=2))
    elif args.format == "markdown":
        print(format_markdown_report(reports))
    else:
        print(format_text_report(reports))

    if args.fail_on != "none":
        threshold = Severity(args.fail_on.upper())
        if any(r.has_at_least(threshold) for r in reports):
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
