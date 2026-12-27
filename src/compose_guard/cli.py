"""Command-line interface for compose-guard."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from compose_guard import __version__
from compose_guard.baseline import BaselineError, apply_baseline, load_baseline, write_baseline
from compose_guard.config import ConfigError, GuardConfig, discover_config, load_config
from compose_guard.html_report import reports_to_html
from compose_guard.models import ScanReport, Severity
from compose_guard.parser import ComposeParseError
from compose_guard.rules import RULE_CATALOG, scan_compose_file
from compose_guard.sarif import reports_to_sarif


def discover_compose_files(target: Path) -> list[Path]:
    """Return compose files from a single file path or recursively from a directory."""
    if target.is_file():
        return [target]
    if target.is_dir():
        matches = sorted(
            p
            for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in (".yml", ".yaml")
            and "compose" in p.name.lower()
            and not p.name.startswith(".compose-guard")
        )
        return matches
    raise FileNotFoundError(f"Path not found: {target}")


def _no_legacy_command(text: str) -> str:
    """The Actions runner reads the old "##[command]" form anywhere in a log line."""
    return text.replace("##[", "## [")


def _one_line(text: str) -> str:
    """Text from a scanned file must not forge extra lines or commands in a CI log."""
    return _no_legacy_command("".join(ch if ch.isprintable() else " " for ch in text))


def _error(message: object) -> int:
    print(f"Error: {_one_line(str(message))}", file=sys.stderr)
    return 2


def format_text_report(reports: list[ScanReport]) -> str:
    """Render human-readable terminal output."""
    lines: list[str] = []
    for report in reports:
        lines.append(f"=== {_one_line(report.target)} ===")
        lines.append(
            f"Services: {report.services_scanned} | "
            f"Score: {report.score}/100 (Grade {report.grade}) | "
            f"Findings: {len(report.findings)}"
        )
        if not report.findings:
            lines.append("  [OK] No security issues detected.")
        for f in report.findings:
            service, detail = _one_line(f.service), _one_line(f.detail)
            lines.append(f"  [{f.severity.value:<8}] {f.rule_id} ({service}): {f.title}")
            lines.append(f"             Detail: {detail}")
            lines.append(f"             Fix:    {f.remediation} [{f.reference}]")
        lines.append("")
    return "\n".join(lines).rstrip()


# Characters that would end a table cell, start formatting or open an HTML tag.
_MARKDOWN_ESCAPES = str.maketrans(
    {c: f"\\{c}" for c in "\\`*_[]|~"} | {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
)


def _markdown_cell(text: str) -> str:
    """Make untrusted text safe inside a table cell of a PR comment or Job Summary."""
    # The zero-width space stops a service named "@someone" from notifying that account.
    return _one_line(text).translate(_MARKDOWN_ESCAPES).replace("@", "@\u200b")


def format_markdown_report(reports: list[ScanReport]) -> str:
    """Render GitHub-Flavored Markdown tables for PR comments and Job Summaries."""
    lines: list[str] = ["## compose-guard Security Report", ""]
    for report in reports:
        target = _one_line(report.target).replace("`", "'")
        lines.append(f"### `{target}` — Score **{report.score}/100** (Grade **{report.grade}**)")
        lines.append("")
        counts = Counter(f.severity for f in report.findings)
        lines.append(" · ".join(f"**{s.value}** {counts[s]}" for s in reversed(Severity)))
        lines.append("")
        if not report.findings:
            lines.append("No security issues detected.")
            lines.append("")
            continue
        lines.append("| Rule ID | Severity | Service | Message |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for f in report.findings:
            lines.append(
                f"| {f.rule_id} | {f.severity.value} | {_markdown_cell(f.service)} | "
                f"{_markdown_cell(f'{f.title} ({f.reference})')} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def format_summary_report(reports: list[ScanReport]) -> str:
    """Render one line per scanned file: score, grade and findings per severity."""
    lines: list[str] = []
    for report in reports:
        counts = Counter(f.severity for f in report.findings)
        # A file name with line breaks or escape codes must not forge extra lines in CI logs.
        target = _no_legacy_command(
            "".join(ch if ch.isprintable() else "?" for ch in report.target)
        )
        lines.append(
            f"{target}: {report.score}/100 {report.grade} "
            f"C={counts[Severity.CRITICAL]} H={counts[Severity.HIGH]} "
            f"M={counts[Severity.MEDIUM]} L={counts[Severity.LOW]}"
        )
    return "\n".join(lines)


# GitHub shows errors and warnings on the changed files; LOW findings are only notices.
_GITHUB_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "notice",
}


def _github_data(text: str) -> str:
    """Escape the message of a workflow command: no text can start a line of its own.

    The runner reads a command only at the start of a line, so a '::' further on is plain text.
    """
    text = "".join(ch if ch.isprintable() or ch in "\r\n" else " " for ch in text)
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _github_property(text: str) -> str:
    """Escape a property value: ':' and ',' would end it or the property list."""
    return _github_data(text).replace(":", "%3A").replace(",", "%2C")


def _workspace_path(target: str) -> str:
    """Path relative to the working directory, which in a workflow is the checkout."""
    try:
        return Path(target).resolve().relative_to(Path.cwd()).as_posix()
    except ValueError:
        return Path(target).as_posix()


def format_github_report(reports: list[ScanReport]) -> str:
    """Render one GitHub Actions workflow command (annotation) per finding."""
    lines: list[str] = []
    for report in reports:
        path = _github_property(_workspace_path(report.target))
        for f in report.findings:
            title = _github_property(f"compose-guard {f.rule_id} ({f.severity.value})")
            message = _github_data(
                f"{f.service}: {f.title}. {f.detail} Fix: {f.remediation} [{f.reference}]"
            )
            lines.append(f"::{_GITHUB_LEVELS[f.severity]} file={path},title={title}::{message}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compose-guard",
        description="Static security analyzer and hardening linter for docker-compose.yml files.",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        type=Path,
        metavar="target",
        help="Compose file(s) or directories to scan recursively (pre-commit passes several).",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all active CIS/CWE security rules and exit.",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown", "html", "summary", "github"),
        default="text",
        help=(
            "Output format: text, json, sarif, markdown, html, summary, or github "
            "(Actions annotations) (default: text)."
        ),
    )
    output.add_argument(
        "--summary",
        dest="format",
        action="store_const",
        const="summary",
        help="One line per file (score, grade, C/H/M/L counts); same as --format summary.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional path to .compose-guard.yml policy file.",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to ignore globally (e.g. CG002,CG009).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical", "none"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Exit with code 1 if any scanned file scores below this threshold (0-100).",
    )
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Report and fail only on findings that are not in this baseline file.",
    )
    baseline.add_argument(
        "--write-baseline",
        type=Path,
        default=None,
        help="Record the current findings in this file, for --baseline, and exit.",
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

    if args.list_rules:
        if args.format == "json":
            print(json.dumps({"rules": list(RULE_CATALOG)}, indent=2))
        else:
            for rule in RULE_CATALOG:
                print(
                    f"{rule['id']} [{rule['severity']:<8}] "
                    f"{rule['title']} ({rule['reference']})"
                )
        return 0

    if not args.targets:
        return _error("target path is required unless --list-rules is set.")

    cli_ignored = {r.strip().upper() for r in args.ignore.split(",") if r.strip()}
    known: Counter[str] = Counter()
    if args.baseline is not None:
        try:
            known = load_baseline(args.baseline)
        except BaselineError as exc:
            return _error(exc)
    config_cache: dict[Path, GuardConfig] = {}
    seen: set[Path] = set()
    # Each report keeps the fail_on / min_score policy resolved for its own target.
    results: list[tuple[ScanReport, str, int | None]] = []
    queue: list[tuple[Path, GuardConfig, str, int | None]] = []

    for target in args.targets:
        try:
            files = discover_compose_files(target)
        except FileNotFoundError as exc:
            return _error(exc)
        if not files:
            return _error(f"No compose YAML files found under {target}")

        cfg = GuardConfig()
        cfg_path = discover_config(target, args.config)
        if cfg_path is not None:
            if not cfg_path.is_file():
                return _error(f"Config file not found: {cfg_path}")
            key = cfg_path.resolve()
            if key not in config_cache:
                try:
                    config_cache[key] = load_config(cfg_path)
                except ConfigError as exc:
                    return _error(exc)
            cfg = config_cache[key]

        fail_on = args.fail_on or cfg.fail_on or "high"
        min_score = args.min_score if args.min_score is not None else cfg.min_score
        for file_path in files:
            resolved = file_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            queue.append((file_path, cfg, fail_on, min_score))

    for file_path, cfg, fail_on, min_score in queue:
        try:
            report = scan_compose_file(
                file_path,
                ignore_rules=cfg.ignore | cli_ignored,
                ignore_services=cfg.ignore_services,
                scanned=seen,
            )
        except ComposeParseError as exc:
            return _error(exc)
        results.append((report, fail_on, min_score))

    reports = [r for r, _, _ in results]

    if args.write_baseline is not None:
        try:
            count = write_baseline(args.write_baseline, reports)
        except BaselineError as exc:
            return _error(exc)
        print(_one_line(f"Baseline with {count} finding(s) written to {args.write_baseline}"))
        return 0

    if args.baseline is not None:
        reports, hidden = apply_baseline(reports, known, args.baseline)
        results = [
            (new, fail_on, min_score)
            for new, (_, fail_on, min_score) in zip(reports, results, strict=True)
        ]
        print(f"Baseline: {hidden} known finding(s) not reported.", file=sys.stderr)

    if args.format == "json":
        payload = {"reports": [r.to_dict() for r in reports]}
        # "\u0023" is "#": the same data, but nothing the runner takes for a command.
        print(json.dumps(payload, indent=2).replace("##[", "#\\u0023["))
    elif args.format == "sarif":
        print(json.dumps(reports_to_sarif(reports), indent=2).replace("##[", "#\\u0023["))
    elif args.format == "markdown":
        print(format_markdown_report(reports))
    elif args.format == "html":
        print(reports_to_html(reports).replace("##[", "#&#35;["))
    elif args.format == "summary":
        print(format_summary_report(reports))
    elif args.format == "github":
        if annotations := format_github_report(reports):
            print(annotations)
    else:
        print(format_text_report(reports))

    for report, fail_on, min_score in results:
        if fail_on != "none" and report.has_at_least(Severity(fail_on.upper())):
            return 1
        if min_score is not None and report.score < min_score:
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
