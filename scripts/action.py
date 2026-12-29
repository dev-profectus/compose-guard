"""Runs compose-guard for action.yml.

The inputs arrive only as environment variables and are checked here; every command is a list of
arguments, so no value is ever read by a shell. Run with `python3 -I`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from pathlib import Path

IMAGE = "ghcr.io/dev-profectus/compose-guard"
ACTION_ROOT = Path(__file__).resolve().parents[1]
FORMATS = ("text", "json", "sarif", "markdown", "html", "summary", "github")
SEVERITIES = ("low", "medium", "high", "critical", "none")


class InputError(ValueError):
    """An input that is refused, or a runner that cannot do what it asks."""


@dataclass(frozen=True)
class Settings:
    path: str
    format: str
    fail_on: str
    min_score: str
    ignore: str
    baseline: str
    sarif_file: str
    version: str
    step_summary: bool


def _value(env: dict[str, str], name: str, default: str = "") -> str:
    value = env.get(f"INPUT_{name.upper().replace('-', '_')}", "").strip() or default
    if not value.isprintable():
        raise InputError(f"{name} must be a single line of text: {value!r}")
    return value


def _inside(value: str, root: Path, name: str) -> str:
    """A path of the workspace, relative to it: not above it, not through a link, not an option."""
    path = Path(value)
    relative = path.as_posix()
    if path.anchor or ".." in path.parts or relative.startswith("-"):
        raise InputError(f"{name} must be a relative path inside the workspace: {value!r}")
    if not (root / path).resolve().is_relative_to(root.resolve()):
        raise InputError(f"{name} leads outside the workspace: {value!r}")
    return relative


def read_settings(env: dict[str, str], root: Path) -> Settings:
    path = _value(env, "path", ".")
    target = _value(env, "target")  # the name of `path` up to 1.9.1
    if target:
        if path not in (".", target):
            raise InputError("Give path or target (its old name), not both")
        path = target
    path = _inside(path, root, "path")
    if not (root / path).exists():
        raise InputError(f"path does not exist in the workspace: {path!r}")

    fmt = _value(env, "format", "github")
    if fmt not in FORMATS:
        raise InputError(f"format must be one of {', '.join(FORMATS)}: {fmt!r}")
    fail_on = _value(env, "fail-on", "high")
    if fail_on not in SEVERITIES:
        raise InputError(f"fail-on must be one of {', '.join(SEVERITIES)}: {fail_on!r}")
    min_score = _value(env, "min-score")
    if min_score and not (re.fullmatch(r"[0-9]{1,3}", min_score) and int(min_score) <= 100):
        raise InputError(f"min-score must be a number from 0 to 100: {min_score!r}")
    ignore = _value(env, "ignore")
    if not re.fullmatch(r"[A-Za-z0-9, ]*", ignore):
        raise InputError(f"ignore must be a list of rule IDs such as CG002,CG009: {ignore!r}")
    version = _value(env, "version")
    if not re.fullmatch(r"local|[0-9]+\.[0-9]+\.[0-9]+", version):
        raise InputError(f"version must be 'local' or a release such as 1.10.0: {version!r}")
    step_summary = _value(env, "step-summary", "true").lower()
    if step_summary not in ("true", "false"):
        raise InputError(f"step-summary must be true or false: {step_summary!r}")

    baseline = _value(env, "baseline")
    if baseline:
        baseline = _inside(baseline, root, "baseline")
        if not (root / baseline).is_file():
            raise InputError(f"baseline is not a file of the workspace: {baseline!r}")
    sarif_file = _value(env, "sarif-file")
    if sarif_file:
        sarif_file = _inside(sarif_file, root, "sarif-file")
        # A link committed in a pull request must not choose what gets overwritten.
        if (root / sarif_file).is_symlink() or (root / sarif_file).is_dir():
            raise InputError(f"sarif-file is a link or a folder: {sarif_file!r}")

    return Settings(
        path=path,
        format=fmt,
        fail_on=fail_on,
        min_score=min_score,
        ignore=ignore,
        baseline=baseline,
        sarif_file=sarif_file,
        version=version,
        step_summary=step_summary == "true",
    )


def command(
    settings: Settings, root: Path, env: dict[str, str]
) -> tuple[list[str], dict[str, str]]:
    """What starts compose-guard, and with which environment."""
    if settings.version == "local":
        # The runner's Python runs this file, and it may be older than the package asks.
        if sys.version_info < (3, 11):  # noqa: UP036
            raise InputError("version 'local' needs Python 3.11 or later on the runner")
        # -P keeps the workspace, which a pull request controls, out of the import path.
        return (
            [sys.executable, "-P", "-m", "compose_guard.cli"],
            {**env, "PYTHONPATH": str(ACTION_ROOT / "src"), "PYTHONUTF8": "1"},
        )
    return (
        [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            f"--volume={root}:/scan:ro",
            "--workdir=/scan",
            f"{IMAGE}:{settings.version}",
        ],
        env,
    )


def arguments(settings: Settings, fmt: str) -> list[str]:
    args = [settings.path, f"--format={fmt}", f"--fail-on={settings.fail_on}"]
    if settings.min_score:
        args.append(f"--min-score={settings.min_score}")
    if settings.ignore:
        args.append(f"--ignore={settings.ignore}")
    if settings.baseline:
        args.append(f"--baseline={settings.baseline}")
    return args


def run(env: dict[str, str]) -> int:
    root = Path(env.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()
    settings = read_settings(env, root)
    start, child_env = command(settings, root, env)

    if settings.version == "local":
        probe = [sys.executable, "-P", "-c", "import yaml"]
        if subprocess.run(probe, env=child_env, capture_output=True, check=False).returncode:  # nosec B603
            raise InputError("version 'local' needs PyYAML: pip install pyyaml")

    outputs: dict[str, str] = {}
    cache: dict[str, str] = {}

    def scan(fmt: str) -> tuple[int, str]:
        done = subprocess.run(  # nosec B603
            [*start, *arguments(settings, fmt)],
            cwd=root,
            env=child_env,
            stdout=subprocess.PIPE,
            # The first run shows what it says; the others would only repeat it.
            stderr=subprocess.PIPE if cache else None,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        # 0 passed, 1 findings. Anything else gave no report.
        if done.returncode not in (0, 1) and done.stderr:
            sys.stderr.write(done.stderr)
        return done.returncode, done.stdout

    def report(fmt: str) -> str:
        if fmt not in cache:
            code, text = scan(fmt)
            if code not in (0, 1):
                raise InputError(f"compose-guard could not make the {fmt} report")
            cache[fmt] = text
        return cache[fmt]

    code, text = scan(settings.format)
    sys.stdout.write(text)
    sys.stdout.flush()
    if code not in (0, 1):
        return code
    cache[settings.format] = text

    scores = [item["score"] for item in json.loads(report("json"))["reports"]]
    outputs["score"] = str(min(scores))
    if settings.sarif_file:
        destination = root / settings.sarif_file
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(report("sarif"), encoding="utf-8", newline="\n")
        outputs["sarif-file"] = settings.sarif_file
    if settings.step_summary and env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(report("markdown").rstrip("\n") + "\n")
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.writelines(f"{name}={value}\n" for name, value in outputs.items())
    return code


def main() -> int:
    # A Windows runner would fail on names that its code page cannot write.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        return run(dict(os.environ))
    except (InputError, OSError) as exc:
        # One line, with nothing the runner could take for a command of its own.
        message = " ".join(str(exc).split()).replace("%", "%25").replace("##[", "## [")
        print(f"::error title=compose-guard::{message}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
