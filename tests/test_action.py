"""The GitHub Action (action.yml, scripts/action.py) and the pre-commit hook."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from compose_guard import __version__
from compose_guard.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "action"
SCRIPT = REPO_ROOT / "scripts" / "action.py"

_spec = importlib.util.spec_from_file_location("guard_action", SCRIPT)
action = importlib.util.module_from_spec(_spec)
sys.modules["guard_action"] = action
_spec.loader.exec_module(action)

METADATA = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    shutil.copytree(FIXTURES, root)
    return root


def _env(workspace: Path, **inputs: str) -> dict[str, str]:
    env = {
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_OUTPUT": str(workspace.parent / "output"),
        "GITHUB_STEP_SUMMARY": str(workspace.parent / "summary"),
        "INPUT_VERSION": "local",
    }
    env.update({f"INPUT_{k.upper()}": v for k, v in inputs.items()})
    return env


def _process(workspace: Path, **inputs: str) -> subprocess.CompletedProcess[str]:
    """As the runner starts it: a fresh isolated Python in the workspace."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "GITHUB_"))}
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        cwd=workspace,
        env={**base, **_env(workspace, **inputs)},
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def _outputs(workspace: Path) -> dict[str, str]:
    lines = (workspace.parent / "output").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


# --- action.yml ------------------------------------------------------------------------------


def test_every_input_reaches_the_script_through_the_environment_only() -> None:
    (step,) = METADATA["runs"]["steps"]
    assert "${{" not in step["run"]
    assert step["env"] == {
        f"INPUT_{name.upper().replace('-', '_')}": f"${{{{ inputs.{name} }}}}"
        for name in METADATA["inputs"]
    }


def test_defaults() -> None:
    defaults = {name: spec["default"] for name, spec in METADATA["inputs"].items()}
    assert defaults["path"] == "."
    assert defaults["fail-on"] == "high"
    assert defaults["format"] == "github"
    assert defaults["version"] == __version__
    assert set(METADATA["outputs"]) == {"score", "sarif-file"}


# --- what is refused -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, value",
    [
        ("path", "../clean"),
        ("path", "/etc"),
        ("path", "-x"),
        ("path", "./--write"),
        ("path", "clean; touch pwned"),
        ("path", "$(touch pwned)"),
        ("path", "clean\nlow"),
        ("format", "github; id"),
        ("fail_on", "high --privileged"),
        ("min_score", "101"),
        ("min_score", "-1"),
        ("min_score", "1;id"),
        ("ignore", "CG001;id"),
        ("ignore", "CG001 $(id)"),
        ("version", "latest"),
        ("version", "1.9.1 --privileged"),
        ("version", "1.9.1@sha256:abc"),
        ("step_summary", "yes"),
        ("baseline", "../base.json"),
        ("baseline", "missing.json"),
        ("sarif_file", "../out.sarif"),
        ("sarif_file", "/tmp/out.sarif"),
        ("sarif_file", "-o"),
        ("sarif_file", "clean"),
    ],
)
def test_an_input_that_is_not_what_it_says_is_refused(
    workspace: Path, name: str, value: str
) -> None:
    with pytest.raises(action.InputError):
        action.read_settings(_env(workspace, **{name: value}), workspace)


def test_path_and_its_old_name_cannot_disagree(workspace: Path) -> None:
    assert action.read_settings(_env(workspace, target="low"), workspace).path == "low"
    with pytest.raises(action.InputError):
        action.read_settings(_env(workspace, path="clean", target="low"), workspace)


@pytest.mark.parametrize("name", ["sarif_file", "path"])
def test_a_link_cannot_lead_out_of_the_workspace(workspace: Path, name: str) -> None:
    outside = workspace.parent / "outside"
    outside.write_text("keep", encoding="utf-8")
    try:
        (workspace / "link").symlink_to(outside)
    except OSError:
        pytest.skip("this system cannot make symbolic links")
    with pytest.raises(action.InputError):
        action.read_settings(_env(workspace, **{name: "link"}), workspace)


def test_a_refusal_is_one_error_line(workspace: Path) -> None:
    done = _process(workspace, path="x\n::add-mask::y")
    assert done.returncode == 2
    assert len(done.stdout.splitlines()) == 1
    assert done.stdout.startswith("::error title=compose-guard::")


def test_shell_text_in_an_input_runs_nothing(workspace: Path) -> None:
    done = _process(workspace, path="$(touch pwned)", ignore="`touch pwned`")
    assert done.returncode == 2
    assert not (workspace / "pwned").exists()


# --- the commands ----------------------------------------------------------------------------


def test_the_published_image_runs_without_network_or_rights(workspace: Path) -> None:
    env = _env(workspace, path="clean", version=__version__, min_score="90", ignore="CG002, CG009")
    settings = action.read_settings(env, workspace)
    start, _ = action.command(settings, workspace, env)

    assert start[:2] == ["docker", "run"]
    assert {"--network=none", "--cap-drop=ALL", "--read-only"} <= set(start)
    assert f"--volume={workspace}:/scan:ro" in start
    assert start[-1] == f"ghcr.io/dev-profectus/compose-guard:{__version__}"
    assert action.arguments(settings, "github") == [
        "clean",
        "--format=github",
        "--fail-on=high",
        "--min-score=90",
        "--ignore=CG002, CG009",
    ]
    build_parser().parse_args(action.arguments(settings, "sarif"))


# --- a whole run, with the code of this repository --------------------------------------------


def test_annotations_score_summary_and_sarif(workspace: Path) -> None:
    done = _process(workspace, path="insecure", sarif_file="out/report.sarif")

    assert done.returncode == 1
    assert "::error file=insecure/compose.yml,title=compose-guard CG001" in done.stdout
    assert _outputs(workspace) == {"score": "8", "sarif-file": "out/report.sarif"}
    sarif = json.loads((workspace / "out" / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    assert run["tool"]["driver"]["name"] == "compose-guard"
    assert "CG001" in {r["ruleId"] for r in run["results"]}
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "insecure/compose.yml"
    summary = (workspace.parent / "summary").read_text(encoding="utf-8")
    assert "compose-guard Security Report" in summary


def test_a_folder_gets_its_lowest_score(workspace: Path) -> None:
    done = _process(workspace, fail_on="none", step_summary="false")

    assert done.returncode == 0, done.stdout + done.stderr
    assert _outputs(workspace) == {"score": "8"}
    assert not (workspace.parent / "summary").exists()


@pytest.mark.parametrize("fmt", ["sarif", "json", "markdown"])
def test_the_chosen_format_is_printed(workspace: Path, fmt: str) -> None:
    done = _process(workspace, path="clean", format=fmt)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "compose" in done.stdout
    assert _outputs(workspace)["score"] == "100"


def test_min_score_and_baseline(workspace: Path) -> None:
    assert _process(workspace, path="low", min_score="100").returncode == 1
    build = subprocess.run(
        [sys.executable, "-m", "compose_guard.cli", "insecure", "--write-baseline", "base.json"],
        cwd=workspace,
        capture_output=True,
        check=False,
    )
    assert build.returncode == 0
    done = _process(workspace, path="insecure", baseline="base.json", min_score="100")
    assert done.returncode == 0, done.stdout + done.stderr


def test_an_unreadable_compose_file_is_an_error_without_outputs(workspace: Path) -> None:
    (workspace / "clean" / "compose.yml").write_text("services: [", encoding="utf-8")
    done = _process(workspace, path="clean")
    assert done.returncode == 2
    assert not (workspace.parent / "output").exists()


def test_the_workspace_cannot_replace_the_scanner(workspace: Path) -> None:
    """A pull request adds modules with the names the scanner imports."""
    (workspace / "compose_guard").mkdir()
    (workspace / "compose_guard" / "__init__.py").write_text("raise SystemExit(0)", "utf-8")
    (workspace / "yaml.py").write_text("raise SystemExit(0)", "utf-8")

    done = _process(workspace, path="insecure")

    assert done.returncode == 1
    assert "CG001" in done.stdout


# --- pre-commit ------------------------------------------------------------------------------


def test_the_hook_picks_compose_files_and_never_rewrites_them() -> None:
    (hook,) = yaml.safe_load((REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert (hook["id"], hook["language"], hook["entry"]) == (
        "compose-guard",
        "python",
        "compose-guard",
    )
    args = build_parser().parse_args([*hook["args"], "compose.yml"])
    assert args.fail_on == "high" and not args.fix and not args.write

    pattern = re.compile(hook["files"])
    for name in (
        "compose.yml",
        "compose.yaml",
        "docker-compose.yml",
        "docker-compose.prod.yaml",
        "stacks/web/compose.override.yml",
    ):
        assert pattern.search(name), name
    for name in (".compose-guard.yml", "compose.txt", "my-app.yml"):
        assert not pattern.search(name), name
