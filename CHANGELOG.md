# Changelog

## Unreleased
- Added **CG016** rule flagging shared host uts, cgroup, and userns_mode namespaces (CIS Docker 5.16).
- Added --list-rules CLI flag (text and JSON) to inspect all active security rules.

## v1.0.0 (2026-12-01)
- Added **CG015** rule flagging explicit root user overrides (`user: root` / `0:0`, CIS Docker 4.1).
- Added `.compose-guard.yml` declarative configuration with **per-service rule ignores** (`ignore_services`) and **`--min-score`** CI gate.
- Added reusable **GitHub Action** (`action.yml`) with `$GITHUB_STEP_SUMMARY` Markdown output and native **`.pre-commit-hooks.yaml`**.

## v0.3.0 (2026-12-01)
- Added **CG013** (writable sensitive host mounts) and **CG014** (`seccomp:unconfined` / `apparmor:unconfined`).
- Added `--format markdown` output for PR comments and CI summaries.

## v0.2.1 (2026-11-30)
- Fixed `CG007` false positives on boolean flags and `*_FILE` secret paths.
- Added `SECURITY.md`.

## v0.2.0 (2026-11-30)
- Added **SARIF 2.1.0** output, `--ignore` flag, non-root `Dockerfile`, and automated GHCR publishing.
