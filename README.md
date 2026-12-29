# compose-guard

> Lightweight Python CLI static security analyzer and hardening linter for `docker-compose.yml` files — mapped to **CIS Docker Benchmark & CWE** (`CG001–CG037`) with a 0–100 security score, **SARIF 2.1.0** (GitHub Code Scanning), JSON and HTML reports, accepted-risk suppression, and a non-root GHCR container image.

[![CI & Security](https://github.com/dev-profectus/compose-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/compose-guard/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Container](https://img.shields.io/badge/GHCR-Non--Root_Image-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/dev-profectus/compose-guard/pkgs/container/compose-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)

---

## Security Rules (`CG001–CG037`)

| Rule | Severity | Check | Reference |
| :--- | :--- | :--- | :--- |
| **`CG001`** | `CRITICAL` | Container runs with `privileged: true` | CIS Docker 5.4 |
| **`CG002`** | `HIGH` | Container shares host network (`network_mode: host`) | CIS Docker 5.9 |
| **`CG003`** | `HIGH` | Dangerous Linux capabilities added (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `DAC_READ_SEARCH`, `BPF`, `PERFMON`, etc.) | CIS Docker 5.3 |
| **`CG004`** | `MEDIUM` | Missing `security_opt: [no-new-privileges:true]` (the bare `no-new-privileges` flag is accepted) | CIS Docker 5.25 |
| **`CG005`** | `CRITICAL` | Container runtime socket (`docker`/`containerd`/`podman.sock`) mounted, even `:ro`, or the host directory that holds it (`/run`, `/var/run` and their `docker`, `containerd`, `podman`, `crio`, `buildkit` subdirectories, or `/run/user/<uid>` for a rootless engine) | CIS Docker 5.31 |
| **`CG006`** | `MEDIUM` | Ports published on all interfaces (`0.0.0.0`, `[::]`, or a random host port via `"8080"` / long syntax without `published`) instead of `127.0.0.1` | CIS Docker 5.13 |
| **`CG007`** | `HIGH` | Potential hardcoded secret literal in `environment`, or a password inside a URL (`scheme://user:password@host`) | CWE-798 |
| **`CG008`** | `LOW` | Mutable `:latest` or untagged image reference | CWE-1104 |
| **`CG009`** | `MEDIUM` | Container root filesystem is writable (missing `read_only: true`) | CIS Docker 5.12 |
| **`CG010`** | `LOW` | Missing memory limit (`mem_limit` / `deploy.resources.limits.memory`; `0` counts as unlimited) | CIS Docker 5.10 |
| **`CG011`** | `HIGH` | Container shares host `pid: host` or `ipc: host` namespace | CIS Docker 5.15 |
| **`CG012`** | `LOW` | Missing container `healthcheck`, or one switched off (`disable: true`, `test: ["NONE"]`) | CIS Docker 5.26 |
| **`CG013`** | `CRITICAL` | Sensitive host directory (`/`, `/etc`, `/proc`, `/sys`, `/root`) mounted read-write | CIS Docker 5.5 |
| **`CG014`** | `HIGH` | Seccomp, AppArmor or SELinux confinement disabled (`:unconfined`, `label=disable`, `systempaths=unconfined`) | CIS Docker 5.21 |
| **`CG015`** | `HIGH` | Container explicitly configured to run as `root` (`user: 0` / `root`) | CIS Docker 4.1 |
| **`CG016`** | `HIGH` | Container shares host `uts`, `cgroup`, or `userns_mode` namespace | CIS Docker 5.16 |
| **`CG017`** | `HIGH` | Dangerous host device passthrough (`/dev/mem`, `/dev/sd*`, `/dev/mmcblk*`, `/dev/mapper`, `/dev/kvm`, etc., or the whole `/dev`) | CIS Docker 5.17 |
| **`CG018`** | `LOW` | Missing PIDs limit (`pids_limit` / `deploy.resources.limits.pids`; `0` and `-1` count as unlimited) — fork bomb protection | CIS Docker 5.28 |
| **`CG019`** | `HIGH` | Dangerous kernel `sysctls` (`kernel.*`, `fs.*`, `vm.*`, `net.core.*`, IP forwarding), list or map syntax | CIS Docker 5.2 |
| **`CG020`** | `MEDIUM` | Missing `cap_drop: [ALL]` (case-insensitive) — least privilege for Linux capabilities | CIS Docker 5.3 |
| **`CG021`** | `LOW` | Missing CPU limit (`cpus` / `deploy.resources.limits.cpus` / `cpu_quota`; `cpu_shares` is only a weight) | CIS Docker 5.11 |
| **`CG022`** | `HIGH` | `group_add` with a privileged host group (`root`, `0`, `docker`, `wheel`, `sudo`, `disk`, `shadow`, `adm`) | CWE-250 |
| **`CG023`** | `LOW` | Unbounded logs: no `logging.options.max-size` (`max-file` alone does not rotate). Driver `none` and external drivers (`syslog`, `journald`, `fluentd`, …) are exempt | CIS Docker 5.x |
| **`CG024`** | `CRITICAL` | Host credentials mounted, even `:ro` (`.ssh`, `.aws`, `.gnupg`, `.kube`, the user's `.docker` or its `config.json`, `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`), or a tree that contains them (`/`, `/etc`, `/root`, `/home`, a whole user home such as `~`, `${HOME}` or `/home/<user>`). Other subdirectories (`/etc/localtime`, `~/project`) are fine. A writable `/`, `/etc` or `/root` also raises `CG013` | CWE-200 |
| **`CG025`** | `LOW` | `tmpfs` without explicit `noexec` and `nosuid`. Docker Engine sets both by default; the rule asks for them to be declared. Long-syntax `type: tmpfs` volumes cannot declare flags, so use the short `tmpfs:` form | CIS Docker 5.12 |
| **`CG026`** | `MEDIUM` | Bind mount with `shared` or `rshared` propagation (short syntax option or `bind.propagation`): mounts made in the container reach the host and other containers. `rslave`/`rprivate` are fine | CIS Docker 5.19 |
| **`CG027`** | `MEDIUM` | `oom_kill_disable: true`: when memory runs out the kernel kills host processes instead of the container (worse without `mem_limit`) | CWE-400 |
| **`CG028`** | `MEDIUM` | `cgroup_parent` set: the container leaves Docker's own cgroup, where the daemon's limits and accounting apply | CIS Docker 5.24 |
| **`CG029`** | `MEDIUM` | SSH port (container TCP 22, or a range that includes it) in `ports` or `expose`, in short or long syntax | CIS Docker 5.6 |
| **`CG030`** | `HIGH` | Engine data or kernel modules bind-mounted, even `:ro` (`/var/lib/docker`, `containerd`, `kubelet`, `containers`, `/lib/modules`, `/usr/lib/modules`, or their parents `/var/lib`, `/lib`, `/usr/lib`, `/var`, `/usr`) | CIS Docker 5.5 |
| **`CG031`** | `CRITICAL` | `use_api_socket: true`: Compose mounts the engine API socket, with your registry credentials, into the container | CIS Docker 5.31 |
| **`CG032`** | `HIGH` | `device_cgroup_rules` that open every device, any block device (disks) or host memory (`c 1:1`, `1:2`, `1:4`) for reading or writing. Rules for serial, USB, video or GPU classes are fine | CIS Docker 5.17 |
| **`CG033`** | `HIGH` | A `post_start`, `pre_start` or `pre_stop` hook with `privileged: true`, even when the service itself is not privileged | CIS Docker 5.4 |
| **`CG034`** | `MEDIUM` | Configuration that is not covered: an `include` that is not followed (see below), or `extends` with another `file`. Files scanned in the same run do not count | CWE-829 |
| **`CG035`** | `HIGH` | The image build has access to the host: `build.privileged: true`, `build.network: host` or the `security.insecure` / `network.host` entitlements | CWE-250 |
| **`CG036`** | `LOW` | A host port below 1024 published, other than 80 and 443 | CIS Docker 5.7 |
| **`CG037`** | `LOW` | `network_mode: bridge` or `default`: the shared `docker0` network | CIS Docker 5.29 |

### Files brought in by `include`

Local files named by a top-level `include` are read and their services judged by every rule; a finding says which file it came from, and volumes, configs and secrets are shared between the files. The project is the folder of the scanned file. These are **not** followed, and raise `CG034`: a path outside the project (including absolute paths, URLs and `oci://`), a symbolic link or junction, a file that is missing, unreadable or larger than 1 MiB, a `path` list that merges several files, a cycle, more than 50 files or 10 levels. A path written with a variable is followed by its default and still reported. `extends` with another `file` is not followed.

**What is analysed:** every container the file starts, that is `services`, `jobs` (reported as `jobs.<name>`) and the steps of `pre_start`. A `${VAR:-default}` is judged by its default, because that is what Compose uses when the variable is not set; a variable without a default is not judged. Host paths behind a named volume (`driver_opts`), a config or a secret count as bind mounts. The reviewed limits are in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

---

## GitHub Action

```yaml
- uses: dev-profectus/compose-guard@634744bf0c02d0890bdc6f528e80c730ee76fc79
  with:
    path: .
    fail-on: high
    min-score: 85
```

Each finding becomes an annotation on the pull request. Check the repository out first; the runner must be Linux, and the step needs no permission beyond `contents: read`.

| Input | Default | |
| :--- | :--- | :--- |
| `path` | `.` | Compose file or folder, inside the workspace (`target` is its old name) |
| `fail-on` | `high` | `low`, `medium`, `high`, `critical` or `none` |
| `min-score` | | Fail when a file scores below this (0-100) |
| `format` | `github` | `text`, `json`, `sarif`, `markdown`, `html`, `summary` or `github` |
| `baseline` | | Report only the findings that are not in this file |
| `sarif-file` | | Also write a SARIF report there |
| `version` | `1.9.1` | Release of `ghcr.io/dev-profectus/compose-guard`; `local` runs the code of the action (Python 3.11+ and PyYAML) |
| `ignore` | | Rule IDs, comma-separated |
| `step-summary` | `true` | Add the markdown report to the job summary |

Outputs: `score` (the lowest among the files) and `sarif-file`. The image runs without network or capabilities and reads the workspace read-only.

### SARIF in Code Scanning

```yaml
permissions:
  contents: read
  security-events: write   # only for the upload

jobs:
  compose-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: dev-profectus/compose-guard@634744bf0c02d0890bdc6f528e80c730ee76fc79
        with:
          sarif-file: compose-guard.sarif
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: ${{ !cancelled() && hashFiles('compose-guard.sarif') != '' }}
        with:
          sarif_file: compose-guard.sarif
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/dev-profectus/compose-guard
    rev: 634744bf0c02d0890bdc6f528e80c730ee76fc79
    hooks:
      - id: compose-guard
```

It checks the staged files named `compose*.yml` or `docker-compose*.yml` (or `.yaml`) and never changes them. It fails on `HIGH` and above; change that with `args: ["--fail-on", "medium"]`.

---

## Quick Start

### Python CLI
```bash
pip install -e .

# Scan a single file
compose-guard path/to/docker-compose.yml

# Scan a directory, ignore accepted risks, and export SARIF 2.1.0 for GitHub Code Scanning
compose-guard ./stacks --ignore CG002,CG009 --format sarif --fail-on high > results.sarif

# Self-contained HTML report (dark theme, no scripts, no external requests)
compose-guard ./stacks --format html --fail-on none > report.html

# Monorepos: one line per Compose file (score, grade, findings per severity)
compose-guard ./stacks --summary
# stacks/media/compose.yml: 75/100 B C=1 H=0 M=0 L=0
```

### GitHub Actions annotations
```bash
compose-guard docker-compose.yml --format github
```
One workflow command per finding, so it appears on the run and on the changed files of a pull request: `CRITICAL` and `HIGH` as `::error`, `MEDIUM` as `::warning`, `LOW` as `::notice`. Text from the scanned file is escaped and cannot add commands. Run it from the repository root, so that the file paths match. GitHub shows at most 10 annotations of each level per step; the exit code counts every finding.

### Adopting it on an existing repository
```bash
# Once, from the current state; commit the file
compose-guard ./stacks --write-baseline .compose-guard-baseline.json

# From then on, only findings that are not in it are reported and can fail the run
compose-guard ./stacks --baseline .compose-guard-baseline.json
```
A finding is recognised by its file (relative to the baseline), rule, service and detail, so renaming a file or service, or making a known problem worse, reports it again. `--min-score`, the score and every report format judge only the new findings. The file holds hashes, rule IDs, service and file names, no values from your configuration. A change to it can hide findings: review it like code, and write it again after upgrading compose-guard if old findings reappear.

### Fixing what can be fixed
```bash
# Show the diff; nothing is written (--fix-diff does the same and can never write)
compose-guard docker-compose.yml --fix

# Apply it
compose-guard docker-compose.yml --fix --write
```
Adds, only where the setting is missing:

| Rule | Added to the service |
| :--- | :--- |
| `CG020` | `cap_drop: [ALL]` (put first in a list you already have) |
| `CG004` | `security_opt: [no-new-privileges:true]` |
| `CG009` | `read_only: true` |
| `CG010` | `mem_limit: 512m` |
| `CG018` | `pids_limit: 256` |
| `CG021` | `cpus: 1.0` |

**Check that every service still starts.** A read-only root filesystem usually needs `tmpfs` or volumes for the paths the app writes to, some images need a capability back through `cap_add`, and the limits are starting values to tune.

The rest of the file stays as written, comments included, and a second run changes nothing. A value you set is never changed, even a weak one (`read_only: false`), and the fixer says what it skipped and why: flow-style or anchored services, `extends`, merged or shared lists, resource limits when `deploy.resources.limits` exists (Compose rejects both), included files (pass them as targets) and `jobs`. Rules you ignore are not fixed. Symbolic links are refused, and each file is replaced atomically. Context lines of the diff that may hold a secret show as `[hidden: may hold a secret]`, so read the diff and apply it with `--write` rather than `git apply`. `--fix` exits 0, or 2 on an error, and cannot be combined with `--format`, `--fail-on`, `--min-score` or a baseline.

### GitHub Actions Step Summary
```bash
compose-guard docker-compose.yml --format markdown >> "$GITHUB_STEP_SUMMARY"
```
The report has the score and grade, the findings per severity and one table row per finding, with service names escaped so they cannot break the table. The exit code follows `--fail-on` and `--min-score`, and the summary is written even when the step fails. It also works as the body of a PR comment.

For this Compose file:
```yaml
services:
  web:
    image: nginx:latest
    privileged: true
    ports:
      - "8080:80"
```
`compose-guard docker-compose.yml --format markdown` prints the report below and exits with `1`, because the CRITICAL finding is at or above the default `--fail-on high`:
```markdown
## compose-guard Security Report

### `docker-compose.yml` — Score **25/100** (Grade **F**)

**CRITICAL** 1 · **HIGH** 0 · **MEDIUM** 4 · **LOW** 6

| Rule ID | Severity | Service | Message |
| :--- | :--- | :--- | :--- |
| CG001 | CRITICAL | web | Container runs in privileged mode (CIS Docker Benchmark 5.4) |
| CG004 | MEDIUM | web | Missing no-new-privileges security option (CIS Docker Benchmark 5.25) |
| CG006 | MEDIUM | web | Port published on all network interfaces (CIS Docker Benchmark 5.13) |
| CG009 | MEDIUM | web | Container root filesystem is writable (CIS Docker Benchmark 5.12) |
| CG020 | MEDIUM | web | Default Linux capabilities not dropped (CIS Docker Benchmark 5.3) |
| CG008 | LOW | web | Image uses mutable ':latest' or untagged reference (CWE-1104) |
| CG010 | LOW | web | Missing container memory limit (CIS Docker Benchmark 5.10) |
| CG012 | LOW | web | Missing container healthcheck (CIS Docker Benchmark 5.26) |
| CG018 | LOW | web | Missing container PIDs limit (CIS Docker Benchmark 5.28) |
| CG021 | LOW | web | Missing container CPU limit (CIS Docker Benchmark 5.11) |
| CG023 | LOW | web | Unbounded container logging (CIS Docker Benchmark 5.x) |
```
A file with no findings keeps the score line and the per-severity counts and replaces the table with `No security issues detected.`

### Docker (Non-Root Image from GHCR)
```bash
docker run --rm -v "$(pwd):/scan:ro" ghcr.io/dev-profectus/compose-guard:latest /scan/docker-compose.yml
```

---

### Declarative Policy (`.compose-guard.yml`)
```yaml
ignore_services:
  caddy:
    - CG002
fail_on: high
min_score: 85
```

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
ruff check src/ tests/
bandit -r src/ -ll
```
