# Changelog

## [Unreleased]

## [1.10.0] - 2026-12-29
### Added
- GitHub Action: inputs `path`, `baseline`, `sarif-file` and `version`, and outputs `score` and `sarif-file`. It runs the published image without network or capabilities.

### Changed
- The action's default `format` is `github` (annotations), no longer `markdown`; the job summary is written whatever the format. `target` still works, as the old name of `path`.
- The action checks its inputs: a value it does not know, or a path outside the workspace, fails the step with exit 2.
- The pre-commit hook checks the files named `compose*` or `docker-compose*`, with that case. A file such as `stack.compose.yml` is no longer picked up: set `files:` to keep it.

## [1.9.1] - 2026-12-29
### Security
Findings of the 2026-12-29 review in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
- **G9:** the diff of `--fix` could show environment values that come from a `<<:` merge or end with a colon. They are hidden like the others.
- **G10:** an `include` of the project folder itself (`.`) ended in a traceback; it is reported by CG034.
- **G11:** CG037 also reports `network_mode: default`, the other name of the same `docker0` network. **A file that passed before may now fail.**

## [1.9.0] - 2026-12-27
### Added
- `--fix` shows a unified diff that adds the missing hardening settings: `cap_drop: [ALL]` (CG020), `no-new-privileges:true` (CG004), `read_only: true` (CG009), `mem_limit` (CG010), `pids_limit` (CG018) and `cpus` (CG021). Nothing is written without `--write`; `--fix-diff` never writes. Lines are inserted into the file as written, existing values are never changed, symbolic links are refused, and context lines of the diff that may hold a secret are hidden.

## [1.8.0] - 2026-12-27
### Added
- Local `include` files are followed inside the project folder: their services go through every rule, and volumes, configs and secrets are shared between files. `CG034` now means an include that was not followed (outside the project, link, missing, too large, merged list, cycle, limits) or an `extends` of another file. **A file that passed before may now fail.**
- **CG036** (`LOW`, CIS Docker 5.7): a host port below 1024 published, other than 80 and 443.
- **CG037** (`LOW`, CIS Docker 5.29): `network_mode: bridge`, the default network. `--list-rules` now lists 37.
### Security
- No output format or error message carries the runner's legacy `##[command]` form, which it reads anywhere in a log line: a service or folder name could run `add-mask` or `stop-commands` in a workflow.
- `--write-baseline` refuses a symbolic link, which could make it overwrite any file; a baseline too large to be read back, a number too long to parse and a pipe or folder given as `--baseline` end in a clean error.

## [1.7.0] - 2026-12-26
### Added
- `--format github`: one GitHub Actions annotation per finding, with text from the scanned file escaped.
- `--baseline <file>` and `--write-baseline <file>`: report and fail only on findings that are new.
- **CG035** (`HIGH`, CWE-250): an image build with access to the host (`build.privileged`, `build.network: host`, `security.insecure` or `network.host` entitlements). `--list-rules` now lists 35. **A file that passed before may now fail.**

## [1.6.1] - 2026-12-24
### Security
Findings of the audit in [SECURITY_AUDIT.md](SECURITY_AUDIT.md). **A file that passed with 1.6.0 may now fail:** the rules see settings they used to miss.
- **G1:** `${VAR:-default}` is judged by its default in every rule, not only in CG007.
- **G2:** `jobs` and the steps of `pre_start` go through every rule.
- **G3:** host paths behind a named volume (`driver_opts`), a config or a secret count as bind mounts.
- **G4:** paths, user IDs, addresses, booleans and mount modes are normalised before they are compared. CG017 knows more disk devices and the whole `/dev`, CG007 finds passwords inside URLs, and CG010 and CG012 no longer accept a limit of zero or a disabled healthcheck.
- **G6:** the GitHub Action passes its inputs through the environment instead of pasting them into the script.
- **G7:** service names can no longer forge lines of the text report or of the error messages.
- **G8:** impossible dates, huge numbers and very deep nesting end in a clean error (exit code 2). Requires PyYAML 6.0.4.

### Added
- **CG034** (`MEDIUM`, CWE-829): configuration from a file that was not scanned (`include`, or `extends` with another `file`). `--list-rules` now lists 34.

### Fixed
- **CG009** reported `read_only: "true"`, written as a string, as a writable filesystem.

## [1.6.0] - 2026-12-24
### Added
- **CG028** (`MEDIUM`, CIS Docker 5.24): `cgroup_parent` set, which takes the container out of Docker's own cgroup.
- **CG029** (`MEDIUM`, CIS Docker 5.6): container port 22 (or a range holding it, TCP only) in `ports` or `expose`.
- **CG030** (`HIGH`, CIS Docker 5.5): bind mounts of the engine's data (`/var/lib/docker`, `containerd`, `kubelet`, `containers`), of the kernel modules (`/lib/modules`, `/usr/lib/modules`) or of the directories that hold them, even `:ro`.
- **CG031** (`CRITICAL`, CIS Docker 5.31): `use_api_socket: true`, which hands the engine API socket and registry credentials to the container.
- **CG032** (`HIGH`, CIS Docker 5.17): `device_cgroup_rules` that open every device, any disk or host memory.
- **CG033** (`HIGH`, CIS Docker 5.4): a lifecycle hook (`post_start`, `pre_start`, `pre_stop`) with `privileged: true`.
- Tests in `tests/test_rules_v160.py` and `tests/test_rules_v170.py`; `--list-rules` now lists 33.

### Fixed
- **CG017** ignored `devices` written in the long syntax (`source`/`target`).
- **CG001** ignored `privileged` written as a string (`"true"`), which Compose accepts.

## [1.5.0] - 2026-12-18
### Added
- **CG026** (`MEDIUM`, CIS Docker 5.19): bind mounts with `shared` or `rshared` propagation, in the short syntax or in `bind.propagation`.
- **CG027** (`MEDIUM`, CWE-400): `oom_kill_disable: true`; the finding says when no memory limit is set either.
- **Tests:** parser robustness (alias bombs, duplicate keys, encodings, empty and malformed YAML, unexpected field types) and positive/negative cases for CG026, CG027 and the CG005 directory mounts.
### Changed
- **`--format markdown`:** adds findings per severity, and the table columns are now `Rule ID`, `Severity`, `Service` and `Message` (the reference moved into the message).
### Fixed
- **YAML alias bombs** (anchors that double at every level) and self-referencing aliases made the scan hang; documents that expand past 200 000 nodes now fail with exit code 2.
- **Duplicate keys** (`privileged: true` then `privileged: false`) were silently resolved to the last value; they are now a parse error, as in Docker Compose. Keys from a `<<` merge can still be overridden.
- **UTF-16/UTF-32 files with a BOM** (Windows PowerShell 5.1 `>` output) failed to parse; they are now read. Other non-UTF-8 files report the failing byte.
- **CG005** missed the runtime socket when its host directory was mounted (`/var/run:/var/run:ro`, `/run`, `/run/containerd`…); those mounts are now `CRITICAL` too.
- Service names from the scanned file can no longer break the Markdown table, inject HTML or mention accounts in PR comments.

## [1.4.0] - 2026-12-14
### Added
- **`--summary`** (or `--format summary`): one line per scanned file with score, grade and `C`/`H`/`M`/`L` counts. Exit codes, `--fail-on` and `--min-score` behave as with the other formats.
- **CG024** (`CRITICAL`, CWE-200): bind mounts that expose host credentials, read-only included (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`/`config.json`, `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`), and mounts of `/`, `/etc`, `/root`, `/home` or a whole user home. A writable `/`, `/etc` or `/root` now raises both `CG013` and `CG024`.
- **CG025** (`LOW`, CIS Docker 5.12): `tmpfs` mounts that do not declare both `noexec` and `nosuid`.
- **`--format html`:** self-contained report with score, severity counts, findings per service and recommendations. All values are HTML-escaped and a restrictive Content-Security-Policy is set.
- **Tests:** cases for CG024, CG025, the HTML report and the summary output.
### Changed
- Version bumped to 1.4.0 (`pyproject.toml`, `__version__`, Action image `ghcr.io/dev-profectus/compose-guard:1.4.0`).

## [1.3.0] - 2026-12-13
### Added
- **CG021** (`LOW`, CIS Docker 5.11): services without a CPU cap (`cpus`, `deploy.resources.limits.cpus` or `cpu_quota`). `0`, reservations and `cpu_shares` do not count.
- **CG022** (`HIGH`, CWE-250): `group_add` with a privileged host group (`root`, `0`, `docker`, `wheel`, `sudo`, `disk`, `shadow`, `adm`).
- **CG023** (`LOW`, CIS Docker 5.x): container logs without `logging.options.max-size`. Driver `none` and drivers that ship logs elsewhere (`syslog`, `journald`, `gelf`, `fluentd`, `awslogs`, `splunk`, `etwlogs`, `gcplogs`) are exempt, since Docker rejects `max-size` for them.
- **Tests:** 61 new cases covering positive/negative matches, Compose v2/v3 and unversioned files, SARIF 2.1.0 export and `--list-rules`.
### Changed
- Hardened services now need a CPU limit and log rotation to score 100; existing compose files may report new `LOW` findings (suppress with `--ignore` or `.compose-guard.yml` if accepted).
- Version bumped to 1.3.0 (`pyproject.toml`, `__version__`, Action image `ghcr.io/dev-profectus/compose-guard:1.3.0`).

## [1.2.0] - 2026-12-12
### Added
- **CG018** (`LOW`, CIS Docker 5.28): flags services without a PIDs limit (`pids_limit` or `deploy.resources.limits.pids`), preventing fork bombs from exhausting the host process table. `0`, `-1`, booleans and reservations do not count as a limit; `${VAR}` interpolation is treated as externalized.
- **CG019** (`HIGH`, CIS Docker 5.2): flags dangerous kernel `sysctls` (`kernel.*`, `fs.*`, `vm.*`, `net.core.*`, `net.ipv4.ip_forward` and per-interface IPv4/IPv6 `forwarding`) in list (`key=value`) and map syntax, case-insensitive and including the slash-separated form (`net/ipv4/ip_forward`).
- **CG020** (`MEDIUM`, CIS Docker 5.3): flags services that do not set `cap_drop: [ALL]` (case-insensitive, `CAP_` prefix and scalar form accepted).
- **Tests:** 57 new cases for CG018-CG020 covering positive/negative matches, list/map syntax, SARIF 2.1.0 export (`security-severity`, `level`, tags) and `--list-rules` (text and JSON).
### Changed
- Hardened services now need `pids_limit` and `cap_drop: [ALL]` to score 100; existing compose files may report new `LOW`/`MEDIUM` findings (suppress with `--ignore` or `.compose-guard.yml` if accepted).
- Pre-commit hook description updated to CG001-CG020.
- Version bumped to 1.2.0 (`pyproject.toml`, `__version__`, Action image `ghcr.io/dev-profectus/compose-guard:1.2.0`).

## [1.1.1] - 2026-12-07
- Fixed **CG004** false positive on the bare `security_opt: [no-new-privileges]` flag (equivalent to `:true` in Docker).
- **CG014** now also flags SELinux `label=disable` / `label:disable` and `systempaths=unconfined` (unmasks `/proc` and `/sys` paths).
- **CG003** now also flags `DAC_READ_SEARCH`, `SYS_BOOT`, `BPF` and `PERFMON`.
- **CG006** now flags container-only ports (`"8080"`) and long syntax without `published`, which Docker publishes on a random host port on all interfaces.
- **Tests:** added edge-case coverage for alternative runtime sockets (rootless Podman, CRI-O, Docker Desktop `.sock.raw`, Windows named pipe), IPv6/wildcard port bindings, YAML merge keys, unsafe Python tags and YAML 1.2 number handling (44 new cases).

## v1.1.0 (2026-12-04)
### Security / detection fixes
- **CG005** now flags any container runtime socket mount (`docker.sock`, `containerd.sock`, `podman.sock`, `crio.sock`, Docker Desktop `docker.sock.raw`, `docker_engine` named pipe), **including `:ro`** — read-only mounts still allow full API access. Remediation updated (remove or use a filtering socket proxy).
- **CG007** evaluates the literal default/alternative in `${VAR:-value}`, `${VAR-value}` and `${VAR:+value}`; only `$VAR`, `${VAR}` and `${VAR:?err}` are treated as externalized.
- YAML is parsed with a Compose-compatible `SafeLoader` that disables YAML 1.1 sexagesimal numbers (`ports: [22:22]` was read as `1342`, hiding CG006).
### Fixes
- CLI accepts multiple targets (`nargs="*"`), fixing the pre-commit hook when more than one file changes; duplicate files are scanned once. Hook description updated to CG001-CG017 and `.compose-guard.yml` excluded.
- SARIF: `security-severity` is now numeric (`9.5`/`8.0`/`5.5`/`3.0`) and `artifactLocation.uri` is relative to the workspace (`uriBaseId: %SRCROOT%`).
- Non-UTF-8 files and excessively nested YAML return exit code 2 instead of a traceback (rc=1).
- `.compose-guard.yml` is validated (`fail_on` enum, `min_score` integer 0-100, list/mapping types); invalid or malformed config returns exit code 2 (`ConfigError`).
- Version bumped to 1.1.0 (`pyproject.toml`, `__version__`, Action image `ghcr.io/dev-profectus/compose-guard:1.1.0`).
### Previously unreleased
- Added **CG016** rule flagging shared host uts, cgroup, and userns_mode namespaces (CIS Docker 5.16).
- Added **CG017** rule flagging dangerous host device passthrough (CIS Docker 5.17).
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
