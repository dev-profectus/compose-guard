# Security audit, 2026-12-24

Internal red-team review of the parser, the rules, the report formats, the command line and the GitHub Action, starting from
version 1.6.0. It looked for settings that reach the host without a finding, for reports that a scanned file can forge, for ways to
stop a scan, and for injection in the action.

**Versions up to and including 1.6.0 are affected by the findings below.** All of them are fixed in 1.6.1, each
with a test that fails without the fix (`tests/test_security_audit.py`).

In G1 to G5 the scanned file scored 100/100 with the dangerous setting in place.

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| G1 | P1 | A default value hid any setting from the rules | Variables are judged by their default |
| G2 | P1 | Some containers were not analysed at all | `jobs` and `pre_start` steps go through every rule |
| G3 | P1 | Host paths declared outside the service were not seen | They count as the bind mounts they are |
| G4 | P2 | The same value in another spelling was not recognised | Values are normalised before they are compared |
| G5 | P2 | Settings from another file were skipped in silence | New rule CG034 |
| G6 | P2 | Action inputs were pasted into a shell script | They go through the environment |
| G7 | P3 | A service name could forge lines of the text report | Unprintable characters are removed |
| G8 | P3 | A hostile file stopped the scan with a crash, or took very long | Clean error, bounded depth and size |

A second review on 2026-12-29 covered what 1.8.0 and 1.9.0 added: `--fix`, `--write`, `include` and the rules CG036 and CG037. **Version 1.9.0
is affected by G9 to G11**, and 1.8.0 by G10 and G11. All of them are fixed in 1.9.1, each with a
test that fails without the fix.

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| G9 | P2 | The diff of `--fix` could print environment values | Every way of writing them is hidden |
| G10 | P3 | Including the project folder itself crashed the scan | Reported by CG034 |
| G11 | P3 | `network_mode: default` was not recognised as `docker0` | CG037 reports it too |

## Findings

### G1 · P1 · A default value hid any setting from the rules
- **Where:** `src/compose_guard/parser.py`.
- **Effect:** Compose uses the default of `${VAR:-default}` on every machine that does not set the variable. Only the secret rule
  (CG007) knew that; the other rules compared the raw text and found nothing.
- **Fix:** every setting is judged by the default written in the file. A variable without one is still treated as externalised.

### G2 · P1 · Some containers were not analysed at all
- **Where:** `src/compose_guard/parser.py`, `src/compose_guard/rules/__init__.py`.
- **Effect:** the scan only read `services`. Current Compose versions also start containers from a top-level `jobs` and from the
  steps of `pre_start`, which accept the same settings as a service.
- **Fix:** both go through every rule. A step reports only what its service does not already report.

### G3 · P1 · Host paths declared outside the service were not seen
- **Where:** `src/compose_guard/host_mounts.py` (new).
- **Effect:** a named volume can be a bind mount through its driver options, and a config or secret can come from any file of the host,
  including the engine socket. The mount rules only saw the name.
- **Fix:** each one is rewritten as the bind mount Compose makes of it, and the existing rules judge it.

### G4 · P2 · The same value in another spelling was not recognised
- **Where:** `src/compose_guard/rules/`, `src/compose_guard/short_syntax.py` (new).
- **Effect:** the rules missed equivalent spellings of host paths, user and group IDs, wildcard addresses, booleans and mount modes. A
  limit of zero counted as a limit and a disabled healthcheck as a healthcheck. Several disk devices, the whole of `/dev`, the runtime
  directory of a rootless engine and passwords inside URLs were not on the lists. `read_only: "true"` was reported although it is safe.
- **Fix:** values are normalised the way Compose and the engine read them, and the lists are complete.

### G5 · P2 · Settings from another file were skipped in silence
- **Where:** `src/compose_guard/rules/sources.py` (new).
- **Effect:** a file made only of `include`, or a service that extends one from another file, scored 100/100 without a word about what
  was left out.
- **Fix:** CG034 (`MEDIUM`) names those files. It stays quiet when they are scanned in the same run.

### G6 · P2 · Action inputs were pasted into a shell script
- **Where:** `action.yml`.
- **Effect:** a workflow that passed text written by somebody else, such as a branch name, let that text run commands with the
  permissions of the job. Workflows with fixed inputs were not affected.
- **Fix:** the inputs reach the script as environment variables. A test refuses expressions inside the script.

### G7 · P3 · A service name could forge lines of the text report
- **Where:** `src/compose_guard/cli.py`.
- **Effect:** a name with line breaks could write workflow commands or terminal codes in the CI log. The exit code was not affected.
- **Fix:** the text report and the error messages keep each value on its line, as the other formats already did.

### G8 · P3 · A hostile file stopped the scan with a crash, or took very long
- **Where:** `src/compose_guard/parser.py`, `src/compose_guard/config.py`, `src/compose_guard/short_syntax.py`, `pyproject.toml`.
- **Effect:** an impossible date, a huge number or very deep nesting ended in a Python traceback. Repeated merge keys (with PyYAML
  older than 6.0.4) and very long values took time out of proportion to the size of the file.
- **Fix:** all of them end in a clean error with exit code 2, long values are split in linear time, and PyYAML 6.0.4 is required.

### G9 · P2 · The diff of `--fix` could print environment values
- **Where:** `src/compose_guard/fix.py`.
- **Effect:** context lines of the diff that belong to an `environment` are hidden, because the diff ends up in terminals and CI logs. Values
  merged from another part of the file (`<<: *name`) and values that end with a colon were shown. Names that look like a secret were
  hidden in the first case, not in the second.
- **Fix:** the lines are found through merges and anchors, and only a line that is just a key is always shown.

### G10 · P3 · Including the project folder itself crashed the scan
- **Where:** `src/compose_guard/includes.py`.
- **Effect:** `include: ["."]` or `["sub/.."]` ended in a Python traceback, without a report for any file of the run.
- **Fix:** it is an include that cannot be followed, reported by CG034 like the others.

### G11 · P3 · `network_mode: default` was not recognised as `docker0`
- **Where:** `src/compose_guard/rules/exposure.py`.
- **Effect:** for the engine `default` is the shared bridge network, so writing that instead of `bridge` avoided CG037.
- **Fix:** both names count.

## Checked, without findings

- `--write`: links, junctions that leave the folder, files changed meanwhile and failed writes leave the file as it was. A second run
  changes nothing, comments and anchors survive, and a patch that would change any other setting is refused.
- `include`: paths outside the project, network paths, links, cycles and limits on depth, number and size.
- Loading a file runs no code: the loader is a subclass of PyYAML's `SafeLoader`. Alias bombs and duplicate keys were already refused.
- The HTML, Markdown and SARIF reports escape the values that come from the scanned file.

## Known limits

- A variable without a default cannot be judged. `docker compose config` prints the final values, and its output can be scanned.
- CG034 names the other file but does not follow it (since 1.8.0, local `include` files are followed; `extends` is not).
- A named volume over a disk device (`type: ext4`) is not reported: it is also how a data disk is normally mounted.
- Scanning a pull request uses the policy file of that same pull request. In CI, use `--config` with a file the author cannot change.
