# compose-guard

> Lightweight Python CLI static security analyzer and hardening linter for `docker-compose.yml` files — mapped to CIS Docker Benchmark & CWE rules with a 0–100 security score and CI severity gates.

[![CI & Security](https://github.com/dev-profectus/compose-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/compose-guard/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)

---

## Security Rules (`CG001–CG008`)

| Rule | Severity | Check | Reference |
| :--- | :--- | :--- | :--- |
| **`CG001`** | `CRITICAL` | Container runs with `privileged: true` | CIS Docker 5.4 |
| **`CG002`** | `HIGH` | Container shares host network (`network_mode: host`) | CIS Docker 5.9 |
| **`CG003`** | `HIGH` | Dangerous Linux capabilities added (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, etc.) | CIS Docker 5.3 |
| **`CG004`** | `MEDIUM` | Missing `security_opt: [no-new-privileges:true]` | CIS Docker 5.25 |
| **`CG005`** | `CRITICAL` | `/var/run/docker.sock` mounted read-write instead of `:ro` | CIS Docker 5.31 |
| **`CG006`** | `MEDIUM` | Ports published on all interfaces (`0.0.0.0`) instead of `127.0.0.1` | CIS Docker 5.13 |
| **`CG007`** | `HIGH` | Potential hardcoded secret literal in `environment` | CWE-798 |
| **`CG008`** | `LOW` | Mutable `:latest` or untagged image reference | CWE-1104 |

---

## Quick Start

```bash
pip install -e .

# Scan a single file
compose-guard path/to/docker-compose.yml

# Scan a directory recursively with JSON output and CI gate
compose-guard ./stacks --format json --fail-on high
```

### Example Output

```text
=== docker-compose.yml ===
Services: 1 | Score: 60/100 (Grade C) | Findings: 2
  [CRITICAL] CG005 (portainer): Docker socket mounted read-write
             Detail: Mounting /var/run/docker.sock writable grants root-equivalent host control.
             Fix:    Mount the socket read-only (':ro') or use a restricted socket proxy. [CIS Docker Benchmark 5.31]
  [HIGH    ] CG002 (agent): Container shares host network namespace
             Detail: 'network_mode: host' exposes host interfaces and bypasses bridge isolation.
             Fix:    Use an isolated bridge network and bind specific ports to 127.0.0.1. [CIS Docker Benchmark 5.9]
```

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
ruff check src/ tests/
bandit -r src/ -ll
```