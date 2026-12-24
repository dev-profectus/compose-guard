"""Regression tests for the findings listed in SECURITY_AUDIT.md."""

from __future__ import annotations

from pathlib import Path

import pytest

from compose_guard.models import ScanReport
from compose_guard.rules import scan_compose_file

# Scores 100/100 on its own; each test adds the setting under test.
HARDENED = """    image: nginx:1.27.3
    read_only: true
    mem_limit: 128m
    pids_limit: 100
    cpus: "0.5"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck: {test: ["CMD", "true"]}
    logging: {options: {max-size: "10m"}}
"""


def _scan(tmp_path: Path, text: str, name: str = "docker-compose.yml") -> ScanReport:
    compose = tmp_path / name
    compose.write_text(text, encoding="utf-8")
    return scan_compose_file(compose)


def _service(extra: str = "", top: str = "", without: str = "") -> str:
    body = "".join(
        line
        for line in HARDENED.splitlines(keepends=True)
        if not without or not line.strip().startswith(f"{without}:")
    )
    body += "".join(f"    {line}\n" for line in extra.splitlines())
    return f"services:\n  app:\n{body}{top}"


def _rules(tmp_path: Path, extra: str = "", top: str = "", without: str = "") -> list[str]:
    return [f.rule_id for f in _scan(tmp_path, _service(extra, top, without)).findings]


def test_the_hardened_service_has_no_findings(tmp_path: Path) -> None:
    assert _rules(tmp_path) == []


# --- G1: "${VAR:-default}" is judged by its default ------------------------------------------


@pytest.mark.parametrize(
    ("setting", "rule"),
    [
        ("privileged: ${P:-true}", "CG001"),
        ("privileged: ${P-true}", "CG001"),
        ("privileged: ${P:+true}", "CG001"),
        ("privileged: ${P:-${Q:-true}}", "CG001"),
        ("network_mode: ${N:-host}", "CG002"),
        ("cap_add: ['${C:-SYS_ADMIN}']", "CG003"),
        ("volumes: ['${S:-/var/run/docker.sock}:/s']", "CG005"),
        ("ports: ['${PORT:-8080}:80']", "CG006"),
        ("ports: ['${BIND:-0.0.0.0}:8080:80']", "CG006"),
        ("pid: ${N:-host}", "CG011"),
        ("volumes: ['${S:-/}:/host']", "CG013"),
        ("volumes: [{type: bind, source: '${S:-/}', target: /host}]", "CG013"),
        ("user: '${U:-0}'", "CG015"),
        ("devices: ['${D:-/dev/sda}:/dev/x']", "CG017"),
    ],
)
def test_a_default_is_judged_like_the_value_itself(tmp_path: Path, setting: str, rule: str) -> None:
    assert rule in _rules(tmp_path, setting)


@pytest.mark.parametrize(
    "setting",
    [
        "privileged: ${P}",
        "privileged: ${P:-false}",
        "privileged: ${P:?set it}",
        "network_mode: ${N:-bridge}",
        "user: '${U:-10001}'",
        "volumes: ['${DATA}:/data']",
        "volumes: ['${DATA:-./data}:/data']",
        "ports: ['${BIND:-127.0.0.1}:8080:80']",
        # "$$" is an escaped dollar: this is a literal, not a variable with a default.
        "command: 'echo $${P:-true}'",
        # Always set, so its default is never used.
        "volumes: ['${HOME:-/etc}/data:/data']",
    ],
)
def test_harmless_or_unknown_values_stay_clean(tmp_path: Path, setting: str) -> None:
    assert _rules(tmp_path, setting) == []


def test_a_default_image_tag_is_judged(tmp_path: Path) -> None:
    assert _rules(tmp_path, "image: nginx:${TAG:-latest}", without="image") == ["CG008"]


def test_hardening_set_through_a_default_counts(tmp_path: Path) -> None:
    assert _rules(tmp_path, "mem_limit: ${MEM:-128m}", without="mem_limit") == []


def test_a_service_named_like_a_skipped_key_is_still_resolved(tmp_path: Path) -> None:
    text = _service("privileged: ${P:-true}").replace("  app:", "  environment:")
    assert "CG001" in [f.rule_id for f in _scan(tmp_path, text).findings]


# --- G2: every container the file starts is analysed ----------------------------------------


def test_a_job_goes_through_every_rule(tmp_path: Path) -> None:
    text = _service('privileged: true\nvolumes: ["/:/host"]\nnetwork_mode: host')
    report = _scan(tmp_path, text.replace("services:", "jobs:", 1))
    assert report.services_scanned == 1
    assert {"CG001", "CG002", "CG013"} <= {f.rule_id for f in report.findings}
    assert {f.service for f in report.findings} == {"jobs.app"}


def test_a_job_and_a_service_with_the_same_name_are_told_apart(tmp_path: Path) -> None:
    text = _service("privileged: true") + _service("pid: host").replace("services:", "jobs:", 1)
    findings = _scan(tmp_path, text).findings
    assert [(f.service, f.rule_id) for f in findings] == [("app", "CG001"), ("jobs.app", "CG011")]


@pytest.mark.parametrize(
    ("step", "rule"),
    [
        ('volumes: ["/:/host"]', "CG013"),
        ("cap_add: [SYS_ADMIN]", "CG003"),
        ("cap_add: ['${C:-SYS_ADMIN}']", "CG003"),
        ("network_mode: host", "CG002"),
        ("environment: {DB_PASSWORD: SuperS3cret}", "CG007"),
        ("image: alpine", "CG008"),
        ("read_only: false", "CG009"),
        ("use_api_socket: true", "CG031"),
    ],
)
def test_a_pre_start_step_goes_through_every_rule(tmp_path: Path, step: str, rule: str) -> None:
    extra = f"pre_start:\n  - command: /setup.sh\n    {step}"
    findings = [f for f in _scan(tmp_path, _service(extra)).findings if f.rule_id == rule]
    assert len(findings) == 1
    assert findings[0].service == "app"
    assert findings[0].detail.startswith("In 'pre_start' step 1: ")


def test_a_step_does_not_repeat_what_the_service_already_reports(tmp_path: Path) -> None:
    extra = "pid: host\npre_start: [{command: /a}, {command: /b, privileged: true}]"
    assert _rules(tmp_path, extra) == ["CG011", "CG033"]


def test_an_ignored_rule_is_ignored_in_the_steps_too(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    extra = "pre_start: [{command: /a, network_mode: host}]"
    compose.write_text(_service(extra), encoding="utf-8")
    assert scan_compose_file(compose, ignore_services={"app": {"CG002"}}).findings == []


@pytest.mark.parametrize("value", ["[1, 2]", "text", "{app: 1}", "{app: }", ""])
def test_odd_jobs_and_steps_do_not_crash(tmp_path: Path, value: str) -> None:
    assert _rules(tmp_path, f"pre_start: {value}") == []


# --- G3: host paths declared outside the service --------------------------------------------


def _volume(device: str, options: str = "bind") -> str:
    opts = f"{{type: none, o: '{options}', device: '{device}'}}"
    return f"volumes:\n  data:\n    driver_opts: {opts}\n"


@pytest.mark.parametrize("mount", ["data:/host", "{type: volume, source: data, target: /host}"])
@pytest.mark.parametrize(
    ("device", "rule"),
    [
        ("/", "CG013"),
        ("${ROOT:-/}", "CG013"),
        ("/var/run", "CG005"),
        ("/root/.ssh", "CG024"),
        ("/var/lib/docker", "CG030"),
    ],
)
def test_a_named_volume_over_a_host_path_is_a_bind_mount(
    tmp_path: Path, mount: str, device: str, rule: str
) -> None:
    assert rule in _rules(tmp_path, f"volumes:\n  - {mount}", _volume(device))


def test_a_volume_subpath_is_added_to_the_host_path(tmp_path: Path) -> None:
    mount = "{type: volume, source: data, target: /x, volume: {subpath: var/lib/docker}}"
    assert "CG030" in _rules(tmp_path, f"volumes: [{mount}]", _volume("/"))


@pytest.mark.parametrize(
    ("mount", "options"),
    [
        ("data:/host:ro", "bind"),
        ("data:/host", "bind,ro"),
        ("{type: volume, source: data, target: /host, read_only: true}", "bind"),
    ],
)
def test_a_read_only_named_volume_is_not_writable(tmp_path: Path, mount: str, options: str) -> None:
    rules = _rules(tmp_path, f"volumes: [{mount}]", _volume("/", options))
    assert rules == ["CG024"]  # still readable: "/" holds every credential


@pytest.mark.parametrize("kind", ["configs", "secrets"])
@pytest.mark.parametrize("entry", ["key", "{source: key, target: /x}"])
@pytest.mark.parametrize(
    ("file", "rule"),
    [
        ("/var/run/docker.sock", "CG005"),
        ("${S:-/var/run/docker.sock}", "CG005"),
        ("/etc/shadow", "CG024"),
        ("/var/lib/docker/volumes/db/_data/key", "CG030"),
    ],
)
def test_a_config_or_secret_from_a_host_path_is_a_read_only_mount(
    tmp_path: Path, kind: str, entry: str, file: str, rule: str
) -> None:
    top = f"{kind}:\n  key:\n    file: {file}\n"
    assert _rules(tmp_path, f"{kind}: [{entry}]", top) == [rule]


@pytest.mark.parametrize(
    ("extra", "top"),
    [
        ("volumes: ['data:/data']", "volumes: {data: }\n"),
        ("volumes: ['data:/data']", "volumes: {data: {external: true}}\n"),
        ("volumes: ['data:/data']", _volume("/srv/data")),
        # A path on the NFS server, not on this host.
        (
            "volumes: ['data:/data']",
            "volumes: {data: {driver_opts: {type: nfs, o: 'addr=192.0.2.1', device: ':/etc'}}}\n",
        ),
        ("secrets: [key]", "secrets: {key: {file: ./secrets/key.txt}}\n"),
        ("secrets: [key]", "secrets: {key: {environment: DB_KEY}}\n"),
        ("configs: [key]", "configs: {key: {content: 'listen 80'}}\n"),
        # Declared but used by no container.
        ("", "secrets: {key: {file: /etc/shadow}}\n"),
        # Odd shapes are ignored, not a crash.
        (
            "volumes: ['data:/d', 7, null]\nconfigs: 3\nsecrets: [null, {source: [1]}]",
            "volumes: 3\n",
        ),
        ("volumes: ['data:/data']", "volumes: {data: {driver_opts: {o: 3, device: [1]}}}\n"),
    ],
)
def test_ordinary_volumes_configs_and_secrets_stay_clean(
    tmp_path: Path, extra: str, top: str
) -> None:
    assert _rules(tmp_path, extra, top) == []


# --- G4: the same value written another way -------------------------------------------------


@pytest.mark.parametrize(
    ("setting", "rule"),
    [
        ('user: "00"', "CG015"),
        ('user: "+0:0"', "CG015"),
        ('group_add: ["00"]', "CG022"),
        ('volumes: ["//proc:/x"]', "CG013"),
        ('volumes: ["/proc/.:/x"]', "CG013"),
        ('volumes: ["/srv/../etc:/x"]', "CG013"),
        ('volumes: ["/proc/1/root:/x"]', "CG013"),
        ('volumes: ["/proc/self/root/etc:/x"]', "CG013"),
        ("volumes: [{type: bind, source: //etc, target: /x}]", "CG013"),
        ('volumes: ["/proc/1/root/etc:/x:ro"]', "CG024"),
        ('volumes: ["/proc/1/root/var/lib:/x:ro"]', "CG030"),
        ('volumes: ["/var/run/docker.sock/.:/x"]', "CG005"),
        ('volumes: ["/run/user/1000:/x"]', "CG005"),
        ('volumes: ["/var/run/user/1000/podman:/x"]', "CG005"),
        # Compose applies the last of "ro" and "rw", and ignores an option it does not know.
        ('volumes: ["/etc:/x:ro,rw"]', "CG013"),
        ('volumes: ["/etc:/x:RO"]', "CG013"),
        ('volumes: [{type: bind, source: /etc, target: /x, read_only: "false"}]', "CG013"),
        ('devices: ["/dev:/dev"]', "CG017"),
        ('devices: ["/dev//sda"]', "CG017"),
        ('devices: ["/dev/./sda"]', "CG017"),
        ('devices: ["/dev/mmcblk0:/dev/x"]', "CG017"),
        ('devices: ["/dev/xvda"]', "CG017"),
        ('devices: ["/dev/dm-0"]', "CG017"),
        ('devices: ["/dev/mapper/vg-root"]', "CG017"),
        ('devices: ["/dev/md0"]', "CG017"),
        ('devices: ["/dev/block/8:0"]', "CG017"),
        ('devices: ["/dev/port"]', "CG017"),
        ('ports: ["[::0]:80:80"]', "CG006"),
        ('ports: ["[0:0:0:0:0:0:0:0]:80:80"]', "CG006"),
        ('ports: ["[::ffff:0.0.0.0]:80:80"]', "CG006"),
        ('ports: [":::80:80"]', "CG006"),
        ('ports: ["${PORT:?set it}:80"]', "CG006"),
        ('ports: [{target: 80, published: 80, host_ip: "::0"}]', "CG006"),
        ("environment: {MYSQL_PWD: SuperS3cret}", "CG007"),
        ("environment: {DATABASE_URL: 'postgres://app:SuperS3cret@db/app'}", "CG007"),
        ("environment: ['REDIS_URL=redis://:SuperS3cret@cache:6379']", "CG007"),
        ("environment: {DATABASE_URL: 'postgres://app:${PW:-SuperS3cret}@db/app'}", "CG007"),
        ('oom_kill_disable: "yes"', "CG027"),
    ],
)
def test_an_equivalent_spelling_is_judged_the_same(tmp_path: Path, setting: str, rule: str) -> None:
    assert rule in _rules(tmp_path, setting)


@pytest.mark.parametrize(
    ("setting", "replaces", "rule"),
    [
        ('read_only: "false"', "read_only", "CG009"),
        ('mem_limit: "0"', "mem_limit", "CG010"),
        ("mem_limit: 0b", "mem_limit", "CG010"),
        ("mem_limit: -1", "mem_limit", "CG010"),
        ("deploy: {resources: {limits: {memory: 0M}}}", "mem_limit", "CG010"),
        ('healthcheck: {test: ["NONE"]}', "healthcheck", "CG012"),
        ("healthcheck: {test: NONE}", "healthcheck", "CG012"),
        ('healthcheck: {test: ["CMD", "true"], disable: "true"}', "healthcheck", "CG012"),
    ],
)
def test_a_protection_switched_off_by_its_value_is_missing(
    tmp_path: Path, setting: str, replaces: str, rule: str
) -> None:
    assert _rules(tmp_path, setting, without=replaces) == [rule]


@pytest.mark.parametrize(
    ("setting", "replaces"),
    [
        ('read_only: "true"', "read_only"),
        ("mem_limit: ${MEM_LIMIT}", "mem_limit"),
        ("deploy: {resources: {limits: {memory: 256M}}}", "mem_limit"),
        ("healthcheck: {interval: 10s}", "healthcheck"),
        ('user: "1000:0"', ""),
        ('volumes: ["/run/user/1000/pulse:/x"]', ""),
        ('volumes: ["/proc/uptime:/x:ro"]', ""),
        ('volumes: ["/etc/localtime:/etc/localtime:ro"]', ""),
        ('devices: ["/dev/dri:/dev/dri", "/dev/ttyUSB0", "vendor.com/gpu=all"]', ""),
        ('ports: ["[::1]:80:80", "::1:81:81", "127.0.0.1:82:82"]', ""),
        ('ports: ["${BIND:?set it}:80:80"]', ""),
        ("environment: {PWD: /srv, OLDPWD: /srv}", ""),
        ("environment: {DATABASE_URL: 'postgres://app:${DB_PW}@db/app'}", ""),
        ("environment: {DATABASE_URL: 'postgres://${U:?u}:${P:?p}@db/app'}", ""),
        ("environment: {DATABASE_URL: 'postgres://db/app', SITE: 'http://a:80/@me'}", ""),
    ],
)
def test_a_safe_spelling_stays_clean(tmp_path: Path, setting: str, replaces: str) -> None:
    assert _rules(tmp_path, setting, without=replaces) == []
