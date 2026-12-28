from __future__ import annotations

from pathlib import Path

import pytest

from compose_audit import Finding, LoadError, Severity, audit, load, load_file

FIXTURES = Path(__file__).parent / "fixtures"


def ids(findings: list[Finding], service: str | None = None) -> list[str]:
    return [f.rule.id for f in findings if service is None or f.service == service]


def run(text: str, ignore: tuple[str, ...] = ()) -> list[Finding]:
    return audit(load(text, "compose.yaml"), ignore)


def only(text: str, rule: str) -> list[Finding]:
    return [f for f in run(text) if f.rule.id == rule]


def test_hardened_fixture_is_clean() -> None:
    assert audit(load_file(FIXTURES / "hardened.yaml")) == []


def test_insecure_fixture() -> None:
    findings = audit(load_file(FIXTURES / "insecure.yaml"))
    assert sorted(set(ids(findings, "web"))) == [
        "CA001",
        "CA002",
        "CA005",
        "CA008",
        "CA009",
        "CA010",
        "CA011",
    ]
    assert sorted(set(ids(findings, "db"))) == [
        "CA005",
        "CA006",
        "CA007",
        "CA008",
        "CA010",
        "CA011",
    ]
    assert sorted(set(ids(findings, "cache"))) == [
        "CA003",
        "CA004",
        "CA006",
        "CA008",
        "CA009",
        "CA010",
        "CA011",
        "CA014",
    ]
    assert sorted(set(ids(findings, "agent"))) == [
        "CA003",
        "CA007",
        "CA008",
        "CA009",
        "CA010",
        "CA011",
        "CA012",
        "CA013",
    ]


def test_line_numbers_and_paths() -> None:
    findings = audit(load_file(FIXTURES / "insecure.yaml"))
    by = {(f.service, f.rule.id): f for f in findings}
    assert by[("web", "CA001")].line == 10
    assert by[("web", "CA002")].line == 8
    assert by[("db", "CA006")].line == 15
    assert by[("db", "CA007")].line == 18
    assert by[("web", "CA008")].line == 2
    assert by[("db", "CA007")].as_dict()["path"] == "services.db.environment.POSTGRES_PASSWORD"


def test_findings_never_contain_secret_values() -> None:
    for f in audit(load_file(FIXTURES / "insecure.yaml")):
        assert "changeme" not in f.message
        assert "abc123" not in f.message


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        ('"5432:5432"', True),
        ('"0.0.0.0:3306:3306"', True),
        ('"6379"', True),
        ('"127.0.0.1:5432:5432"', False),
        ('"127.0.0.2:5432:5432"', False),
        ('"[::1]:5432:5432"', False),
        ('"[2001:db8::10]:5432:5432"', True),
        ('"192.0.2.10:27017:27017/tcp"', True),
        ('"9190-9210:9190-9210"', True),
        ('"8080:80"', False),
        ("{target: 5432, published: 15432, host_ip: 127.0.0.1}", False),
        ("{target: 5432, published: 15432}", True),
        ('"15432:5432"', True),
        ('"5432:8080"', False),
    ],
)
def test_ports(port: str, expected: bool) -> None:
    text = f"services:\n  s:\n    image: x:1\n    ports:\n      - {port}\n"
    assert bool(only(text, "CA006")) is expected


def test_port_message() -> None:
    [f] = only('services:\n  s:\n    ports: ["192.0.2.10:6379:6379"]\n', "CA006")
    assert f.message == "service s publishes 6379 (Redis) on 192.0.2.10"


@pytest.mark.parametrize(
    ("volume", "rule", "severity"),
    [
        ("/var/run/docker.sock:/var/run/docker.sock", "CA002", Severity.ERROR),
        ("/run/docker.sock:/sock:ro", "CA002", Severity.ERROR),
        ("/:/host", "CA013", Severity.ERROR),
        ("/etc/:/etc-host:ro", "CA013", Severity.WARNING),
        ("/proc/sys:/p", "CA013", Severity.ERROR),
        ("/var/lib/docker/volumes:/v", "CA013", Severity.ERROR),
        ("/dev/shm:/dev/shm", None, None),
        ("/srv/app:/app", None, None),
        ("./data:/data", None, None),
        ("named:/data", None, None),
        ("/data", None, None),
    ],
)
def test_volumes(volume: str, rule: str | None, severity: Severity | None) -> None:
    text = f'services:\n  s:\n    volumes: ["{volume}"]\n'
    found = [f for f in run(text) if f.rule.id in ("CA002", "CA013")]
    if rule is None:
        assert found == []
    else:
        assert [(f.rule.id, f.severity) for f in found] == [(rule, severity)]


def test_long_volume_syntax() -> None:
    text = (
        "services:\n  s:\n    volumes:\n"
        "      - {type: volume, source: data, target: /etc}\n"
        "      - {type: bind, source: /var/run/docker.sock, target: /d}\n"
    )
    assert ids([f for f in run(text) if f.rule.id in ("CA002", "CA013")]) == ["CA002"]


@pytest.mark.parametrize(
    ("image", "flagged"),
    [
        ("nginx", True),
        ("nginx:latest", True),
        ("registry.example.com:5000/team/app", True),
        ("registry.example.com:5000/team/app:2.0", False),
        ("nginx@sha256:" + "0" * 64, False),
        ("${IMAGE}", False),
        ("nginx:1.27", False),
    ],
)
def test_image_tags(image: str, flagged: bool) -> None:
    text = f'services:\n  s:\n    image: "{image}"\n'
    assert bool(only(text, "CA005")) is flagged


def test_build_only_service_has_no_image_finding() -> None:
    assert only("services:\n  s:\n    build: .\n", "CA005") == []


@pytest.mark.parametrize(
    ("env", "flagged"),
    [
        ("{DB_PASSWORD: x}", True),
        ("{MYSQL_ROOT_PASSWORD: x}", True),
        ("{GITHUB_TOKEN: x}", True),
        ("{STRIPE_API_KEY: x}", True),
        ("{SENTRY_DSN: x}", True),
        ("{DB_PASSWORD: ''}", False),
        ("{DB_PASSWORD: '${DB_PASSWORD}'}", False),
        ("{DB_PASSWORD_FILE: /run/secrets/x}", False),
        ("{TOKEN_TTL: 3600}", False),
        ("{AUTH_ENABLED: true}", False),
        ("{LOG_LEVEL: debug}", False),
        ("{REDIS_URL: 'redis://default:pw@cache:6379'}", True),
        ("{REDIS_URL: 'redis://cache:6379'}", False),
        ('["APP_SECRET=x"]', True),
        ('["APP_SECRET"]', False),
        ('["APP_SECRET="]', False),
    ],
)
def test_environment(env: str, flagged: bool) -> None:
    text = f"services:\n  s:\n    environment: {env}\n"
    assert bool(only(text, "CA007")) is flagged


def test_namespaces_and_caps() -> None:
    text = (
        "services:\n  s:\n    pid: host\n    ipc: host\n    network_mode: host\n"
        "    cap_add: [CAP_SYS_PTRACE, net_raw, CHOWN]\n"
    )
    found = [
        (f.rule.id, f.severity, f.message) for f in run(text) if f.rule.id in ("CA003", "CA004")
    ]
    assert found == [
        ("CA003", Severity.ERROR, "service s uses the host pid namespace"),
        ("CA003", Severity.ERROR, "service s uses the host ipc namespace"),
        ("CA003", Severity.WARNING, "service s uses network_mode: host"),
        ("CA004", Severity.ERROR, "service s adds capability SYS_PTRACE"),
        ("CA004", Severity.WARNING, "service s adds capability NET_RAW"),
    ]


def test_hardening_variants() -> None:
    base = "services:\n  s:\n    image: x:1\n"
    assert only(base + "    security_opt: ['no-new-privileges=true']\n", "CA011") == []
    assert only(base + "    security_opt: ['no-new-privileges']\n", "CA011") == []
    assert only(base + "    security_opt: ['no-new-privileges:false']\n", "CA011") != []
    assert only(base + "    security_opt: ['apparmor=unconfined']\n", "CA014") != []
    assert only(base + "    deploy: {restart_policy: {condition: on-failure}}\n", "CA009") == []
    assert only(base + "    healthcheck: {disable: true}\n", "CA008") != []
    assert only(base + "    user: '0:0'\n", "CA012") != []
    assert only(base + "    user: '1000'\n", "CA012") == []


def test_ignore_mechanisms() -> None:
    text = (
        "x-compose-audit:\n  ignore: [CA008]\n"
        "services:\n"
        "  a:\n    image: x:1\n"
        "  b:\n    image: x:1\n    x-compose-audit: {ignore: CA009}\n"
    )
    assert "CA008" not in ids(run(text))
    assert ids(run(text), "a").count("CA009") == 1
    assert "CA009" not in ids(run(text), "b")
    assert "CA010" not in ids(run(text, ignore=("ca010",)))


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("services: [\n", "invalid YAML"),
        ("- a\n- b\n", "expected a mapping"),
        ("version: '3'\n", "no 'services' mapping"),
    ],
)
def test_load_errors(text: str, message: str) -> None:
    with pytest.raises(LoadError, match=message):
        load(text)


def test_load_file_errors(tmp_path: Path) -> None:
    with pytest.raises(LoadError):
        load_file(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(LoadError, match="not UTF-8"):
        load_file(bad)


def test_odd_service_values_do_not_crash() -> None:
    text = "services:\n  empty:\n  weird: [1, 2]\n  s:\n    ports: 5432\n    volumes: x\n"
    assert {f.service for f in run(text)} == {"empty", "weird", "s"}
