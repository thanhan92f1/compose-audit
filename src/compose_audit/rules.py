"""The checks."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Any

from compose_audit.loader import Document, PathKey


class Severity(str, Enum):
    """Finding severity, from most to least serious."""

    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"

    @property
    def rank(self) -> int:
        return {"error": 3, "warning": 2, "note": 1}[self.value]


@dataclass(frozen=True)
class Rule:
    """Metadata of one check."""

    id: str
    name: str
    severity: Severity
    summary: str
    help: str


@dataclass(frozen=True)
class Finding:
    """One problem in one service."""

    rule: Rule
    file: str
    service: str
    message: str
    path: PathKey
    line: int
    severity: Severity

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule.id,
            "name": self.rule.name,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "service": self.service,
            "path": ".".join(str(p) for p in self.path),
            "message": self.message,
        }


def _rule(id_: str, name: str, sev: Severity, summary: str, help_: str) -> Rule:
    return Rule(id_, name, sev, summary, help_)


E, W, N = Severity.ERROR, Severity.WARNING, Severity.NOTE

RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        _rule(
            "CA001",
            "privileged",
            E,
            "Container runs privileged",
            "privileged: true gives the container all capabilities and access to host "
            "devices; it is equivalent to root on the host. Grant only the capabilities "
            "or devices the service needs.",
        ),
        _rule(
            "CA002",
            "docker-socket",
            E,
            "Docker socket mounted into a container",
            "Access to the Docker API socket allows starting privileged containers and "
            "therefore full control of the host. Use a filtering socket proxy if the "
            "service really needs the API.",
        ),
        _rule(
            "CA003",
            "host-namespace",
            E,
            "Container shares a host namespace",
            "pid, ipc, uts or userns set to host removes isolation from host processes. "
            "network_mode: host (reported as a warning) bypasses published-port rules "
            "and exposes every listening port.",
        ),
        _rule(
            "CA004",
            "dangerous-capability",
            E,
            "Dangerous Linux capability added",
            "Capabilities such as SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, "
            "DAC_READ_SEARCH, BPF or ALL allow container escapes. NET_ADMIN and NET_RAW "
            "are reported as warnings.",
        ),
        _rule(
            "CA005",
            "unpinned-image",
            W,
            "Image uses :latest or no tag",
            "Untagged and :latest images change under you and make deployments "
            "irreproducible. Pin a version tag, ideally with a digest.",
        ),
        _rule(
            "CA006",
            "exposed-sensitive-port",
            E,
            "Database or admin port published on all interfaces",
            "Databases, caches, message brokers and admin APIs published without a host "
            "IP listen on every interface, and Docker's iptables rules bypass most host "
            "firewalls. Bind to 127.0.0.1 or keep the service on an internal network.",
        ),
        _rule(
            "CA007",
            "secret-in-environment",
            E,
            "Secret-looking literal in environment",
            "Literal passwords, tokens and keys in the Compose file end up in version "
            "control and in docker inspect output. Use secrets, an env_file outside the "
            "repository or ${VARIABLE} interpolation.",
        ),
        _rule(
            "CA008",
            "no-healthcheck",
            N,
            "No healthcheck",
            "Without a healthcheck, depends_on: condition: service_healthy and "
            "orchestrators cannot tell a hung service from a working one.",
        ),
        _rule(
            "CA009",
            "no-restart-policy",
            N,
            "No restart policy",
            "Without restart (or deploy.restart_policy) the service stays down after a "
            "crash or a host reboot.",
        ),
        _rule(
            "CA010",
            "writable-root-filesystem",
            N,
            "Root filesystem is writable",
            "read_only: true (with tmpfs for scratch paths) prevents attackers and bugs "
            "from modifying the container's files.",
        ),
        _rule(
            "CA011",
            "no-new-privileges-missing",
            W,
            "no-new-privileges not set",
            "security_opt: [no-new-privileges:true] stops setuid binaries from gaining "
            "privileges inside the container.",
        ),
        _rule(
            "CA012",
            "runs-as-root",
            W,
            "Service explicitly runs as root",
            "user: root (or 0) runs the process as root; a container escape then lands "
            "as root on the host unless user namespaces are used.",
        ),
        _rule(
            "CA013",
            "sensitive-host-mount",
            E,
            "Sensitive host path mounted",
            "Mounting /, /etc, /root, /proc, /sys, /dev, /boot or Docker's data directory "
            "exposes or allows tampering with the host. Read-only mounts are reported as "
            "warnings.",
        ),
        _rule(
            "CA014",
            "unconfined-profile",
            E,
            "Seccomp or AppArmor disabled",
            "seccomp:unconfined and apparmor:unconfined remove kernel attack-surface "
            "reduction that Docker applies by default.",
        ),
    ]
}

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    2375: "Docker API (plain)",
    2376: "Docker API (TLS)",
    2379: "etcd",
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5984: "CouchDB",
    6379: "Redis",
    8086: "InfluxDB",
    8500: "Consul",
    9000: "MinIO/Portainer/ClickHouse",
    9042: "Cassandra",
    9092: "Kafka",
    9200: "Elasticsearch/OpenSearch",
    9300: "Elasticsearch transport",
    10250: "kubelet",
    11211: "Memcached",
    15672: "RabbitMQ management",
    27017: "MongoDB",
}

ERROR_CAPS = {
    "ALL",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
    "BPF",
    "SYS_BOOT",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "PERFMON",
}
WARNING_CAPS = {"NET_ADMIN", "NET_RAW", "SYS_TIME", "DAC_OVERRIDE", "SETFCAP"}
SENSITIVE_HOST_PATHS = (
    "/",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/var/lib/docker",
    "/var/run",
    "/run",
    "/home",
    "/usr",
    "/lib",
)
DOCKER_SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/podman/podman.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
)
SECRET_KEY_RE = re.compile(
    r"(?i)(passw(or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|auth[_-]?key|signing[_-]?key|encryption[_-]?key|dsn)"
)
SAFE_KEY_SUFFIXES = (
    "_FILE",
    "_PATH",
    "_DIR",
    "_URL_FILE",
    "_HOST",
    "_PORT",
    "_USER",
    "_USERNAME",
    "_NAME",
    "_LENGTH",
    "_TTL",
    "_EXPIRY",
    "_ENABLED",
)
URL_CREDENTIALS_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
LOCAL_IPS = {"127.0.0.1", "::1", "localhost"}


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


@dataclass
class _Ctx:
    doc: Document
    service: str
    spec: dict[str, Any]

    def finding(
        self, rule_id: str, message: str, *path: str | int, severity: Severity | None = None
    ) -> Finding:
        rule = RULES[rule_id]
        full = ("services", self.service, *path)
        return Finding(
            rule,
            self.doc.path,
            self.service,
            message,
            full,
            self.doc.line(full),
            severity or rule.severity,
        )


def _check_privileged(c: _Ctx) -> Iterator[Finding]:
    if c.spec.get("privileged") is True:
        yield c.finding("CA001", f"service {c.service} runs privileged", "privileged")


def _parse_volume(v: Any) -> tuple[str | None, str, bool]:
    """Returns (host source or None for named/anonymous volumes, target, read_only)."""
    if isinstance(v, dict):
        if v.get("type", "volume") != "bind":
            return None, str(v.get("target", "")), bool(v.get("read_only", False))
        return str(v.get("source", "")), str(v.get("target", "")), bool(v.get("read_only", False))
    s = str(v)
    parts = s.split(":")
    # Windows drive letters ("C:\\data:/data") are rare in Compose files; join them back.
    if len(parts) >= 2 and len(parts[0]) == 1 and parts[0].isalpha() and parts[1].startswith("\\"):
        parts = [parts[0] + ":" + parts[1], *parts[2:]]
    if len(parts) == 1:
        return None, parts[0], False
    source, target = parts[0], parts[1]
    mode = parts[2] if len(parts) > 2 else ""
    read_only = "ro" in mode.split(",")
    if not source.startswith(("/", ".", "~", "$")) and "\\" not in source:
        return None, target, read_only  # named volume
    return source, target, read_only


def _norm_path(p: str) -> str:
    p = p.rstrip("/")
    return p or "/"


def _check_volumes(c: _Ctx) -> Iterator[Finding]:
    vols = c.spec.get("volumes")
    if not isinstance(vols, list):
        return
    for i, v in enumerate(vols):
        source, target, read_only = _parse_volume(v)
        if source is None:
            continue
        src = _norm_path(source)
        if src in DOCKER_SOCKETS or src.endswith("/docker.sock"):
            mode = " (read-only does not help: the API is still writable)" if read_only else ""
            yield c.finding(
                "CA002",
                f"service {c.service} mounts the container runtime socket {source}{mode}",
                "volumes",
                i,
            )
            continue
        nested = src.startswith(("/var/lib/docker/", "/proc/", "/sys/", "/boot/", "/dev/"))
        if src in SENSITIVE_HOST_PATHS or (nested and src != "/dev/shm"):
            sev = Severity.WARNING if read_only else Severity.ERROR
            ro = "read-only" if read_only else "read-write"
            yield c.finding(
                "CA013",
                f"service {c.service} mounts host path {source} ({ro}) at {target}",
                "volumes",
                i,
                severity=sev,
            )


def _check_namespaces(c: _Ctx) -> Iterator[Finding]:
    for key in ("pid", "ipc", "uts", "userns_mode"):
        if str(c.spec.get(key, "")).lower() == "host":
            yield c.finding(
                "CA003", f"service {c.service} uses the host {key.split('_')[0]} namespace", key
            )
    if str(c.spec.get("network_mode", "")).lower() == "host":
        yield c.finding(
            "CA003",
            f"service {c.service} uses network_mode: host",
            "network_mode",
            severity=Severity.WARNING,
        )


def _check_caps(c: _Ctx) -> Iterator[Finding]:
    for i, cap in enumerate(_str_list(c.spec.get("cap_add"))):
        name = cap.upper().removeprefix("CAP_")
        if name in ERROR_CAPS:
            yield c.finding("CA004", f"service {c.service} adds capability {name}", "cap_add", i)
        elif name in WARNING_CAPS:
            yield c.finding(
                "CA004",
                f"service {c.service} adds capability {name}",
                "cap_add",
                i,
                severity=Severity.WARNING,
            )


def _check_image(c: _Ctx) -> Iterator[Finding]:
    image = c.spec.get("image")
    if not isinstance(image, str) or not image:
        return
    if "@sha256:" in image or "${" in image:
        return
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        yield c.finding(
            "CA005", f"service {c.service} image {image} has no tag (means :latest)", "image"
        )
    elif last.rsplit(":", 1)[1] == "latest":
        yield c.finding("CA005", f"service {c.service} image {image} uses :latest", "image")


def _port_range(spec: str) -> set[int]:
    spec = spec.strip()
    if not spec:
        return set()
    try:
        if "-" in spec:
            lo, hi = (int(x) for x in spec.split("-", 1))
            if hi - lo > 10000:
                return set()
            return set(range(lo, hi + 1))
        return {int(spec)}
    except ValueError:
        return set()


def _parse_port(p: Any) -> tuple[str, set[int], bool]:
    """Returns (host_ip, container ports, published)."""
    if isinstance(p, dict):
        host_ip = str(p.get("host_ip", ""))
        target = _port_range(str(p.get("target", "")))
        return host_ip, target, True
    s = str(p).split("/", 1)[0]
    host_ip = ""
    if s.startswith("["):
        end = s.find("]")
        host_ip, s = s[1:end], s[end + 2 :]
    parts = s.split(":")
    container = parts[-1]
    if len(parts) >= 3:
        host_ip = ":".join(parts[:-2])
    return host_ip, _port_range(container), True


def _check_ports(c: _Ctx) -> Iterator[Finding]:
    ports = c.spec.get("ports")
    if not isinstance(ports, list):
        return
    for i, p in enumerate(ports):
        host_ip, container_ports, _ = _parse_port(p)
        if host_ip in LOCAL_IPS or host_ip.startswith("127."):
            continue
        hits = sorted(container_ports & SENSITIVE_PORTS.keys())
        if not hits:
            continue
        names = ", ".join(f"{n} ({SENSITIVE_PORTS[n]})" for n in hits)
        where = host_ip if host_ip not in ("", "0.0.0.0", "::") else "all interfaces"
        yield c.finding("CA006", f"service {c.service} publishes {names} on {where}", "ports", i)


def _env_items(env: Any) -> Iterable[tuple[str | int, str, Any]]:
    if isinstance(env, dict):
        for k, v in env.items():
            yield str(k), str(k), v
    elif isinstance(env, list):
        for i, item in enumerate(env):
            s = str(item)
            if "=" in s:
                k, v = s.split("=", 1)
                yield i, k, v
            else:
                yield i, s, None


def _check_environment(c: _Ctx) -> Iterator[Finding]:
    for key_path, name, value in _env_items(c.spec.get("environment")):
        if value is None or isinstance(value, bool):
            continue
        text = str(value)
        if text == "" or "${" in text or text.startswith("$"):
            continue
        if URL_CREDENTIALS_RE.search(text):
            yield c.finding(
                "CA007",
                f"service {c.service} environment {name} contains a URL with embedded credentials",
                "environment",
                key_path,
            )
            continue
        upper = name.upper()
        if SECRET_KEY_RE.search(name) and not upper.endswith(SAFE_KEY_SUFFIXES):
            yield c.finding(
                "CA007",
                f"service {c.service} sets {name} to a literal value",
                "environment",
                key_path,
            )


def _check_healthcheck(c: _Ctx) -> Iterator[Finding]:
    hc = c.spec.get("healthcheck")
    if hc is None:
        yield c.finding("CA008", f"service {c.service} has no healthcheck")
    elif isinstance(hc, dict) and hc.get("disable") is True:
        yield c.finding("CA008", f"service {c.service} disables its healthcheck", "healthcheck")


def _check_restart(c: _Ctx) -> Iterator[Finding]:
    deploy = c.spec.get("deploy")
    has_policy = isinstance(deploy, dict) and "restart_policy" in deploy
    if "restart" not in c.spec and not has_policy:
        yield c.finding("CA009", f"service {c.service} has no restart policy")


def _security_opts(c: _Ctx) -> list[str]:
    return [
        o.replace("=", ":").replace(" ", "").lower() for o in _str_list(c.spec.get("security_opt"))
    ]


def _check_hardening(c: _Ctx) -> Iterator[Finding]:
    if c.spec.get("read_only") is not True:
        yield c.finding("CA010", f"service {c.service} does not set read_only: true")
    opts = _security_opts(c)
    if not any(o in ("no-new-privileges", "no-new-privileges:true") for o in opts):
        yield c.finding("CA011", f"service {c.service} does not set no-new-privileges:true")
    for i, o in enumerate(opts):
        if o in ("seccomp:unconfined", "apparmor:unconfined", "label:disable"):
            yield c.finding(
                "CA014", f"service {c.service} sets security_opt {o}", "security_opt", i
            )


def _check_user(c: _Ctx) -> Iterator[Finding]:
    user = c.spec.get("user")
    if user is None:
        return
    name = str(user).split(":", 1)[0].strip()
    if name in ("root", "0"):
        yield c.finding("CA012", f"service {c.service} runs as user {user}", "user")


CHECKS = [
    _check_privileged,
    _check_volumes,
    _check_namespaces,
    _check_caps,
    _check_image,
    _check_ports,
    _check_environment,
    _check_healthcheck,
    _check_restart,
    _check_hardening,
    _check_user,
]


def _ignored(spec: Any) -> set[str]:
    if not isinstance(spec, dict):
        return set()
    ext = spec.get("x-compose-audit")
    if not isinstance(ext, dict):
        return set()
    return {s.upper() for s in _str_list(ext.get("ignore"))}


def audit(doc: Document, ignore: Iterable[str] = ()) -> list[Finding]:
    """Runs every check on every service of ``doc``.

    Rules can be skipped globally with ``ignore``, for the whole file with a
    top-level ``x-compose-audit: {ignore: [CA008]}`` or per service with the
    same key inside the service.
    """
    global_ignore = {i.upper() for i in ignore} | _ignored(doc.data)
    findings: list[Finding] = []
    for name, spec in doc.services.items():
        skip = global_ignore | _ignored(spec)
        ctx = _Ctx(doc, name, spec)
        for check in CHECKS:
            findings.extend(f for f in check(ctx) if f.rule.id not in skip)
    findings.sort(key=lambda f: (f.file, f.line, -f.severity.rank, f.rule.id))
    return findings
