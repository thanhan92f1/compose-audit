# compose-audit

[![CI](https://github.com/thanhan92f1/compose-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/compose-audit/actions/workflows/ci.yml)

Offline security linter for Docker Compose files. It reads `compose.yaml` /
`docker-compose.yml`, never talks to Docker, and reports the settings that
most often turn a container compromise into a host compromise or leak data:
privileged containers, Docker socket mounts, host namespaces, dangerous
capabilities, databases published on every interface, secrets written into
`environment`, plus hardening gaps. Output as text, JSON or SARIF (GitHub
code scanning), with exit codes for CI.

```console
$ compose-audit --min-severity warning examples/docker-compose.yml
examples/docker-compose.yml:3: warning CA011 [no-new-privileges-missing] service web does not set no-new-privileges:true
examples/docker-compose.yml:4: warning CA005 [unpinned-image] service web image nginx has no tag (means :latest)
examples/docker-compose.yml:9: error CA002 [docker-socket] service web mounts the container runtime socket /var/run/docker.sock (read-only does not help: the API is still writable)
examples/docker-compose.yml:11: error CA001 [privileged] service web runs privileged
examples/docker-compose.yml:13: warning CA011 [no-new-privileges-missing] service db does not set no-new-privileges:true
examples/docker-compose.yml:14: warning CA005 [unpinned-image] service db image postgres:latest uses :latest
examples/docker-compose.yml:16: error CA006 [exposed-sensitive-port] service db publishes 5432 (PostgreSQL) on all interfaces
examples/docker-compose.yml:19: error CA007 [secret-in-environment] service db sets POSTGRES_PASSWORD to a literal value
examples/docker-compose.yml:23: warning CA011 [no-new-privileges-missing] service cache does not set no-new-privileges:true
examples/docker-compose.yml:26: error CA006 [exposed-sensitive-port] service cache publishes 6379 (Redis) on all interfaces
examples/docker-compose.yml:28: warning CA003 [host-namespace] service cache uses network_mode: host
examples/docker-compose.yml:29: error CA004 [dangerous-capability] service cache adds capability SYS_ADMIN
examples/docker-compose.yml:29: warning CA004 [dangerous-capability] service cache adds capability NET_ADMIN
examples/docker-compose.yml:31: error CA014 [unconfined-profile] service cache sets security_opt seccomp:unconfined
examples/docker-compose.yml:33: warning CA011 [no-new-privileges-missing] service agent does not set no-new-privileges:true
examples/docker-compose.yml:35: error CA003 [host-namespace] service agent uses the host pid namespace
examples/docker-compose.yml:36: warning CA012 [runs-as-root] service agent runs as user root
examples/docker-compose.yml:38: warning CA013 [sensitive-host-mount] service agent mounts host path / (read-only) at /host
examples/docker-compose.yml:42: error CA013 [sensitive-host-mount] service agent mounts host path /etc (read-write) at /host-etc
examples/docker-compose.yml:45: error CA007 [secret-in-environment] service agent sets API_TOKEN to a literal value
examples/docker-compose.yml:46: error CA007 [secret-in-environment] service agent environment DATABASE_URL contains a URL with embedded credentials
1 file(s), 11 error(s), 10 warning(s), 0 note(s)
```

## Install

Python 3.10+:

```sh
pipx install git+https://github.com/thanhan92f1/compose-audit
# or download the wheel from the releases page and: pip install compose_audit-*.whl
```

## Rules

| ID    | name | default severity | what it flags |
| ----- | ---- | ---------------- | ------------- |
| CA001 | privileged | error | `privileged: true` |
| CA002 | docker-socket | error | Docker/Podman/containerd socket mounted (also `:ro`) |
| CA003 | host-namespace | error | `pid`, `ipc`, `uts`, `userns_mode: host`; `network_mode: host` as warning |
| CA004 | dangerous-capability | error | `cap_add` of ALL, SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, DAC_READ_SEARCH, BPF, ...; NET_ADMIN, NET_RAW, ... as warning |
| CA005 | unpinned-image | warning | image without tag or with `:latest` (digests and `${VAR}` are fine) |
| CA006 | exposed-sensitive-port | error | database, cache, broker or admin ports (5432, 3306, 6379, 27017, 9200, 2375, ...) published without a loopback host IP |
| CA007 | secret-in-environment | error | literal values for `*PASSWORD*`, `*SECRET*`, `*TOKEN*`, `*API_KEY*`, ... and URLs with `user:password@` (values are never printed) |
| CA008 | no-healthcheck | note | no `healthcheck` or `healthcheck: {disable: true}` |
| CA009 | no-restart-policy | note | neither `restart` nor `deploy.restart_policy` |
| CA010 | writable-root-filesystem | note | no `read_only: true` |
| CA011 | no-new-privileges-missing | warning | no `security_opt: [no-new-privileges:true]` |
| CA012 | runs-as-root | warning | `user: root` / `0` |
| CA013 | sensitive-host-mount | error | bind mounts of `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/var/lib/docker`, ...; read-only as warning |
| CA014 | unconfined-profile | error | `seccomp:unconfined`, `apparmor:unconfined`, `label:disable` |

`compose-audit --list-rules` prints the list; the SARIF output carries a
longer explanation for each rule.

## Usage

```text
compose-audit [options] [FILE ...]      # default: ./compose.yaml, compose.yml, docker-compose.y(a)ml

  -f, --format text|json|sarif
  -o, --output FILE
      --ignore IDS            rule IDs or names to skip, comma-separated (repeatable)
      --min-severity LEVEL    hide findings below error|warning|note (default note)
      --fail-on LEVEL         error|warning|note|never (default warning)
      --list-rules
      --version
```

Exit status: `0` nothing at or above `--fail-on`, `1` findings, `2`
unreadable or invalid files and usage errors.

### Accepting a finding

Per file or per service, with a Compose extension field (Compose ignores
`x-` keys):

```yaml
x-compose-audit:
  ignore: [CA008]            # whole file

services:
  node-exporter:
    image: quay.io/prometheus/node-exporter:v1.8.2
    pid: host
    volumes: ["/:/host:ro,rslave"]
    x-compose-audit:
      ignore: [CA003, CA013]  # this service only
```

### GitHub Actions with code scanning

```yaml
- run: pipx install git+https://github.com/thanhan92f1/compose-audit
- run: compose-audit -f sarif -o compose-audit.sarif compose.yaml
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: compose-audit.sarif
```

## Limits

The linter reads one file at a time as written: it does not merge override
files, resolve `extends`, interpolate `${VARIABLES}` or inspect images (an
image may already run as root or define a healthcheck). YAML anchors and
merge keys (`<<: *defaults`) are resolved.

## Library

```python
from compose_audit import audit, load_file

for f in audit(load_file("compose.yaml")):
    print(f.line, f.rule.id, f.severity.value, f.message)
```

## License

[MIT](LICENSE)
