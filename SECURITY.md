# Security policy

## Supported versions

Only the latest released version receives fixes.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.
Report them privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/compose-audit/security/advisories/new)
("Security" tab, "Report a vulnerability").

You can expect an initial answer within a week.

compose-audit parses untrusted YAML with PyYAML's safe loader. Crashes or
hangs on crafted files, secret values appearing in reports, and dangerous
settings that the documented rules should catch but do not are considered
security issues.
