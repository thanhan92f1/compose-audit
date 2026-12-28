# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Compose loader that keeps line numbers for every key and list item,
  resolving anchors and merge keys.
- Rules CA001-CA014: privileged, runtime socket mounts, host namespaces,
  dangerous capabilities, unpinned images, sensitive ports published on all
  interfaces, secrets in `environment` (values never printed), missing
  healthcheck / restart policy / read-only root / no-new-privileges, root
  user, sensitive host mounts, unconfined seccomp/AppArmor.
- Ignores via `--ignore` and `x-compose-audit: {ignore: [...]}` at file or
  service level.
- `compose-audit` CLI with text, JSON and SARIF 2.1.0 output,
  `--min-severity`, `--fail-on` and default file discovery.
- Wheel and sdist attached to GitHub releases.

[Unreleased]: https://github.com/thanhan92f1/compose-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/compose-audit/releases/tag/v0.1.0
