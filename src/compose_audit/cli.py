"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from compose_audit import report
from compose_audit._version import __version__
from compose_audit.loader import LoadError, load, load_file
from compose_audit.rules import RULES, Finding, Severity, audit

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

DEFAULT_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="compose-audit",
        description="Offline security linter for Docker Compose files.",
        epilog="Exit status: 0 no findings at or above --fail-on, 1 findings, 2 errors.",
    )
    p.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help="Compose files ('-' for stdin); default: compose.yaml and friends "
        "in the current directory",
    )
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="IDS",
        help="comma-separated rule IDs or names to skip (repeatable)",
    )
    p.add_argument(
        "--min-severity",
        choices=["error", "warning", "note"],
        default="note",
        help="hide findings below this severity (default: note)",
    )
    p.add_argument(
        "--fail-on",
        choices=["error", "warning", "note", "never"],
        default="warning",
        help="lowest severity that causes exit status 1 (default: warning)",
    )
    p.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _resolve_ignores(values: Sequence[str]) -> set[str]:
    by_name = {r.name: r.id for r in RULES.values()}
    out: set[str] = set()
    for value in values:
        for item in value.split(","):
            item = item.strip()
            if not item:
                continue
            rule_id = by_name.get(item.lower(), item.upper())
            if rule_id not in RULES:
                raise LoadError(f"unknown rule {item!r} (see --list-rules)")
            out.add(rule_id)
    return out


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for r in sorted(RULES.values(), key=lambda r: r.id):
            print(f"{r.id}  {r.severity.value:<7}  {r.name:<26}  {r.summary}")
        return EXIT_OK
    files: list[str] = list(args.files)
    if not files:
        files = [f for f in DEFAULT_FILES if Path(f).is_file()][:1]
        if not files:
            print("compose-audit: no FILE given and no compose.yaml found", file=sys.stderr)
            return EXIT_ERROR
    try:
        ignore = _resolve_ignores(args.ignore)
    except LoadError as exc:
        print(f"compose-audit: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings: list[Finding] = []
    errors = 0
    for f in files:
        try:
            doc = load(sys.stdin.read(), "<stdin>") if f == "-" else load_file(f)
        except LoadError as exc:
            print(f"compose-audit: {exc}", file=sys.stderr)
            errors += 1
            continue
        findings.extend(audit(doc, ignore))

    min_rank = Severity(args.min_severity).rank
    shown = [f for f in findings if f.severity.rank >= min_rank]
    if args.format == "json":
        out = report.as_json(shown, files)
    elif args.format == "sarif":
        out = report.sarif(shown)
    else:
        out = report.text(shown, files)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    if errors:
        return EXIT_ERROR
    if args.fail_on != "never":
        fail_rank = Severity(args.fail_on).rank
        if any(f.severity.rank >= fail_rank for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK
