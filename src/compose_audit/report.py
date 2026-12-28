"""Text, JSON and SARIF output."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from typing import Any

from compose_audit._version import __version__
from compose_audit.rules import RULES, Finding

INFO_URI = "https://github.com/thanhan92f1/compose-audit"


def summary(findings: Sequence[Finding]) -> dict[str, int]:
    counts = Counter(f.severity.value for f in findings)
    return {"error": counts["error"], "warning": counts["warning"], "note": counts["note"]}


def text(findings: Sequence[Finding], files: Sequence[str]) -> str:
    lines = [
        f"{f.file}:{f.line}: {f.severity.value} {f.rule.id} [{f.rule.name}] {f.message}"
        for f in findings
    ]
    s = summary(findings)
    lines.append(
        f"{len(files)} file(s), {s['error']} error(s), {s['warning']} warning(s), "
        f"{s['note']} note(s)"
    )
    return "\n".join(lines) + "\n"


def as_json(findings: Sequence[Finding], files: Sequence[str]) -> str:
    doc = {
        "version": __version__,
        "files": list(files),
        "summary": summary(findings),
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(doc, indent=2) + "\n"


def sarif(findings: Sequence[Finding]) -> str:
    rules = sorted(RULES.values(), key=lambda r: r.id)
    index = {r.id: i for i, r in enumerate(rules)}
    results: list[dict[str, Any]] = [
        {
            "ruleId": f.rule.id,
            "ruleIndex": index[f.rule.id],
            "level": f.severity.value,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.replace("\\", "/")},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "compose-audit",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": [
                            {
                                "id": r.id,
                                "name": r.name,
                                "shortDescription": {"text": r.summary},
                                "fullDescription": {"text": r.help},
                                "help": {"text": r.help},
                                "defaultConfiguration": {"level": r.severity.value},
                            }
                            for r in rules
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
