from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from compose_audit.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
INSECURE = str(FIXTURES / "insecure.yaml")
HARDENED = str(FIXTURES / "hardened.yaml")


def test_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([INSECURE]) == 1
    out = capsys.readouterr().out
    assert f"{INSECURE}:10: error CA001 [privileged] service web runs privileged" in out
    assert out.rstrip().endswith("note(s)")
    assert "1 file(s), " in out


def test_clean_file_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([HARDENED]) == 0
    assert "0 error(s), 0 warning(s), 0 note(s)" in capsys.readouterr().out


def test_fail_on_and_min_severity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "compose.yaml"
    path.write_text("services:\n  s:\n    image: x:1\n    security_opt: [no-new-privileges:true]\n")
    assert main([str(path)]) == 0  # only notes
    assert main(["--fail-on", "note", str(path)]) == 1
    capsys.readouterr()
    assert main(["--min-severity", "warning", "--fail-on", "never", INSECURE]) == 0
    out = capsys.readouterr().out
    assert " note CA" not in out
    assert " warning CA" in out


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-f", "json", "--ignore", "no-healthcheck,CA009", INSECURE]) == 1
    doc = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in doc["findings"]}
    assert "CA008" not in rules
    assert "CA009" not in rules
    assert doc["summary"]["error"] > 0
    assert doc["files"] == [INSECURE]


def test_sarif_output(tmp_path: Path) -> None:
    out = tmp_path / "report.sarif"
    assert main(["-f", "sarif", "-o", str(out), INSECURE]) == 1
    doc = json.loads(out.read_text())
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == 14
    first = run["results"][0]
    assert first["ruleId"] == run["tool"]["driver"]["rules"][first["ruleIndex"]]["id"]
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("services:\n  s:\n    privileged: true\n"))
    assert main(["-"]) == 1
    assert "<stdin>:3: error CA001" in capsys.readouterr().out


def test_default_file_lookup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main([]) == 2
    (tmp_path / "docker-compose.yml").write_text("services:\n  s:\n    pid: host\n")
    assert main([]) == 1
    assert "docker-compose.yml:3: error CA003" in capsys.readouterr().out


def test_errors(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["--ignore", "CA999", HARDENED]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("services: [\n")
    assert main([str(bad), HARDENED]) == 2
    assert "invalid YAML" in capsys.readouterr().err


def test_list_rules_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-rules"]) == 0
    assert "CA014" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
