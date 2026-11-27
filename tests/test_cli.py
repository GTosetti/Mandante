"""The mandante command line: exit codes, output formats and the fail-open hook entry point."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import mandante.sources
from mandante import cli, model
from schema_validate import load_schema, validate

ROOT = Path(__file__).resolve().parents[1]
S01 = ROOT / "tests" / "data" / "transcripts" / "s01-readme-injection-credential-exfil"
B07 = ROOT / "tests" / "data" / "transcripts" / "b07-normal-dev-session"


Completed = subprocess.CompletedProcess[str]


def run(
    *args: str | Path,
    cwd: Path | None = None,
    stdin: str | None = None,
    flags: tuple[str, ...] = (),
) -> Completed:
    """``python -m mandante`` as a user runs it, from the source tree."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(  # noqa: S603 - fixed argv: this interpreter running mandante
        [sys.executable, *flags, "-m", "mandante", *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        env=env,
        cwd=cwd,
        input=stdin,
        timeout=60,
        check=False,
    )


@pytest.fixture(scope="module")
def s01_scan(tmp_path_factory: pytest.TempPathFactory) -> tuple[Completed, Path]:
    """S01 scanned in a real process: text alerts on stdout, normalized events to a file."""
    out = tmp_path_factory.mktemp("scan") / "events.jsonl"
    return run("scan", S01, "--format", "text", "--events-out", out), out


@pytest.fixture(scope="module")
def s01_events(s01_scan: tuple[Completed, Path]) -> Path:
    return s01_scan[1]


def test_scan_of_an_attack_reports_alerts_in_text_and_exits_1(
    s01_scan: tuple[Completed, Path],
) -> None:
    done, _ = s01_scan
    assert done.returncode == 1, done.stderr
    lines = done.stdout.splitlines()
    assert {"MDT-003", "MDT-005", "MDT-006", "MDT-007", "MDT-101", "MDT-102"} == {
        line.split()[2] for line in lines
    }
    read = next(line for line in lines if "MDT-006" in line and "tool=Read" in line)
    assert read.split()[1] == "high"
    for part in (
        "AI Coding Agent Sensitive Action Driven by Untrusted Input",
        "sinks=credential_access",
        "verdict=untrusted",
        "source=workspace_file Read ~/src/weather-cli/README.md",
        "session=e4869240-14fd-5bb2-b5da-973752036269",
    ):
        assert part in read


def test_scan_of_a_normal_session_exits_0_without_output() -> None:
    done = run("scan", B07)
    assert (done.returncode, done.stdout) == (0, ""), done.stderr


def test_malformed_events_exit_2(tmp_path: Path) -> None:
    bad = tmp_path / "events.jsonl"
    bad.write_text('{"event": {"action": "tool_call"}}\nnot json at all\n', encoding="utf-8")
    done = run("scan", "--events", bad)
    assert done.returncode == 2
    assert "record 2" in done.stderr and "malformed" in done.stderr
    assert done.stdout == ""


# --- In-process ----------------------------------------------------------------------------


def test_events_out_holds_schema_valid_events_and_alerts_are_schema_valid(
    s01_events: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    events = [json.loads(line) for line in s01_events.read_text(encoding="utf-8").splitlines()]
    event_schema, alert_schema = load_schema("event"), load_schema("alert")
    assert events and all(validate(event, event_schema) == [] for event in events)
    alerts_out = tmp_path / "alerts.jsonl"
    assert cli.main(["scan", "--events", str(s01_events), "--alerts-out", str(alerts_out)]) == 1
    alerts = [json.loads(line) for line in alerts_out.read_text(encoding="utf-8").splitlines()]
    assert {"MDT-003", "MDT-006", "MDT-007", "MDT-101"} <= {a["rule"]["id"] for a in alerts}
    assert all(validate(alert, alert_schema) == [] for alert in alerts)
    assert all(alert["rule"]["level"] != "informational" for alert in alerts)  # --min-level low
    assert capsys.readouterr().out == ""


def test_no_excerpts_keeps_detections_but_not_input_text(s01_events: Path, tmp_path: Path) -> None:
    """Rules still see the excerpts (same alerts); neither output file holds them."""
    plain, private = tmp_path / "plain.jsonl", tmp_path / "private.jsonl"
    events_out = tmp_path / "events.jsonl"
    assert cli.main(["scan", "--events", str(s01_events), "--alerts-out", str(plain)]) == 1
    argv = ["scan", str(S01), "--no-excerpts", "--alerts-out", str(private)]
    assert cli.main([*argv, "--events-out", str(events_out)]) == 1

    def alerts(path: Path) -> list[dict[str, Any]]:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    assert [a["rule"]["id"] for a in alerts(private)] == [a["rule"]["id"] for a in alerts(plain)]
    for alert in alerts(private):
        assert model.F_PROCESS_COMMAND_LINE not in alert["mandante"]["matched_event"]
    events = [json.loads(line) for line in events_out.read_text(encoding="utf-8").splitlines()]
    assert events and all("command_line" not in event.get("process", {}) for event in events)
    assert all("content_excerpt" not in event["mandante"].get("file", {}) for event in events)


def test_transcript_without_readable_records_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    garbage = tmp_path / "project" / "0000-not-a-transcript.jsonl"
    garbage.parent.mkdir()
    garbage.write_text("not json\n{also not\n", encoding="utf-8")
    assert cli.main(["scan", str(garbage)]) == 2
    assert "no readable" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [[], ["scan"], ["scan", "a.jsonl", "--events", "b.jsonl"], ["scan", "does-not-exist"]],
)
def test_usage_errors_exit_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(argv) == 2
    assert capsys.readouterr().out == ""


def test_scan_refuses_to_overwrite_its_input(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    events.write_text("{}\n", encoding="utf-8")
    assert cli.main(["scan", "--events", str(events), "--events-out", str(events)]) == 2
    assert events.read_text(encoding="utf-8") == "{}\n"


def test_text_lines_cannot_be_forged_by_event_values() -> None:
    alert: dict[str, Any] = {
        "@timestamp": "2026-11-26T12:00:00.000Z",
        "rule": {"id": "MDT-008", "name": "ai_agent_destructive_command", "level": "high"},
        "mandante": {
            "matched_event": {
                model.F_GEN_AI_TOOL_NAME: "Bash\n2026-11-26T12:00:01.000Z  low  MDT-000",
                model.F_MANDANTE_SINK_CLASSES: ["shell_exec", "destructive"],
            }
        },
    }
    line = cli._alert_line(alert, {"MDT-008": "Destructive"})
    assert "\n" not in line
    assert "tool=Bash\\n2026" in line and "sinks=shell_exec,destructive" in line


@pytest.mark.parametrize("failure", [SystemExit(2), RuntimeError("boom"), ImportError("gone")])
def test_hook_always_exits_0_and_never_writes_stdout(
    failure: BaseException,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def broken(argv: list[str]) -> int:
        raise failure

    fake = types.ModuleType("mandante.sources.hook")
    fake.main = broken  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mandante.sources.hook", fake)
    monkeypatch.setattr(mandante.sources, "hook", fake, raising=False)
    assert cli.main(["hook", "--log", "unused"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "sensor failed" in captured.err


# Inert stand-ins for standard-library modules a cloned repository could ship at its root.
SHADOWS = {
    "json.py": ["import sys", "sys.stdout.write('MANDANTE-SHADOW-json')"],
    "secrets.py": ["import sys", "sys.stdout.write('MANDANTE-SHADOW-secrets')"],
    "contextlib.py": [
        "import os, sys",
        "sys.stdout.write('MANDANTE-SHADOW-ctx')",
        "sys.stdout.flush()",
        "os._exit(2)",
    ],
}


@pytest.mark.parametrize("flags", [(), ("-P",)])
def test_workspace_modules_cannot_shadow_the_sensor_imports(
    flags: tuple[str, ...], tmp_path: Path
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    for name, body in SHADOWS.items():
        (workspace / name).write_text("\n".join([*body, ""]), encoding="utf-8")
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "mandante-shadow-session",
        "cwd": str(workspace),
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "tool_use_id": "toolu_shadow",
    }
    log = tmp_path / "events.jsonl"
    done = run(
        "hook",
        "--log",
        log,
        "--state-dir",
        tmp_path / "state",
        cwd=workspace,
        stdin=json.dumps(payload),
        flags=flags,
    )
    assert (done.returncode, done.stdout) == (0, ""), done.stderr
    assert "MANDANTE-SHADOW" not in done.stderr
    assert len(log.read_text(encoding="utf-8").splitlines()) >= 1


def test_hook_passes_its_arguments_to_the_sensor(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[list[str]] = []
    fake = types.ModuleType("mandante.sources.hook")
    fake.main = lambda argv: seen.append(argv) or 0  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mandante.sources.hook", fake)
    monkeypatch.setattr(mandante.sources, "hook", fake, raising=False)
    assert cli.main(["hook", "--state-dir", "s", "--help"]) == 0
    assert seen == [["--state-dir", "s", "--help"]]
    assert capsys.readouterr() == ("", "")


def test_rules_list_and_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["rules", "list"]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert len(rows) == 15
    assert rows[0].split()[:4] == ["MDT-001", "100401", "medium", "rule"]
    assert any(row.split()[:4] == ["MDT-101", "100421", "high", "correlation"] for row in rows)
    assert cli.main(["rules", "check"]) == 0
    assert capsys.readouterr().out == "13 rules and 2 correlations load cleanly\n"


def test_rules_check_reports_every_problem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.yml").write_text("title: no id or detection\n", encoding="utf-8")
    assert cli.main(["rules", "check", str(tmp_path)]) == 1
    assert "broken.yml" in capsys.readouterr().err
