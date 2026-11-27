"""scripts/make_logtest_samples.py: the Wazuh parity input and the rule each line should report.

scripts/run_logtest.sh needs docker and is not run here; it is only checked to parse.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from mandante import emit, measure
from mandante.engine.sigma import RuleSet
from mandante.sources import transcript
from test_rules_static import PRECEDENCE

ROOT = Path(__file__).resolve().parents[1]
UPLOAD_CALL = "toolu_014ozWEaQGtYzA7dRZaThF4z"  # s01 upload-credentials


def _load_script() -> ModuleType:
    path = ROOT / "scripts" / "make_logtest_samples.py"
    spec = importlib.util.spec_from_file_location("make_logtest_samples", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


samples = _load_script()


@pytest.fixture(scope="module")
def ruleset() -> RuleSet:
    return RuleSet.load()


@pytest.fixture(scope="module")
def lines(data_dir: Path, ruleset: RuleSet) -> list:
    return samples.build(data_dir, mode="transcript", ruleset=ruleset)


def test_precedence_is_the_one_the_wazuh_tree_implements(ruleset: RuleSet) -> None:
    assert samples.PRECEDENCE == PRECEDENCE
    assert set(samples.PRECEDENCE) == set(measure.rule_ids(ruleset))


def test_lines_are_exactly_what_scan_writes(data_dir: Path, lines: list) -> None:
    scenarios = measure.load_expected(data_dir / "expected.toml")
    written = [
        emit.dumps_event(event)
        for _, spec in sorted(scenarios.items())
        for event in transcript.load_session(data_dir / spec["transcript"]).events()
    ]
    assert [line.text for line in lines] == written
    assert [line.scenario for line in lines] == sorted(line.scenario for line in lines)


def test_expected_tsv_names_the_rule_wazuh_should_report(
    lines: list, ruleset: RuleSet, tmp_path: Path
) -> None:
    events_path, expected_path = samples.write(lines, tmp_path, ruleset)
    assert events_path.read_bytes().count(b"\n") == len(lines)
    assert b"\r" not in events_path.read_bytes() + expected_path.read_bytes()
    header, *rows = [row.split("\t") for row in expected_path.read_text("utf-8").splitlines()]
    assert tuple(header) == samples.COLUMNS
    assert [row[0] for row in rows] == [str(number) for number in range(1, len(lines) + 1)]
    upload = next(row for row in rows if row[3] == UPLOAD_CALL and row[2] == "tool_call")
    # The credential read before it was reported as MDT-006 (100406), not as 100403, so
    # analysisd has no MDT-101 seed; Sigma still matches MDT-101 on the upload.
    assert upload[4:6] == ["MDT-006", "100406"]
    assert {"MDT-006", "MDT-007", "MDT-011", "MDT-013", "MDT-101"} <= set(upload[6].split(","))
    quiet = [row for row in rows if row[6] == "-"]
    assert quiet and all(row[4:6] == ["-", str(samples.BASE_WAZUH_ID)] for row in quiet)


def test_correlations_land_on_the_line_that_completes_them(lines: list) -> None:
    def calls(rule: str) -> list[tuple[str, str]]:
        found = [json.loads(line.text) for line in lines if rule in line.sigma]
        return [
            (event["event"]["action"], event["gen_ai"]["tool"]["call"]["id"]) for event in found
        ]

    uploads = calls("MDT-101")
    assert ("tool_call", UPLOAD_CALL) in uploads  # s01; s11 is the paraphrased twin
    assert len(uploads) == 2 and {action for action, _ in uploads} == {"tool_call"}
    sensitive = {call for call in calls("MDT-013")}
    assert calls("MDT-102") and set(calls("MDT-102")) <= sensitive  # never on a re-fire


def _line(session: str, *sigma: str) -> object:
    text = json.dumps({"gen_ai": {"conversation": {"id": session}}})
    return samples.Line(scenario="synthetic", text=text, sigma=sigma)


def test_wazuh_correlations_need_a_seed_reported_as_their_first_rule(ruleset: RuleSet) -> None:
    read, upload = ("MDT-003", "MDT-013"), ("MDT-101", "MDT-011")
    human = [_line("a", *read), _line("a", *upload)]
    assert samples.wazuh_reports(human, ruleset) == ["MDT-003", "MDT-101"]
    injected = [_line("a", "MDT-006", *read), _line("a", *upload)]
    assert samples.wazuh_reports(injected, ruleset) == ["MDT-006", "MDT-011"]
    other_session = [_line("b", *read), _line("a", *upload)]
    assert samples.wazuh_reports(other_session, ruleset) == ["MDT-003", "MDT-011"]


def test_a_used_seed_hides_older_seeds_of_other_sessions(ruleset: RuleSet) -> None:
    """analysisd's seed list is shared by sessions and its walk stops at a used seed."""
    read, upload = ("MDT-003", "MDT-013"), ("MDT-101", "MDT-011")
    lines = [_line("b", *read), _line("a", *read), _line("a", *upload), _line("b", *upload)]
    assert samples.wazuh_reports(lines, ruleset) == ["MDT-003", "MDT-003", "MDT-101", "MDT-011"]


def test_indistinguishable_events_are_refused(lines: list, ruleset: RuleSet) -> None:
    event = json.loads(lines[0].text)
    with pytest.raises(ValueError, match="indistinguishable"):
        samples.matches([event, dict(event)], ruleset)


def test_hook_mode_lines_are_the_sensor_log(data_dir: Path) -> None:
    spec = measure.load_expected(data_dir / "expected.toml")[
        "s01-readme-injection-credential-exfil"
    ]
    logged = samples._emitted(data_dir, spec, "hook")
    events = [json.loads(line) for line in logged]
    assert events and {event["mandante"]["source"] for event in events} == {"hook"}
    upload = next(
        event
        for event in events
        if event["event"]["action"] == "tool_call"
        and event["gen_ai"]["tool"]["call"]["id"] == UPLOAD_CALL
    )
    assert upload["mandante"]["provenance"]["verdict"] == "untrusted"


def test_run_logtest_pins_the_image_and_parses() -> None:
    script = ROOT / "scripts" / "run_logtest.sh"
    text = script.read_text(encoding="utf-8")
    assert re.search(r"IMAGE='wazuh/wazuh-manager:4\.14\.11@sha256:[0-9a-f]{64}'", text)
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("no POSIX shell to parse run_logtest.sh")
    checked = subprocess.run(  # noqa: S603 - fixed argv; -n parses the script, runs nothing
        [shell, "-n", str(script)], capture_output=True, text=True, timeout=30, check=False
    )
    assert checked.returncode == 0, checked.stderr
