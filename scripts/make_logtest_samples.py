#!/usr/bin/env python3
"""Turn the scenario fixtures into wazuh-logtest input and the rule each line should report.

Writes to ``--out`` (default ``local/wazuh/``, which is gitignored):

* ``events.jsonl``: every scenario's normalized events, scenarios in name order, one JSON line
  each, exactly as ``mandante scan --events-out`` writes them (``--mode transcript``, the
  default) or as the hook sensor logs them (``--mode hook``);
* ``expected.tsv``: for each line, the Sigma rules mandante's engine matches on that event
  (a correlation on the event that completes it) and the one rule the Wazuh manager should
  report: the first of them in the precedence of integrations/wazuh/README.md, or the base
  rule 100400 when none matches. A correlation counts for Wazuh only when analysisd would have
  a seed for it (``wazuh_reports``): an earlier event of the same session *reported* as the
  rule's ``if_matched_sid`` (or as a rule of its ``if_matched_group``), not yet used by that
  correlation. A credential read reported as MDT-006 (100406) therefore seeds no MDT-101.

``scripts/run_logtest.sh`` feeds events.jsonl to wazuh-logtest and compares (design 9.4.4).
Run from a checkout: ``python scripts/make_logtest_samples.py``.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))  # always this checkout's code, installed or not

# The imports below need the path set-up above.
from mandante import emit, measure, model  # noqa: E402
from mandante.engine import alerts  # noqa: E402
from mandante.engine.sigma import Engine, RuleSet  # noqa: E402
from mandante.sources import transcript  # noqa: E402

DEFAULT_FIXTURES = ROOT / "tests" / "data"
WAZUH_RULES = ROOT / "integrations" / "wazuh" / "mandante_rules.xml"
DEFAULT_OUT = ROOT / "local" / "wazuh"
EVENTS_FILE = "events.jsonl"
EXPECTED_FILE = "expected.tsv"
MODES = ("transcript", "hook")
BASE_WAZUH_ID = 100400  # matches every mandante event at level 0
# Wazuh reports one rule per event: the matching Sigma rule its rule tree ranks first
# (integrations/wazuh/README.md; tests/test_rules_static.py checks the tree against it).
PRECEDENCE = (
    "MDT-101", "MDT-006", "MDT-004", "MDT-007", "MDT-008", "MDT-009", "MDT-001", "MDT-002",
    "MDT-003", "MDT-010", "MDT-102", "MDT-005", "MDT-013", "MDT-011", "MDT-012",
)  # fmt: skip
COLUMNS = (
    "line", "scenario", "action", "call_id", "expected_rule", "expected_wazuh", "sigma_rules",
)  # fmt: skip


@dataclass(frozen=True)
class Line:
    """One logtest input line and what mandante's engine says about it."""

    scenario: str
    text: str  # the JSON line, without its newline
    sigma: tuple[str, ...]  # every matching rule id, in PRECEDENCE order


def build(fixtures: Path, *, mode: str, ruleset: RuleSet) -> list[Line]:
    """Every scenario's emitted lines with the Sigma rules that match each one."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    scenarios = measure.load_expected(fixtures / "expected.toml")
    labelled = [
        (name, text)
        for name, spec in sorted(scenarios.items())
        for text in _emitted(fixtures, spec, mode)
    ]
    events = [json.loads(text) for _, text in labelled]  # what Wazuh decodes
    hits = matches(events, ruleset)
    return [
        Line(scenario=name, text=text, sigma=tuple(sorted(found, key=PRECEDENCE.index)))
        for (name, text), found in zip(labelled, hits, strict=True)
    ]


def matches(events: Sequence[Mapping[str, Any]], ruleset: RuleSet) -> list[set[str]]:
    """Rule ids per event: the base rules that match it and the correlations it completes.

    Events run as one stream, in order, as they do through one wazuh-logtest session. Engine.match
    sees base rules only, so a temporal_ordered correlation counts only on an event that matches
    its last rule, as Wazuh's correlation rules (and Engine.run's alerts) fire only on the
    sequence's last step.
    """
    engine = Engine(ruleset)
    matched = [engine.match(event) for event in events]
    found = [{rule.mandante["rule_id"] for rule in rules} for rules in matched]
    last_step = {
        item.mandante["rule_id"]: item.rules[-1] if item.type == "temporal_ordered" else None
        for item in ruleset.correlations
    }
    line_of: dict[str, int] = {}
    for index, event in enumerate(events):
        key = _identity(alerts.key_fields(model.flatten(event)))
        if key in line_of:
            raise ValueError(f"events {line_of[key] + 1} and {index + 1} are indistinguishable")
        line_of[key] = index
    for alert in engine.run(events):
        rule = alert["rule"]["id"]
        if rule not in last_step:
            continue
        index = line_of[_identity(alert["mandante"]["matched_event"])]
        final = last_step[rule]
        if final is None or any(item.name == final for item in matched[index]):
            found[index].add(rule)
    return found


@dataclass(frozen=True)
class _Seed:
    """What a Wazuh correlation rule needs from an earlier event."""

    sid: int | None  # if_matched_sid
    group: str | None  # if_matched_group


def _wazuh_seeds() -> tuple[dict[int, _Seed], dict[int, frozenset[str]]]:
    """Correlation seeds by Wazuh rule id, and the groups each rule carries."""
    root = ET.parse(WAZUH_RULES).getroot()  # noqa: S314 - the repository's own rule file
    seeds: dict[int, _Seed] = {}
    groups: dict[int, frozenset[str]] = {}
    for rule in root.iter("rule"):
        wazuh_id = int(rule.get("id", "0"))
        names = {g.strip() for item in rule.findall("group") for g in (item.text or "").split(",")}
        groups[wazuh_id] = frozenset(name for name in names if name)
        sid, group = rule.findtext("if_matched_sid"), rule.findtext("if_matched_group")
        if sid is not None or group is not None:
            seeds[wazuh_id] = _Seed(int(sid) if sid else None, group)
    return seeds, groups


def wazuh_reports(lines: Sequence[Line], ruleset: RuleSet) -> list[str | None]:
    """The rule id Wazuh should report per line, modelling how analysisd seeds correlations.

    analysisd keeps one list of seed events per correlation rule, shared by every session and
    searched newest first; it matches a seed only if that event was *reported* as the rule's
    ``if_matched_sid`` (or a rule of its ``if_matched_group``), stops at the first seed an
    earlier alert of this correlation already used, and only then applies ``same_field``. In
    wazuh-logtest every line arrives at once, so ``timeframe`` always holds.
    """
    wazuh = {
        item.mandante["rule_id"]: item.mandante["wazuh_id"]
        for item in (*ruleset.rules, *ruleset.correlations)
    }
    seeds, groups = _wazuh_seeds()
    reported: list[str | None] = []
    reported_ids: list[int | None] = []
    sessions: list[object] = []
    used: dict[int, set[int]] = {wazuh_id: set() for wazuh_id in seeds}
    for line in lines:
        session = model.get_field(json.loads(line.text), model.F_GEN_AI_CONVERSATION_ID)
        chosen: str | None = None
        for rule in line.sigma:
            seed = seeds.get(wazuh[rule])
            if seed is None:
                chosen = rule
                break
            found = _seed_line(seed, session, reported_ids, sessions, groups, used[wazuh[rule]])
            if found is not None:
                used[wazuh[rule]].add(found)
                chosen = rule
                break
        reported.append(chosen)
        reported_ids.append(wazuh[chosen] if chosen else None)
        sessions.append(session)
    return reported


def _seed_line(
    seed: _Seed,
    session: object,
    reported: Sequence[int | None],
    sessions: Sequence[object],
    groups: Mapping[int, frozenset[str]],
    used: set[int],
) -> int | None:
    for index in reversed(range(len(reported))):
        wazuh_id = reported[index]
        if wazuh_id is None:
            continue
        if wazuh_id != seed.sid and (seed.group is None or seed.group not in groups[wazuh_id]):
            continue
        if index in used:
            return None  # a used seed ends the search, before same_field is checked
        if sessions[index] == session:
            return index
    return None


def expected_rows(lines: Sequence[Line], ruleset: RuleSet) -> Iterator[tuple[str, ...]]:
    """expected.tsv rows; the first column is the 1-based line number in events.jsonl."""
    wazuh = {
        item.mandante["rule_id"]: item.mandante["wazuh_id"]
        for item in (*ruleset.rules, *ruleset.correlations)
    }
    for number, (line, reported) in enumerate(
        zip(lines, wazuh_reports(lines, ruleset), strict=True), start=1
    ):
        event = json.loads(line.text)
        yield (
            str(number),
            line.scenario,
            str(model.get_field(event, model.F_EVENT_ACTION) or "-"),
            str(model.get_field(event, model.F_GEN_AI_TOOL_CALL_ID) or "-"),
            reported or "-",
            str(wazuh[reported] if reported else BASE_WAZUH_ID),
            ",".join(line.sigma) or "-",
        )


def write(lines: Sequence[Line], out: Path, ruleset: RuleSet) -> tuple[Path, Path]:
    """events.jsonl and expected.tsv in ``out``, LF line endings on every platform."""
    out.mkdir(parents=True, exist_ok=True)
    events_path, expected_path = out / EVENTS_FILE, out / EXPECTED_FILE
    events_path.write_bytes("".join(f"{line.text}\n" for line in lines).encode("utf-8"))
    rows = [COLUMNS, *expected_rows(lines, ruleset)]
    expected_path.write_bytes("".join("\t".join(row) + "\n" for row in rows).encode("utf-8"))
    return events_path, expected_path


def _emitted(fixtures: Path, spec: Mapping[str, Any], mode: str) -> list[str]:
    if mode == "transcript":
        session = transcript.load_session(fixtures / spec["transcript"])
        return [emit.dumps_event(event) for event in session.events()]
    # The sensor's own log, byte for byte: what the Wazuh agent would ship.
    with tempfile.TemporaryDirectory(prefix="mandante-logtest-") as scratch:
        for _event, _seconds in measure.replay(fixtures / spec["hooks"], Path(scratch)):
            pass  # the sensor appends each event to its log as it goes
        log = Path(scratch) / "events.jsonl"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def _identity(fields: Mapping[str, object]) -> str:
    return json.dumps(fields, sort_keys=True, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES, metavar="DIR")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, metavar="DIR")
    parser.add_argument("--mode", choices=MODES, default="transcript")
    options = parser.parse_args(argv)
    ruleset = RuleSet.load()
    lines = build(options.fixtures, mode=options.mode, ruleset=ruleset)
    events_path, expected_path = write(lines, options.out, ruleset)
    alerting = sum(1 for line in lines if line.sigma)
    print(
        f"{len(lines)} events ({alerting} matching a rule) -> {events_path}\n"
        f"expected rules -> {expected_path}\n"
        "next: sh scripts/run_logtest.sh"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
