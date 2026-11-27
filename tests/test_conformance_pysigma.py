"""Differential test: mandante's engine and pySigma 2.1.2's SigmaMatcher must agree exactly.

Every rule in tests/data/engine_rules (written to exercise each supported construct) and in
src/mandante/rules is evaluated by both engines over tests/data/engine_events.jsonl, systematic
variants of those events, and the events the committed fixtures produce. Base rules are compared
rule by rule and event by event; correlations by which correlation fired on which event, with
both engines fed the same events (pySigma in time order, mandante in file order). docs/engine.md
explains how each construct is made to agree, or why it is refused at load time.
"""

from __future__ import annotations

import functools
import json
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

# pySigma is a pinned dev dependency: without it this test fails instead of skipping, so a
# missing install can never pass for agreement.
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.rule import SigmaRule

from mandante import measure, model
from mandante.engine import detection, sigma
from mandante.sources import transcript

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data"
RULE_SETS = {
    "engine": DATA / "engine_rules",
    "packaged": ROOT / "src" / "mandante" / "rules",
}
# Fields a variant never changes: routing, ordering, grouping and the event's identity.
_FIXED = frozenset(
    {
        model.F_TIMESTAMP,
        model.F_EVENT_ACTION,
        model.F_EVENT_SEQUENCE,
        model.F_GEN_AI_CONVERSATION_ID,
    }
)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


# --- Inputs --------------------------------------------------------------------------------


def _rule_files(name: str) -> list[Path]:
    files = sorted(RULE_SETS[name].glob("*.yml"))
    assert files, f"no rules in {RULE_SETS[name]}"
    return files


def _jsonl_events() -> list[dict[str, object]]:
    lines = (DATA / "engine_events.jsonl").read_text(encoding="utf-8").splitlines()
    return [model.flatten(json.loads(line)) for line in lines if line.strip()]


def _map_strings(flat: Mapping[str, object], change: Callable[[str], str]) -> dict[str, object]:
    def convert(value: object) -> object:
        if isinstance(value, str):
            return change(value)
        if isinstance(value, list):
            return [convert(item) for item in value]
        return value

    return {key: value if key in _FIXED else convert(value) for key, value in flat.items()}


def _retyped(flat: Mapping[str, object]) -> dict[str, object]:
    """Numbers as text, digits as numbers, lists as text, text as one-element lists."""

    def convert(value: object) -> object:
        if isinstance(value, bool):
            return str(value).lower()
        if isinstance(value, int | float):
            return str(value)
        if isinstance(value, str):
            return int(value) if value.isdigit() else [value]
        if isinstance(value, list):
            return str(value[0]) if len(value) == 1 else ", ".join(map(str, value))
        return value

    return {key: value if key in _FIXED else convert(value) for key, value in flat.items()}


def _thinned(flat: Mapping[str, object]) -> dict[str, object]:
    """Every other field that a variant may change, removed."""
    optional = sorted(key for key in flat if key not in _FIXED)
    dropped = set(optional[::2])
    return {key: value for key, value in flat.items() if key not in dropped}


def _variants(flat: dict[str, object]) -> Iterator[dict[str, object]]:
    yield flat
    yield _map_strings(flat, str.swapcase)
    yield _map_strings(flat, lambda text: text + "\n")
    yield _map_strings(flat, lambda text: "\n" + text)
    yield _retyped(flat)
    yield _thinned(flat)


def _numbered(events: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """Give every event a unique event.sequence, so an alert names the event that fired it."""
    numbered = []
    for index, event in enumerate(events):
        event = dict(event)
        event[model.F_EVENT_SEQUENCE] = index
        numbered.append(event)
    return numbered


@pytest.fixture(scope="module")
def generated_events() -> list[dict[str, object]]:
    return _numbered(variant for flat in _jsonl_events() for variant in _variants(flat))


# --- The two engines -----------------------------------------------------------------------


def _pysigma_collection(files: list[Path]) -> SigmaCollection:
    return SigmaCollection.merge(
        SigmaCollection.from_yaml(path.read_text(encoding="utf-8"), resolve_references=False)
        for path in files
    )


def _micros(flat: Mapping[str, object]) -> int:
    moment = sigma.event_time(flat)
    assert moment is not None, f"conformance events need a valid @timestamp: {flat!r:.200}"
    return moment[1]


def _pysigma_event(flat: dict[str, object]) -> Event:
    try:
        category: str | None = model.logsource_category(flat)
    except ValueError:
        category = None
    return Event(
        timestamp=_EPOCH + timedelta(microseconds=_micros(flat)),
        logsource=EventLogSource(category=category, product=model.LOGSOURCE_PRODUCT),
        data=flat,
        raw=detection.keyword_text(flat),
    )


class Comparison:
    """Both engines over one rule set and one event list, with every difference collected."""

    def __init__(self, files: list[Path], events: list[dict[str, object]]) -> None:
        self.ruleset = sigma.RuleSet.load(files)
        self.events = events
        self.collection = _pysigma_collection(files)
        self.pysigma_events = [_pysigma_event(flat) for flat in events]
        self.engine = sigma.Engine(self.ruleset)
        self.matches: dict[str, set[int]] = {rule.name: set() for rule in self.ruleset.rules}
        self.pysigma_errors: dict[tuple[str, int], str] = {}
        self.differences: list[str] = []
        self._compare_base_rules()

    def _compare_base_rules(self) -> None:
        matchers = {
            rule.name: SigmaMatcher(SigmaCollection([rule], resolve_references=False))
            for rule in self.collection.rules
            if isinstance(rule, SigmaRule)
        }
        assert set(matchers) == set(self.matches), "both engines must load the same rules"
        for index, (flat, event) in enumerate(zip(self.events, self.pysigma_events, strict=True)):
            ours = {rule.name for rule in self.engine.match(flat)}
            for name in ours:
                self.matches[name].add(index)
            for name, matcher in matchers.items():
                try:
                    theirs = bool(matcher.match(event))
                except TypeError as exc:  # pySigma compares a non-number with gt/lt
                    self.pysigma_errors[(name, index)] = str(exc)
                    continue
                if theirs != (name in ours):
                    self.differences.append(
                        f"{name}: pySigma {theirs}, mandante {name in ours} on {flat!r:.300}"
                    )

    def correlation_hits(self) -> tuple[Counter[tuple[str, int]], Counter[tuple[str, int]]]:
        """(pySigma, mandante) firings as (correlation name, event.sequence) counts.

        Both engines see the same events: none that pySigma fails on, which are a base rule's
        TypeError and a list in a group-by field (pySigma cannot hash it; mandante groups by
        its JSON text, covered in test_engine_correlation.py).
        """
        group_fields = {name for item in self.ruleset.correlations for name in item.group_by}
        failing = {index for _, index in self.pysigma_errors} | {
            index
            for index, flat in enumerate(self.events)
            if any(isinstance(flat.get(name), list | dict) for name in group_fields)
        }
        clean = [index for index in range(len(self.events)) if index not in failing]
        theirs: Counter[tuple[str, int]] = Counter()
        matcher = SigmaMatcher(self.collection)
        for index in sorted(clean, key=lambda i: (_micros(self.events[i]), i)):
            for match in matcher.match(self.pysigma_events[index]):
                if isinstance(match.rule, SigmaCorrelationRule):
                    theirs[(match.rule.name, index)] += 1
        ours: Counter[tuple[str, int]] = Counter()
        events = (self.events[index] for index in clean)
        for alert in self.engine.run(events, pysigma_refires=True):
            mandante_fields = alert["mandante"]
            if "correlation" in mandante_fields:
                trigger = mandante_fields["matched_event"][model.F_EVENT_SEQUENCE]
                ours[(alert["rule"]["name"], trigger)] += 1
        return theirs, ours


def _assert_agree(comparison: Comparison) -> None:
    assert not comparison.differences, "\n".join(comparison.differences[:20])
    rules = {rule.name: rule for rule in comparison.ruleset.rules}
    for (name, _), message in comparison.pysigma_errors.items():
        # The documented divergence: pySigma raises where mandante answers "no match".
        assert "not supported between instances" in message, message
        keys = list(_detection_keys(rules[name].raw["detection"]))
        assert any(f"|{op}" in key for key in keys for op in ("gt", "lt")), (name, message)
    theirs, ours = comparison.correlation_hits()
    assert ours == theirs, f"pySigma only: {theirs - ours}; mandante only: {ours - theirs}"


def _detection_keys(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _detection_keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _detection_keys(item)


# --- Tests ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def engine_comparison(generated_events: list[dict[str, object]]) -> Comparison:
    return Comparison(_rule_files("engine"), generated_events)


def test_engine_rules_agree_with_pysigma(engine_comparison: Comparison) -> None:
    _assert_agree(engine_comparison)


def test_engine_rules_are_not_vacuous(engine_comparison: Comparison) -> None:
    # Each test rule must both match and miss somewhere, or it proves nothing about agreement.
    total = len(engine_comparison.events)
    for name, indexes in engine_comparison.matches.items():
        assert 0 < len(indexes) < total, f"{name} matched {len(indexes)} of {total} events"
    _, fired = engine_comparison.correlation_hits()
    names = {name for name, _ in fired}
    assert names == {item.name for item in engine_comparison.ruleset.correlations}


def test_packaged_rules_agree_with_pysigma(generated_events: list[dict[str, object]]) -> None:
    _assert_agree(Comparison(_rule_files("packaged"), generated_events))


@functools.cache
def _transcript_events() -> tuple[dict[str, object], ...]:
    root = DATA / "transcripts"  # a projects root: <scenario>/<session>.jsonl
    events = tuple(
        model.flatten(event)
        for session in transcript.iter_sessions([root])
        for event in session.events()
    )
    assert events, "the transcript fixtures produced no events"
    return events


@functools.cache
def _hook_events() -> tuple[dict[str, object], ...]:
    """What the sensor writes for every hook fixture, read back from its log."""
    paths = sorted((DATA / "hooks").glob("*.jsonl"))  # one hook payload per line
    events = tuple(model.flatten(event) for path in paths for event in measure.replay_hooks(path))
    assert events, "the hook fixtures produced no events"
    return events


_FIXTURES: dict[str, Callable[[], tuple[dict[str, object], ...]]] = {
    "transcripts": _transcript_events,
    "hooks": _hook_events,
}


@pytest.mark.parametrize("fixtures", sorted(_FIXTURES))
@pytest.mark.parametrize("rule_set", sorted(RULE_SETS))
def test_fixture_events_agree_with_pysigma(rule_set: str, fixtures: str) -> None:
    _assert_agree(Comparison(_rule_files(rule_set), _numbered(_FIXTURES[fixtures]())))


# --- Load parity --------------------------------------------------------------------------------

_LOAD_RULE = """
title: Load parity probe
id: 9b0c6f8e-6a8f-4f3e-9a51-7d6f1d0c0a01
name: load_parity_probe
date: 2026-11-26
level: low
logsource: {{product: ai_coding_agent, category: agent_tool_call}}
detection:
    sel:
        gen_ai.tool.name: Bash
    filter:
        mandante.provenance.untrusted: true
    condition: "sel{space}and not filter"
mandante:
    rule_id: MDT-939
    wazuh_id: 190939
    mitigation: {{action: t, residual_gap: t, detect: t}}
"""


def _pysigma_parses(text: str) -> bool:
    """Whether pySigma parses the rule's conditions (from_yaml alone parses them lazily)."""
    try:
        collection = SigmaCollection.from_yaml(text, collect_errors=False)
        for rule in collection.rules:
            for parsed in rule.detection.parsed_condition:
                parsed.parse()
    except Exception:  # noqa: BLE001 - any pySigma error means "does not load"
        return False
    return True


@pytest.mark.parametrize("space", [" ", "\\t", "\\u00a0", "\\u2003", "\\v", "\\x1c", "\\u2028"])
def test_a_condition_loads_in_mandante_exactly_when_it_loads_in_pysigma(space: str) -> None:
    text = _LOAD_RULE.format(space=space)
    try:
        sigma.RuleSet.parse([("probe.yml", text)])
    except sigma.RuleError:
        loads = False
    else:
        loads = True
    assert loads == _pysigma_parses(text)
