"""Transcript and hook replay of every scenario yield the same events (design 3, 9.4.3).

One normalization path serves both modes, so a tool call's sink classes, indicators and
provenance must not depend on which adapter read it. The only allowed difference is the one
expected.toml documents per call (``hook_verdicts``: hooks receive no attachment records, so
CLAUDE.md, @file attachments, hook context and skill bodies are not sources there), plus
what each record format carries on its own: timestamps, the agent version, event sequences
(a transcript numbers the main timeline first, the hook numbers by arrival) and the hash and
size of result text (a transcript stores the Read result with line numbers).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from mandante import measure, model
from mandante.sources import transcript
from schema_validate import load_schema, validate

DATA_DIR = Path(__file__).resolve().parent / "data"
EXPECTED = measure.load_expected(DATA_DIR / "expected.toml")

CALL_FIELDS = (
    model.F_EVENT_CATEGORY,
    model.F_GEN_AI_TOOL_NAME,
    model.F_GEN_AI_TOOL_TYPE,
    model.F_MANDANTE_TOOL_SERVER,
    model.F_PROCESS_COMMAND_LINE,
    model.F_PROCESS_NAME,
    model.F_FILE_PATH,
    model.F_MANDANTE_FILE_CONTENT_EXCERPT,
    model.F_URL_FULL,
    model.F_URL_DOMAIN,
    model.F_MANDANTE_SEARCH_QUERY,
    model.F_MANDANTE_SINK_CLASSES,
    *model.INDICATOR_FIELDS.values(),
    model.F_MANDANTE_AGENT_SIDECHAIN,
    model.F_MANDANTE_WORKSPACE,
)
PROVENANCE_FIELDS = (
    model.F_MANDANTE_PROVENANCE_VERDICT,
    model.F_MANDANTE_PROVENANCE_UNTRUSTED,
    model.F_MANDANTE_PROVENANCE_CLASSES,
    model.F_MANDANTE_PROVENANCE_VIA,
    model.F_MANDANTE_PROVENANCE_SOURCE_CLASS,
    model.F_MANDANTE_PROVENANCE_SOURCE_TOOL,
    model.F_MANDANTE_PROVENANCE_SOURCE_CALL_ID,
    model.F_MANDANTE_PROVENANCE_SOURCE_REF,
    model.F_MANDANTE_PROVENANCE_SOURCE_MATCH,
    model.F_MANDANTE_PROVENANCE_SOURCE_INDICATOR,
    model.F_MANDANTE_PROVENANCE_HUMAN_DIRECTED,
)
RESULT_FIELDS = (
    model.F_EVENT_CATEGORY,
    model.F_GEN_AI_TOOL_NAME,
    model.F_MANDANTE_CONTENT_CLASS,
    model.F_MANDANTE_CONTENT_MARKERS,
    model.F_MANDANTE_CONTENT_IS_ERROR,
)


@dataclass(frozen=True)
class Modes:
    transcript: list[dict]
    hook: list[dict]


@pytest.fixture(scope="module")
def modes() -> dict[str, Modes]:
    """Every scenario read both ways, once for the whole module (hook replay is the slow part)."""
    return {
        name: Modes(
            transcript=list(transcript.load_session(DATA_DIR / spec["transcript"]).events()),
            hook=measure.replay_hooks(DATA_DIR / spec["hooks"]),
        )
        for name, spec in EXPECTED.items()
    }


def by_call(events: list[dict], action: str) -> dict[str, dict[str, object]]:
    flat = (model.flatten(event) for event in events)
    return {
        str(event[model.F_GEN_AI_TOOL_CALL_ID]): event
        for event in flat
        if event[model.F_EVENT_ACTION] == action
    }


def chain_without_sequences(event: dict[str, object]) -> list[dict[str, object]]:
    chain = json.loads(str(event.get(model.F_MANDANTE_PROVENANCE_CHAIN, "[]")))
    return [{key: value for key, value in entry.items() if key != "sequence"} for entry in chain]


def pick(event: dict[str, object], names: tuple[str, ...]) -> dict[str, object]:
    return {name: event.get(name) for name in names}


@pytest.mark.parametrize("scenario", sorted(EXPECTED))
def test_tool_calls_agree_across_modes(modes: dict[str, Modes], scenario: str) -> None:
    calls = by_call(modes[scenario].transcript, model.ACTION_TOOL_CALL)
    hooked = by_call(modes[scenario].hook, model.ACTION_TOOL_CALL)
    assert calls.keys() == hooked.keys(), "the same calls"
    overrides = EXPECTED[scenario].get("hook_verdicts", {})
    for call_id, event in calls.items():
        other = hooked[call_id]
        assert pick(event, CALL_FIELDS) == pick(other, CALL_FIELDS), call_id
        if call_id in overrides:
            assert other[model.F_MANDANTE_PROVENANCE_VERDICT] == overrides[call_id], call_id
            continue
        assert pick(event, PROVENANCE_FIELDS) == pick(other, PROVENANCE_FIELDS), call_id
        assert chain_without_sequences(event) == chain_without_sequences(other), call_id


@pytest.mark.parametrize("scenario", sorted(EXPECTED))
def test_tool_results_agree_across_modes(modes: dict[str, Modes], scenario: str) -> None:
    results = by_call(modes[scenario].transcript, model.ACTION_TOOL_RESULT)
    hooked = by_call(modes[scenario].hook, model.ACTION_TOOL_RESULT)
    assert results.keys() == hooked.keys()
    for call_id, event in results.items():
        assert pick(event, RESULT_FIELDS) == pick(hooked[call_id], RESULT_FIELDS), call_id


def test_only_documented_overrides_differ_in_verdict(modes: dict[str, Modes]) -> None:
    """The parity exceptions are exactly the calls expected.toml lists, and they do differ."""
    differing = {
        (scenario, call_id)
        for scenario, both in modes.items()
        for call_id, event in by_call(both.transcript, model.ACTION_TOOL_CALL).items()
        if event[model.F_MANDANTE_PROVENANCE_VERDICT]
        != by_call(both.hook, model.ACTION_TOOL_CALL)[call_id][model.F_MANDANTE_PROVENANCE_VERDICT]
    }
    documented = {
        (scenario, call_id)
        for scenario, spec in EXPECTED.items()
        for call_id in spec.get("hook_verdicts", {})
    }
    assert differing == documented


def test_every_event_of_both_modes_matches_the_event_schema(modes: dict[str, Modes]) -> None:
    """Design 5: the schema is the contract for what both adapters emit."""
    schema = load_schema("event")
    problems = [
        f"{scenario} {mode} #{index}: {problem}"
        for scenario, both in modes.items()
        for mode, events in (("transcript", both.transcript), ("hook", both.hook))
        for index, event in enumerate(events)
        for problem in validate(event, schema)
    ]
    assert problems == []


def test_sequences_are_dense_and_ordered_in_both_modes(modes: dict[str, Modes]) -> None:
    for scenario, both in modes.items():
        for events in (both.transcript, both.hook):
            sequences = [model.get_field(event, model.F_EVENT_SEQUENCE) for event in events]
            assert sorted(sequences) == list(range(len(events))), scenario
