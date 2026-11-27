from __future__ import annotations

import json
import random

import pytest

from engine_support import SESSION, correlation_text, event, rule_text
from mandante import model
from mandante.engine import alerts, correlation, sigma
from schema_validate import load_schema, validate

CRED = rule_text(
    1,
    "selection:\n    mandante.sink.classes|contains: credential_access\ncondition: selection",
    name="ai_agent_test_cred",
    level="medium",
    extra="""
    tags:
        - attack.t1552.001
    """,
)
EGRESS = rule_text(
    2,
    "selection:\n    mandante.sink.classes|contains: network_egress\ncondition: selection",
    name="ai_agent_test_egress",
    level="informational",
)
WEB = rule_text(
    3,
    "selection:\n    mandante.content.class: web\ncondition: selection",
    name="ai_agent_test_web",
    category=model.LOGSOURCE_CONTENT,
)


def engine(*documents: str, min_level: str = "informational") -> sigma.Engine:
    ruleset = sigma.RuleSet.parse([("test.yml", "---\n".join(documents))])
    return sigma.Engine(ruleset, min_level=min_level)


def cred(seconds: float, sequence: int, **fields: object) -> dict[str, object]:
    return event(
        seconds,
        mandante__sink__classes=["credential_access"],
        event__sequence=sequence,
        gen_ai__tool__name="Read",
        **fields,
    )


def egress(seconds: float, sequence: int, **fields: object) -> dict[str, object]:
    return event(
        seconds,
        mandante__sink__classes=["shell_exec", "network_egress"],
        event__sequence=sequence,
        gen_ai__tool__name="Bash",
        **fields,
    )


def web(seconds: float, sequence: int, **fields: object) -> dict[str, object]:
    return event(
        seconds,
        event__action=model.ACTION_TOOL_RESULT,
        mandante__content__class="web",
        event__sequence=sequence,
        **fields,
    )


def fired(
    runner: sigma.Engine, events: list[dict[str, object]], *, pysigma_refires: bool = False
) -> list[tuple[str, int]]:
    """(correlation name, event.sequence of the trigger) for every correlation alert."""
    return [
        (alert["rule"]["name"], alert["mandante"]["matched_event"][model.F_EVENT_SEQUENCE])
        for alert in runner.run(events, pysigma_refires=pysigma_refires)
        if "correlation" in alert["mandante"]
    ]


def count_rule(number: int, condition: str, *, timespan: str = "1m", name: str = "burst") -> str:
    return correlation_text(
        number,
        kind="event_count",
        rules=["ai_agent_test_egress"],
        name=name,
        timespan=timespan,
        condition=condition,
    )


# --- event_count ---------------------------------------------------------------------------


def test_event_count_fires_on_every_match_from_the_threshold_on() -> None:
    runner = engine(EGRESS, count_rule(10, "gte: 3"))
    events = [egress(seconds, index) for index, seconds in enumerate((0, 10, 20, 30))]
    assert fired(runner, events) == [("burst", 2), ("burst", 3)]


def test_event_count_window_includes_its_boundary() -> None:
    runner = engine(EGRESS, count_rule(10, "gte: 3"))
    assert fired(runner, [egress(0, 0), egress(30, 1), egress(60, 2)]) == [("burst", 2)]
    assert fired(runner, [egress(0, 0), egress(30, 1), egress(60.001, 2)]) == []


def test_event_count_lt_fires_while_the_window_is_small() -> None:
    runner = engine(EGRESS, count_rule(10, "lt: 2"))
    events = [egress(0, 0), egress(30, 1), egress(100, 2)]
    assert fired(runner, events) == [("burst", 0), ("burst", 2)]


def test_groups_are_counted_separately() -> None:
    runner = engine(EGRESS, count_rule(10, "gte: 2"))
    events = [
        egress(0, 0),
        egress(1, 1, gen_ai__conversation__id="mandante-canary-session-2"),
        egress(2, 2, gen_ai__conversation__id="mandante-canary-session-3"),
    ]
    assert fired(runner, events) == []
    assert fired(runner, [*events, egress(3, 3)]) == [("burst", 3)]


def test_missing_and_list_group_values_still_group() -> None:
    runner = engine(EGRESS, count_rule(10, "gte: 2"))
    missing = [egress(0, 0), egress(1, 1)]
    for item in missing:
        del item[model.F_GEN_AI_CONVERSATION_ID]
    assert fired(runner, missing) == [("burst", 1)]
    listed = [
        egress(0, 0, gen_ai__conversation__id=["x"]),
        egress(1, 1, gen_ai__conversation__id=["y"]),
        egress(2, 2, gen_ai__conversation__id=["x"]),
    ]
    # pySigma raises on an unhashable group value; mandante groups by its JSON form.
    assert fired(runner, listed) == [("burst", 2)]


# --- temporal and temporal_ordered ---------------------------------------------------------


def temporal(number: int, kind: str, rules: list[str], *, timespan: str = "10m") -> str:
    return correlation_text(number, kind=kind, rules=rules, name=kind, timespan=timespan)


def test_temporal_needs_every_rule_in_any_order() -> None:
    runner = engine(
        CRED, WEB, temporal(10, "temporal", ["ai_agent_test_cred", "ai_agent_test_web"])
    )
    assert fired(runner, [web(0, 0), cred(5, 1)]) == [("temporal", 1)]
    assert fired(runner, [cred(0, 0), web(5, 1)]) == [("temporal", 1)]
    assert fired(runner, [cred(0, 0), cred(5, 1)]) == []
    assert fired(runner, [cred(0, 0), web(601, 1)]) == []


def test_temporal_ordered_needs_the_listed_order() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, temporal(10, "temporal_ordered", rules))
    assert fired(runner, [cred(0, 0), egress(5, 1)]) == [("temporal_ordered", 1)]
    assert fired(runner, [egress(0, 0), cred(5, 1)]) == []
    # pySigma fires again on every later match of either rule once the ordered run is in the
    # window; mandante alerts only on matches of the last rule, the step that completes it.
    events = [egress(0, 0), cred(5, 1), egress(9, 2), cred(12, 3)]
    assert fired(runner, events, pysigma_refires=True) == [
        ("temporal_ordered", 2),
        ("temporal_ordered", 3),
    ]
    assert fired(runner, events) == [("temporal_ordered", 2)]


def test_an_ordered_correlation_alerts_on_every_completing_step_only() -> None:
    """Read credentials, send, read another credential file: one alert, on the send."""
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, temporal(10, "temporal_ordered", rules))
    events = [cred(0, 0), egress(2, 1), cred(4, 2), egress(6, 3)]
    assert fired(runner, events) == [("temporal_ordered", 1), ("temporal_ordered", 3)]
    alerted = [
        alert["mandante"]["matched_event"][model.F_GEN_AI_TOOL_NAME]
        for alert in runner.run(events[:3])
        if "correlation" in alert["mandante"]
    ]
    assert alerted == ["Bash"]


def test_temporal_ordered_forgets_a_start_that_left_the_window() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, temporal(10, "temporal_ordered", rules))
    assert fired(runner, [cred(0, 0), egress(601, 1)]) == []
    assert fired(runner, [cred(0, 0), cred(300, 1), egress(601, 2)]) == [("temporal_ordered", 2)]


def test_three_rules_in_order() -> None:
    rules = ["ai_agent_test_web", "ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, WEB, temporal(10, "temporal_ordered", rules))
    assert fired(runner, [web(0, 0), cred(1, 1), egress(2, 2)]) == [("temporal_ordered", 2)]
    assert fired(runner, [cred(0, 0), web(1, 1), egress(2, 2)]) == []
    assert fired(runner, [web(0, 0), egress(1, 1), cred(2, 2)]) == []


def test_equal_timestamps_keep_arrival_order() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, temporal(10, "temporal_ordered", rules))
    assert fired(runner, [cred(5, 0), egress(5, 1)]) == [("temporal_ordered", 1)]
    assert fired(runner, [egress(5, 0), cred(5, 1)]) == []


def test_input_order_does_not_change_the_result() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    runner = engine(CRED, EGRESS, temporal(10, "temporal_ordered", rules), count_rule(11, "gte: 3"))
    events = [(cred if index % 3 == 0 else egress)(index * 7.5, index) for index in range(40)]
    expected = fired(runner, events)
    assert expected
    shuffled = list(events)
    random.Random(7).shuffle(shuffled)  # noqa: S311 - seeded test data, not secrets
    assert fired(runner, shuffled) == expected


# --- What run() emits ----------------------------------------------------------------------


def test_generate_decides_whether_referenced_rules_alert_alone() -> None:
    silent = temporal(10, "temporal", ["ai_agent_test_cred", "ai_agent_test_web"])
    events = [cred(0, 0), web(1, 1)]
    names = [alert["rule"]["name"] for alert in engine(CRED, WEB, silent).run(events)]
    assert names == ["temporal"]
    generating = silent.replace("level: high", "level: high\ngenerate: true")
    names = [alert["rule"]["name"] for alert in engine(CRED, WEB, generating).run(events)]
    assert names == ["ai_agent_test_cred", "ai_agent_test_web", "temporal"]


def test_min_level_filters_output_but_not_correlation_input() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    ordered = temporal(10, "temporal_ordered", rules).replace(
        "level: high", "generate: true\nlevel: high"
    )
    runner = engine(CRED, EGRESS, ordered, min_level="high")
    alerts_out = list(runner.run([cred(0, 0), egress(1, 1)]))
    assert [alert["rule"]["name"] for alert in alerts_out] == ["temporal_ordered"]


def test_events_without_a_valid_timestamp_alert_but_never_correlate() -> None:
    rules = ["ai_agent_test_cred", "ai_agent_test_egress"]
    ordered = temporal(10, "temporal_ordered", rules).replace(
        "level: high", "generate: true\nlevel: high"
    )
    runner = engine(CRED, EGRESS, ordered)
    broken = cred(0, 0)
    broken[model.F_TIMESTAMP] = "not a time"
    out = list(runner.run([broken, egress(1, 1)]))
    assert [alert["rule"]["name"] for alert in out] == [
        "ai_agent_test_cred",
        "ai_agent_test_egress",
    ]
    assert out[0]["@timestamp"] == alerts.UNKNOWN_TIME


def test_run_skips_events_it_cannot_read() -> None:
    runner = engine(CRED)
    colliding = {"mandante": {"sink": {"classes": ["credential_access"]}}, "mandante.sink": 1}
    deep: dict[str, object] = {}
    node = deep
    for _ in range(5000):  # deeper than the recursion limit
        node["x"] = {}
        node = node["x"]  # type: ignore[assignment]
    events = [None, "text", colliding, deep, cred(0, 0)]
    out = list(runner.run(events))  # type: ignore[arg-type]
    assert len(out) == 1
    with pytest.raises(ValueError, match="appears twice"):
        runner.match({"a": {"b": 1}, "a.b": 2})


# --- Alert documents -----------------------------------------------------------------------


def test_rule_alerts_follow_the_alert_schema() -> None:
    full = CRED.replace(
        "    mitigation: {action: act, residual_gap: gap, detect: look}\n",
        "    mitigation: {action: act, residual_gap: gap, detect: look}\n"
        "    attack:\n"
        "        - {id: T1552.001, name: Credentials In Files, tactic_id: TA0006,"
        " tactic: Credential Access}\n"
        "        - {id: T1552.001, name: Credentials In Files, tactic_id: TA0009,"
        " tactic: Collection}\n"
        "        - {id: T1555.003, name: Credentials from Web Browsers, tactic_id: TA0006,"
        " tactic: Credential Access}\n"
        "    atlas:\n"
        "        - {id: AML.T0098, name: AI Agent Tool Credential Harvesting}\n",
    )
    source = cred(0, 7, file__path="~/.aws/credentials")
    source[model.F_MANDANTE_FILE_CONTENT_EXCERPT] = "excerpt stays out"
    source[model.F_MANDANTE_INDICATORS_PATHS] = ["~/.aws/credentials"]
    (alert,) = engine(full).run([source])
    assert validate(alert, load_schema("alert")) == []
    assert alert["rule"] == {
        "id": "MDT-001",
        "name": "ai_agent_test_cred",
        "uuid": "00000000-0000-4000-8000-000000000001",
        "ruleset": "mandante",
        "version": "2026-11-26",
        "level": "medium",
    }
    assert alert["threat"]["technique"]["id"] == ["T1552.001", "T1555.003"]
    assert alert["threat"]["tactic"] == {
        "id": ["TA0006", "TA0009"],
        "name": ["Credential Access", "Collection"],
    }
    assert alert["mandante"]["atlas"]["technique"]["id"] == ["AML.T0098"]
    matched = alert["mandante"]["matched_event"]
    assert matched[model.F_FILE_PATH] == "~/.aws/credentials"
    assert model.F_MANDANTE_FILE_CONTENT_EXCERPT not in matched
    assert model.F_MANDANTE_INDICATORS_PATHS not in matched


def test_a_rule_without_attack_entries_has_no_threat_object() -> None:
    (alert,) = engine(CRED).run([cred(0, 0)])
    assert "threat" not in alert
    assert "atlas" not in alert["mandante"]
    assert validate(alert, load_schema("alert")) == []


def test_correlation_alerts_list_their_window_as_json_text() -> None:
    runner = engine(EGRESS, count_rule(10, "gte: 1", timespan="1h", name="mr_ai_agent_test_burst"))
    events = [egress(index, index) for index in range(25)]
    out = [alert for alert in runner.run(events) if "correlation" in alert["mandante"]]
    assert len(out) == 25
    last = out[-1]
    assert validate(last, load_schema("alert")) == []
    assert last["rule"]["id"] == "MDT-010"
    assert last["mandante"]["matched_event"][model.F_EVENT_SEQUENCE] == 24
    entries = json.loads(last["mandante"]["correlation"]["events"])
    assert len(entries) == 2 * correlation.WINDOW_EDGE + 1
    assert entries[correlation.WINDOW_EDGE] == {"omitted": 5}
    assert entries[0] == {
        "rule": "ai_agent_test_egress",
        "@timestamp": events[0][model.F_TIMESTAMP],
        "event.action": "tool_call",
        "event.sequence": 0,
        "gen_ai.tool.name": "Bash",
    }
    assert entries[-1]["event.sequence"] == 24
    assert json.loads(out[0]["mandante"]["correlation"]["events"])[0]["event.sequence"] == 0


def test_key_fields_keep_scalars_and_scalar_lists_only() -> None:
    fields = {
        model.F_EVENT_ACTION: "tool_call",
        model.F_MANDANTE_SINK_CLASSES: ["shell_exec"],
        model.F_PROCESS_COMMAND_LINE: None,
        model.F_EVENT_CATEGORY: [{"nested": True}],
        model.F_GEN_AI_CONVERSATION_ID: SESSION,
        "unlisted.field": "dropped",
    }
    assert alerts.key_fields(fields) == {
        model.F_EVENT_ACTION: "tool_call",
        model.F_MANDANTE_SINK_CLASSES: ["shell_exec"],
        model.F_GEN_AI_CONVERSATION_ID: SESSION,
    }


def test_collector_ignores_rules_no_correlation_uses() -> None:
    collector = correlation.Collector([])
    assert not collector.wants("anything")
    collector.add("anything", micros=0, timestamp=alerts.UNKNOWN_TIME, fields={}, summary={})
    assert collector.finish() == []
