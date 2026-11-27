from __future__ import annotations

import tomllib
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

import mandante
from mandante import model


def _event(action: str = model.ACTION_TOOL_CALL, **overrides: object) -> dict[str, object]:
    arguments: dict[str, object] = {
        "ts": "2026-11-26T10:00:00.123Z",
        "session_id": "mandante-canary-session",
        "source": model.SOURCE_TRANSCRIPT,
        "sequence": 3,
    }
    arguments.update(overrides)
    return model.base_event(action, **arguments)


def test_package_version_matches_pyproject(root: Path) -> None:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert mandante.__version__ == project["version"]


def test_field_constant_names_follow_the_dotted_name() -> None:
    constants = {name: value for name, value in vars(model).items() if name.startswith("F_")}
    for name, value in constants.items():
        assert name == "F_" + value.lstrip("@").replace(".", "_").upper()
    assert model.EVENT_FIELDS | model.ALERT_FIELDS == set(constants.values())


def test_indicator_fields_cover_every_kind() -> None:
    assert tuple(model.INDICATOR_FIELDS) == model.INDICATOR_KINDS
    assert set(model.INDICATOR_FIELDS.values()) <= model.EVENT_FIELDS


# --- flatten / unflatten / get_field / set_field ---------------------------------------------


def test_flatten_uses_dotted_keys_and_keeps_lists() -> None:
    flat = model.flatten({"event": {"category": ["process"], "sequence": 1}, "@timestamp": "t"})
    assert flat == {"event.category": ["process"], "event.sequence": 1, "@timestamp": "t"}


def test_flatten_and_unflatten_round_trip() -> None:
    event = _event(workspace="~/repo", agent_id="a1")
    event["empty"] = {}
    assert model.unflatten(model.flatten(event)) == event


def test_flatten_rejects_colliding_paths() -> None:
    with pytest.raises(ValueError, match="appears twice"):
        model.flatten({"a": {"b": 1}, "a.b": 2})


@pytest.mark.parametrize(
    "flat",
    [{"a": 1, "a.b": 2}, {"a.b": 2, "a": 1}, {"a..b": 1}, {"": 1}],
)
def test_unflatten_rejects_conflicts_and_empty_segments(flat: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        model.unflatten(flat)


def test_unflatten_does_not_mutate_input() -> None:
    inner: dict[str, object] = {}
    flat = {"a": inner, "a.b": 1}
    model.unflatten(flat)
    assert inner == {}


def test_get_field_reads_nested_and_flat_events() -> None:
    event = _event()
    assert model.get_field(event, model.F_EVENT_ACTION) == "tool_call"
    assert model.get_field(model.flatten(event), model.F_EVENT_ACTION) == "tool_call"
    assert model.get_field(event, "event.action.deeper", "missing") == "missing"
    assert model.get_field(event, model.F_URL_FULL) is None


def test_set_field_creates_parents_and_refuses_to_replace_a_value() -> None:
    event: dict[str, object] = {"process": "bash"}
    model.set_field(event, model.F_MANDANTE_TRUNCATED, True)
    assert event["mandante"] == {"truncated": True}
    with pytest.raises(ValueError, match="holds a value"):
        model.set_field(event, model.F_PROCESS_NAME, "sh")


# --- iso_ts ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-11-26T10:00:00.123Z", "2026-11-26T10:00:00.123Z"),
        ("2026-11-26T10:00:00Z", "2026-11-26T10:00:00.000Z"),
        ("2026-11-26T10:00:00.1239999Z", "2026-11-26T10:00:00.123Z"),
        ("2026-11-26T07:00:00.5-03:00", "2026-11-26T10:00:00.500Z"),
        ("2026-11-26 10:00:00", "2026-11-26T10:00:00.000Z"),
        (" 2026-11-26T10:00:00Z ", "2026-11-26T10:00:00.000Z"),
        (0, "1970-01-01T00:00:00.000Z"),
        (1_700_000_000.5, "2023-11-14T22:13:20.500Z"),
        (-1.5, "1969-12-31T23:59:58.500Z"),
        (datetime(2026, 11, 26, 10, 0, 0, 999_999), "2026-11-26T10:00:00.999Z"),
        (
            datetime(2026, 11, 26, 12, 0, tzinfo=timezone(timedelta(hours=2))),
            "2026-11-26T10:00:00.000Z",
        ),
        (datetime(5, 1, 2, tzinfo=UTC), "0005-01-02T00:00:00.000Z"),
    ],
)
def test_iso_ts_normalizes_to_utc_milliseconds(value: object, expected: str) -> None:
    assert model.iso_ts(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "yesterday",
        "2026-13-01T00:00:00Z",
        "2026-11-26T10:00:00Z" + " " * 60,
        float("nan"),
        float("inf"),
        1e20,
        "9999-12-31T23:59:59-05:00",
    ],
)
def test_iso_ts_rejects_invalid_values(value: object) -> None:
    with pytest.raises(ValueError):
        model.iso_ts(value)


@pytest.mark.parametrize("value", [True, None, ["2026-11-26"]])
def test_iso_ts_rejects_non_timestamp_types(value: object) -> None:
    with pytest.raises(TypeError):
        model.iso_ts(value)


# --- base_event ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "category", "kind"),
    [
        ("session_start", ["session"], ["start"]),
        ("permission_mode", ["configuration"], ["change"]),
        ("user_prompt", ["session"], ["info"]),
        ("tool_call", ["api"], ["start"]),
        ("tool_result", ["api"], ["info"]),
        ("context_load", ["file"], ["info"]),
    ],
)
def test_base_event_sets_ecs_category_and_type(action: str, category: list, kind: list) -> None:
    flat = model.flatten(_event(action))
    assert flat[model.F_EVENT_CATEGORY] == category
    assert flat[model.F_EVENT_TYPE] == kind


def test_base_event_common_fields() -> None:
    flat = model.flatten(
        _event(
            agent_version="2.1.0",
            permission_mode="bypassPermissions",
            sidechain=True,
            agent_id="agent-1",
            workspace="~/src/demo",
        )
    )
    assert flat == {
        "@timestamp": "2026-11-26T10:00:00.123Z",
        "ecs.version": "9.5.0",
        "event.kind": "event",
        "event.module": "mandante",
        "event.dataset": "mandante.agent",
        "event.action": "tool_call",
        "event.category": ["api"],
        "event.type": ["start"],
        "event.sequence": 3,
        "gen_ai.agent.name": "claude_code",
        "gen_ai.agent.version": "2.1.0",
        "gen_ai.provider.name": "anthropic",
        "gen_ai.conversation.id": "mandante-canary-session",
        "mandante.schema_version": "1.0",
        "mandante.source": "transcript",
        "mandante.permission_mode": "bypassPermissions",
        "mandante.agent.sidechain": True,
        "mandante.agent.id": "agent-1",
        "mandante.workspace": "~/src/demo",
    }


def test_base_event_omits_unknown_optional_fields() -> None:
    flat = model.flatten(_event())
    for name in (
        model.F_GEN_AI_AGENT_VERSION,
        model.F_MANDANTE_PERMISSION_MODE,
        model.F_MANDANTE_AGENT_ID,
        model.F_MANDANTE_WORKSPACE,
    ):
        assert name not in flat
    assert None not in flat.values()
    assert flat[model.F_MANDANTE_AGENT_SIDECHAIN] is False


def test_base_event_returns_independent_lists() -> None:
    first, second = _event(), _event()
    model.get_field(first, model.F_EVENT_CATEGORY).append("process")
    assert model.get_field(second, model.F_EVENT_CATEGORY) == ["api"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"source": "otel"},
        {"session_id": ""},
        {"session_id": "   "},
        {"sequence": -1},
        {"sequence": True},
        {"sequence": 1.0},
        {"ts": "not a time"},
    ],
)
def test_base_event_rejects_values_outside_the_schema(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        _event(**overrides)


def test_base_event_rejects_unknown_action() -> None:
    with pytest.raises(ValueError, match="unknown event.action"):
        _event("tool_called")


# --- logsource and tool helpers ----------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "category"),
    [
        ("tool_call", "agent_tool_call"),
        ("tool_result", "agent_content"),
        ("context_load", "agent_content"),
        ("session_start", "agent_session"),
        ("permission_mode", "agent_session"),
        ("user_prompt", "agent_session"),
    ],
)
def test_logsource_category_for_nested_and_flat_events(action: str, category: str) -> None:
    event = _event(action)
    assert model.logsource_category(event) == category
    assert model.logsource_category(model.flatten(event)) == category


@pytest.mark.parametrize("event", [{}, {"event": {"action": "exec"}}, {"event.action": ["x"]}])
def test_logsource_category_rejects_unknown_actions(event: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="no logsource category"):
        model.logsource_category(event)


@pytest.mark.parametrize(
    ("tool", "categories", "tool_type", "server"),
    [
        ("Bash", ["process"], "function", None),
        ("PowerShell", ["process"], "function", None),
        ("Read", ["file"], "function", None),
        ("Edit", ["file"], "function", None),
        ("Grep", ["file"], "function", None),
        ("WebFetch", ["network", "web"], "function", None),
        ("WebSearch", ["network", "web"], "function", None),
        ("Task", ["api"], "function", None),
        ("mcp__canary_docs__search", ["api"], "extension", "canary_docs"),
        ("mcp__plugin_x__fetch_page", ["api"], "extension", "plugin_x"),
        ("mcp__noserver", ["api"], "extension", None),
        ("mcp____tool", ["api"], "extension", None),
    ],
)
def test_tool_helpers(tool: str, categories: list, tool_type: str, server: str | None) -> None:
    assert model.tool_categories(tool) == categories
    assert model.tool_type(tool) == tool_type
    assert model.mcp_server(tool) == server
