"""Builders for small inline Sigma rules and events, shared by the engine tests."""

from __future__ import annotations

import textwrap
from datetime import UTC, datetime, timedelta

from mandante import model

BASE_TIME = datetime(2026, 11, 26, 10, 0, 0, tzinfo=UTC)
SESSION = "mandante-canary-session-1"


def rule_text(
    number: int,
    detection: str,
    *,
    name: str | None = None,
    level: str = "low",
    category: str | None = model.LOGSOURCE_TOOL_CALL,
    extra: str = "",
) -> str:
    """A valid base rule; ``number`` (1-999) makes its id, name and mandante ids unique."""
    logsource = f"    product: {model.LOGSOURCE_PRODUCT}\n"
    if category is not None:
        logsource += f"    category: {category}\n"
    return (
        f"title: Test rule {number}\n"
        f"id: 00000000-0000-4000-8000-{number:012d}\n"
        f"name: {name or f'test_rule_{number}'}\n"
        "date: 2026-11-26\n"
        f"level: {level}\n"
        f"logsource:\n{logsource}"
        f"detection:\n{textwrap.indent(textwrap.dedent(detection).strip(), '    ')}\n"
        f"{_mandante(number)}{textwrap.dedent(extra)}"
    )


def correlation_text(
    number: int,
    *,
    kind: str,
    rules: list[str],
    name: str | None = None,
    timespan: str = "10m",
    group_by: tuple[str, ...] = (model.F_GEN_AI_CONVERSATION_ID,),
    condition: str = "",
    level: str = "high",
    extra: str = "",
) -> str:
    """A valid correlation over ``rules`` (names); ``condition`` is YAML under condition:."""
    lines = [
        f"title: Test correlation {number}",
        f"id: 00000000-0000-4000-8000-{number:012d}",
        f"name: {name or f'test_correlation_{number}'}",
        "date: 2026-11-26",
        f"level: {level}",
        "correlation:",
        f"    type: {kind}",
        "    rules:",
        *(f"        - {rule}" for rule in rules),
        "    group-by:",
        *(f"        - {field}" for field in group_by),
        f"    timespan: {timespan}",
    ]
    if condition:
        lines += ["    condition:", textwrap.indent(textwrap.dedent(condition).strip(), " " * 8)]
    return "\n".join(lines) + "\n" + _mandante(number) + textwrap.dedent(extra)


def _mandante(number: int) -> str:
    return (
        "mandante:\n"
        f"    rule_id: MDT-{number:03d}\n"
        f"    wazuh_id: {190000 + number}\n"
        "    mitigation: {action: act, residual_gap: gap, detect: look}\n"
    )


def event(seconds: float, **fields: object) -> dict[str, object]:
    """A flattened event at BASE_TIME + ``seconds``; ``a__b`` keyword names mean ``a.b``."""
    flat: dict[str, object] = {
        model.F_TIMESTAMP: model.iso_ts(BASE_TIME + timedelta(seconds=seconds)),
        model.F_EVENT_ACTION: model.ACTION_TOOL_CALL,
        model.F_GEN_AI_CONVERSATION_ID: SESSION,
    }
    flat.update({key.replace("__", "."): value for key, value in fields.items()})
    return flat
