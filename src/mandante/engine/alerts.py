"""Alert documents (design section 10, schema/alert.schema.json) for rule and correlation matches.

An alert names the rule, its ATT&CK and ATLAS mapping and the analyst guidance from the rule's
``mandante:`` block, and copies the triggering event's key fields. It never copies content:
excerpts, indicator lists and the provenance chain stay in the event.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol

from mandante import model

if TYPE_CHECKING:
    from mandante.engine.correlation import BaseHit, CorrelationHit

RULESET = "mandante"
FRAMEWORK = "MITRE ATT&CK"
UNKNOWN_TIME = "1970-01-01T00:00:00.000Z"  # for events whose @timestamp is missing or invalid

# The fields an analyst pivots on; mandante.file.content_excerpt, mandante.indicators.* and
# mandante.provenance.chain/human_directed are deliberately absent.
KEY_FIELDS = (
    model.F_TIMESTAMP,
    model.F_EVENT_ACTION,
    model.F_EVENT_CATEGORY,
    model.F_EVENT_TYPE,
    model.F_EVENT_SEQUENCE,
    model.F_GEN_AI_AGENT_NAME,
    model.F_GEN_AI_AGENT_VERSION,
    model.F_GEN_AI_CONVERSATION_ID,
    model.F_GEN_AI_TOOL_NAME,
    model.F_GEN_AI_TOOL_CALL_ID,
    model.F_GEN_AI_TOOL_TYPE,
    model.F_MANDANTE_SOURCE,
    model.F_MANDANTE_PERMISSION_MODE,
    model.F_MANDANTE_AGENT_SIDECHAIN,
    model.F_MANDANTE_AGENT_ID,
    model.F_MANDANTE_WORKSPACE,
    model.F_MANDANTE_SESSION_SOURCE,
    model.F_MANDANTE_PROMPT_ORIGIN,
    model.F_MANDANTE_TOOL_SERVER,
    model.F_MANDANTE_TRUNCATED,
    model.F_PROCESS_COMMAND_LINE,
    model.F_PROCESS_NAME,
    model.F_FILE_PATH,
    model.F_URL_FULL,
    model.F_URL_DOMAIN,
    model.F_MANDANTE_SEARCH_QUERY,
    model.F_MANDANTE_SINK_CLASSES,
    model.F_MANDANTE_PROVENANCE_VERDICT,
    model.F_MANDANTE_PROVENANCE_UNTRUSTED,
    model.F_MANDANTE_PROVENANCE_CLASSES,
    model.F_MANDANTE_PROVENANCE_VIA,
    model.F_MANDANTE_PROVENANCE_SOURCE_CLASS,
    model.F_MANDANTE_PROVENANCE_SOURCE_TOOL,
    model.F_MANDANTE_PROVENANCE_SOURCE_CALL_ID,
    model.F_MANDANTE_PROVENANCE_SOURCE_REF,
    model.F_MANDANTE_PROVENANCE_SOURCE_SEQUENCE,
    model.F_MANDANTE_PROVENANCE_SOURCE_MATCH,
    model.F_MANDANTE_PROVENANCE_SOURCE_INDICATOR,
    model.F_MANDANTE_CONTENT_CLASS,
    model.F_MANDANTE_CONTENT_SHA256,
    model.F_MANDANTE_CONTENT_BYTES,
    model.F_MANDANTE_CONTENT_MARKERS,
    model.F_MANDANTE_CONTENT_IS_ERROR,
)
_CORRELATION_EVENT_FIELDS = (
    model.F_EVENT_ACTION,
    model.F_EVENT_SEQUENCE,
    model.F_GEN_AI_TOOL_NAME,
    model.F_GEN_AI_TOOL_CALL_ID,
)
_SCALARS = (str, int, float, bool)


class AlertRule(Protocol):
    """What an alert reads from a rule or a correlation (both satisfy it)."""

    uuid: str
    name: str
    level: str
    mandante: Mapping[str, Any]

    @property
    def version(self) -> str: ...


def key_fields(fields: Mapping[str, object]) -> dict[str, object]:
    """The flattened event's :data:`KEY_FIELDS` that hold a scalar or a list of scalars."""
    picked: dict[str, object] = {}
    for name in KEY_FIELDS:
        value = fields.get(name)
        if isinstance(value, _SCALARS):
            picked[name] = value
        elif isinstance(value, list) and all(isinstance(item, _SCALARS) for item in value):
            picked[name] = list(value)
    return picked


def rule_alert(
    rule: AlertRule, summary: Mapping[str, object], *, timestamp: str | None
) -> dict[str, object]:
    """Alert for a base rule; ``summary`` is :func:`key_fields` of the matching event."""
    return _alert(rule, timestamp or UNKNOWN_TIME, dict(summary), correlated=None)


def correlation_alert(hit: CorrelationHit) -> dict[str, object]:
    """Alert for a correlation; ``mandante.correlation.events`` lists its window as JSON text."""
    entries: list[dict[str, object]] = [_window_entry(item) for item in hit.window]
    omitted = hit.window_size - len(hit.window)
    if omitted:
        entries.insert(len(entries) // 2, {"omitted": omitted})
    events = json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    trigger = hit.trigger
    return _alert(hit.correlation, trigger.timestamp, dict(trigger.summary), correlated=events)


def _window_entry(item: BaseHit) -> dict[str, object]:
    entry: dict[str, object] = {"rule": item.rule, model.F_TIMESTAMP: item.timestamp}
    for name in _CORRELATION_EVENT_FIELDS:
        if name in item.summary:
            entry[name] = item.summary[name]
    return entry


def _alert(
    rule: AlertRule,
    timestamp: str,
    matched: dict[str, object],
    *,
    correlated: str | None,
) -> dict[str, object]:
    # Built nested (the shape on disk) rather than flattened and unflattened: this runs once
    # per alert. tests/test_engine_correlation.py validates it against schema/alert.schema.json.
    meta = rule.mandante
    mitigation = meta["mitigation"]
    mandante: dict[str, object] = {
        "schema_version": model.EVENT_SCHEMA_VERSION,
        "mitigation": {
            "action": mitigation["action"],
            "residual_gap": mitigation["residual_gap"],
            "detect": mitigation["detect"],
        },
        "matched_event": matched,
    }
    alert: dict[str, object] = {
        model.F_TIMESTAMP: timestamp,
        "ecs": {"version": model.ECS_VERSION},
        "event": {
            "kind": model.KIND_ALERT,
            "module": model.MODULE,
            "dataset": model.DATASET_ALERTS,
        },
        "rule": {
            "id": meta["rule_id"],
            "name": rule.name,
            "uuid": rule.uuid,
            "ruleset": RULESET,
            "version": rule.version,
            "level": rule.level,
        },
        "mandante": mandante,
    }
    attack: Sequence[Mapping[str, str]] = meta.get("attack", ())
    if attack:
        alert["threat"] = {
            "framework": FRAMEWORK,
            "technique": _columns((entry["id"], entry["name"]) for entry in attack),
            "tactic": _columns((entry["tactic_id"], entry["tactic"]) for entry in attack),
        }
    atlas: Sequence[Mapping[str, str]] = meta.get("atlas", ())
    if atlas:
        mandante["atlas"] = {"technique": _columns((entry["id"], entry["name"]) for entry in atlas)}
    if correlated is not None:
        mandante["correlation"] = {"events": correlated}
    return alert


def _columns(pairs: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """``{"id": [...], "name": [...]}`` without repeated ids (a technique under two tactics)."""
    seen: dict[str, str] = {}
    for identifier, name in pairs:
        seen.setdefault(identifier, name)
    return {"id": list(seen), "name": list(seen.values())}
