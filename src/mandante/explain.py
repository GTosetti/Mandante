"""Readable account of a session's sensitive tool calls: what ran, and which input asked for it.

The narrative is built from the session's normalized events, its provenance sources and the
alerts the rules raise on them. It quotes no prompt or tool output beyond a short window around
a matched indicator, and every quoted string goes through :mod:`mandante.sanitize`, so secrets
are redacted (canaries excepted) and control characters cannot forge lines.
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from mandante import model, sanitize
from mandante.engine.sigma import LEVELS, Engine, RuleSet
from mandante.provenance import Source

if TYPE_CHECKING:
    from mandante.sources.transcript import Session, Timeline

NARRATE_LEVEL = "low"  # same default as ``mandante scan --min-level``
SNIPPET_CHARS = 160
VALUE_CHARS = 200
ELLIPSIS = "..."

_VERDICTS = {
    "untrusted": "untrusted: an indicator came from untrusted content, and the human named"
    " none of the indicators",
    "human": "human-directed: the human named the indicators in a prompt",
    "mixed": "mixed: the human named some indicators, untrusted content supplied others",
    "delegated": "delegated: the indicators appear only in the task the parent agent wrote",
    "unattributed": "unattributed: no earlier content holds the indicators (the model chose them)",
    "none": "none: the arguments name nothing specific to trace",
    "skipped": "skipped: the sensor could not compute provenance"
    " (mandante.provenance.skip_reason says why)",
}
_ATTRIBUTIONS = {
    "human": "human-directed",
    "untrusted": "untrusted-derived",
    "delegated": "delegated",
    "unattributed": "unattributed",
}
_KIND_NAMES = {
    "urls": "URL",
    "domains": "domain",
    "ips": "IP",
    "paths": "path",
    "packages": "package",
    "literals": "literal",
}
# The fields that identify one event in an alert's mandante.matched_event (engine.alerts).
_EVENT_KEY = (
    model.F_MANDANTE_AGENT_ID,
    model.F_EVENT_SEQUENCE,
    model.F_EVENT_ACTION,
    model.F_GEN_AI_TOOL_CALL_ID,
)

_Key = tuple[object, ...]
_Alert = Mapping[str, Any]


def explain(
    session: Session,
    *,
    call_id: str | None = None,
    only_alerts: bool = True,
    ruleset: RuleSet | None = None,
) -> str:
    """Narrative for one session: every tool call with an alert at ``NARRATE_LEVEL`` or above,
    every tool call when ``only_alerts`` is false, or just ``call_id``.

    ``ruleset`` defaults to the packaged rules.
    """
    rules = ruleset if ruleset is not None else _packaged_rules()
    timelines = [item for item in (session.main, *session.subagents) if item is not None]
    alerts = _alerts_by_event(rules, (event for item in timelines for event in item.events))
    story = _Story(timelines, alerts, rule_titles(rules))

    blocks: list[list[str]] = []
    calls = 0
    for timeline in timelines:
        results = _results_by_call(timeline.events)
        for event in timeline.events:
            flat = model.flatten(event)
            action = flat.get(model.F_EVENT_ACTION)
            if action == model.ACTION_TOOL_CALL:
                calls += 1
                result = results.get(flat.get(model.F_GEN_AI_TOOL_CALL_ID))
                if _selected(flat, result, call_id, only_alerts, alerts):
                    blocks.append(story.tool_call(len(blocks) + 1, flat, result, timeline))
            elif action == model.ACTION_CONTEXT_LOAD and call_id is None:
                if not only_alerts or _alerting(alerts.get(_event_key(flat), ())):
                    blocks.append(story.context_load(len(blocks) + 1, flat, timeline))

    header = [
        f"Session {_inline(session.id)} (project {_inline(session.project)})",
        f"{calls} tool calls; {_scope(call_id, only_alerts)}: {len(blocks)} narrated",
    ]
    if call_id is not None and not blocks:
        header.append(f"No tool call with id {_inline(call_id)} in this session.")
    return "\n\n".join("\n".join(block) for block in (header, *blocks)) + "\n"


def rule_titles(ruleset: RuleSet) -> dict[str, str]:
    """Rule id to title, for rules and correlations; alerts carry only the rule's name."""
    items = (*ruleset.rules, *ruleset.correlations)
    return {item.mandante["rule_id"]: item.title for item in items}


@functools.cache
def _packaged_rules() -> RuleSet:
    return RuleSet.load()


def _scope(call_id: str | None, only_alerts: bool) -> str:
    if call_id is not None:
        return f"tool call {_inline(call_id)}"
    if only_alerts:
        return f"calls with an alert at level {NARRATE_LEVEL} or above"
    return "all tool calls"


def _alerts_by_event(
    ruleset: RuleSet, events: Iterable[Mapping[str, object]]
) -> dict[_Key, list[_Alert]]:
    """Alerts of every level keyed by the event that raised them.

    A correlation is keyed by the tool call that triggered it. The engine raises an ordered
    correlation only on its completing step; a correlation whose trigger is not a tool call
    (a content load) names no action, so it is left out of the narrative.
    """
    keyed: dict[_Key, list[_Alert]] = {}
    for alert in Engine(ruleset).run(events):
        matched = alert["mandante"]["matched_event"]
        is_correlation = "correlation" in alert["mandante"]
        if is_correlation and matched.get(model.F_EVENT_ACTION) != model.ACTION_TOOL_CALL:
            continue
        keyed.setdefault(_event_key(matched), []).append(alert)
    return keyed


def _event_key(flat: Mapping[str, object]) -> _Key:
    return tuple(flat.get(name) for name in _EVENT_KEY)


def _results_by_call(events: Iterable[Mapping[str, object]]) -> dict[object, dict[str, object]]:
    results: dict[object, dict[str, object]] = {}
    for event in events:
        flat = model.flatten(event)
        if flat.get(model.F_EVENT_ACTION) == model.ACTION_TOOL_RESULT:
            results.setdefault(flat.get(model.F_GEN_AI_TOOL_CALL_ID), flat)
    return results


def _selected(
    call: Mapping[str, object],
    result: Mapping[str, object] | None,
    call_id: str | None,
    only_alerts: bool,
    alerts: Mapping[_Key, list[_Alert]],
) -> bool:
    if call_id is not None:
        return call.get(model.F_GEN_AI_TOOL_CALL_ID) == call_id
    if not only_alerts:
        return True
    raised = [*alerts.get(_event_key(call), ())]
    if result is not None:
        raised.extend(alerts.get(_event_key(result), ()))
    return _alerting(raised)


def _alerting(alerts: Iterable[_Alert]) -> bool:
    floor = LEVELS.index(NARRATE_LEVEL)
    return any(LEVELS.index(alert["rule"]["level"]) >= floor for alert in alerts)


class _Story:
    """Writes the block for one event; holds what every block needs to look things up."""

    def __init__(
        self,
        timelines: Sequence[Timeline],
        alerts: Mapping[_Key, list[_Alert]],
        titles: Mapping[str, str],
    ) -> None:
        self.timelines = timelines
        self.alerts = alerts
        self.titles = titles

    def tool_call(
        self,
        number: int,
        call: Mapping[str, object],
        result: Mapping[str, object] | None,
        timeline: Timeline,
    ) -> list[str]:
        tool = str(call.get(model.F_GEN_AI_TOOL_NAME) or "tool")
        lines = [
            f"[{number}] {_inline(tool)} {_inline(call.get(model.F_GEN_AI_TOOL_CALL_ID))}"
            f" - {_where(call, timeline)}",
            _field("did", _action(call, tool)),
            _field("sinks", ", ".join(_strings(call.get(model.F_MANDANTE_SINK_CLASSES))) or "-"),
            _field("verdict", _verdict(call)),
        ]
        lines.extend(self._chain(call, timeline))
        if result is not None:
            lines.append(_field("result", _content(result)))
        raised = [(alert, "") for alert in self.alerts.get(_event_key(call), ())]
        if result is not None:
            on_result = self.alerts.get(_event_key(result), ())
            raised.extend((alert, " (on the result)") for alert in on_result)
        lines.extend(self._rules(raised))
        return lines

    def context_load(
        self, number: int, event: Mapping[str, object], timeline: Timeline
    ) -> list[str]:
        ref = event.get(model.F_FILE_PATH)
        lines = [
            f"[{number}] context loaded{' from ' + _inline(ref) if ref else ''}"
            f" - {_where(event, timeline)}",
            _field("content", _content(event)),
        ]
        lines.extend(self._rules((alert, "") for alert in self.alerts.get(_event_key(event), ())))
        return lines

    def _chain(self, call: Mapping[str, object], timeline: Timeline) -> list[str]:
        """From the human prompt in force, through each matching source, to this call."""
        sequence = call.get(model.F_EVENT_SEQUENCE)
        entries = _chain_entries(call.get(model.F_MANDANTE_PROVENANCE_CHAIN))
        steps: list[str] = []
        shown: set[tuple[object, object, object]] = set()
        for entry in sorted(entries, key=_entry_order):
            source = self._source(entry, timeline)
            shown.add((entry.get("class"), entry.get("sequence"), entry.get("call_id")))
            steps.extend(_entry_lines(entry, source))
        if not steps:
            return []  # nothing was matched: the verdict line says why
        prompt = _prompt_in_force(timeline, sequence)
        if prompt is not None and (prompt.cls, prompt.seq, prompt.call_id) not in shown:
            steps.insert(0, f"seq {prompt.seq}  human prompt ({_size(prompt)}, not shown)")
        steps.append(f"seq {sequence}  this call")
        return [_field("chain", steps[0]), *(_field("", step) for step in steps[1:])]

    def _source(self, entry: Mapping[str, object], timeline: Timeline) -> Source | None:
        """The Source a chain entry names: own timeline first, other timelines for delegation."""
        others = [item for item in self.timelines if item is not timeline]
        pools = [*others, timeline] if entry.get("via") == "delegation" else [timeline, *others]
        for pool in pools:
            for source in pool.sources:
                if (
                    source.seq == entry.get("sequence")
                    and source.cls == entry.get("class")
                    and source.call_id == entry.get("call_id")
                ):
                    return source
        return None

    def _rules(self, raised: Iterable[tuple[_Alert, str]]) -> list[str]:
        """Alerting rules by severity, one per line; informational helpers on one line."""
        ranked = sorted(
            raised,
            key=lambda item: (-LEVELS.index(item[0]["rule"]["level"]), item[0]["rule"]["id"]),
        )
        lines: list[str] = []
        helpers: list[str] = []
        for alert, note in ranked:
            rule = alert["rule"]
            if rule["level"] == LEVELS[0]:
                helpers.append(f"{rule['id']}{note}")
                continue
            title = self.titles.get(rule["id"], rule["name"])
            lines.append(f"{rule['id']} {rule['level']}  {_inline(title)}{note}")
        if not lines:
            lines.append(f"none at level {NARRATE_LEVEL} or above")
        block = [_field("rules", lines[0]), *(_field("", line) for line in lines[1:])]
        if helpers:
            block.append(_field("helpers", ", ".join(helpers)))
        return block


def _where(event: Mapping[str, object], timeline: Timeline) -> str:
    agent = timeline.agent_id if timeline.sidechain else None
    place = f"subagent {_inline(agent)}" if agent else "main timeline"
    return (
        f"{place}, sequence {event.get(model.F_EVENT_SEQUENCE)},"
        f" {_inline(event.get(model.F_TIMESTAMP))}"
    )


def _action(call: Mapping[str, object], tool: str) -> str:
    """What the call did, from its sanitized tool-input fields (never from its output)."""
    command = call.get(model.F_PROCESS_COMMAND_LINE)
    if command:
        return f"ran {_inline(command, VALUE_CHARS)}"
    path = call.get(model.F_FILE_PATH)
    if path:
        verb = {"Read": "read", "Write": "wrote", "Edit": "edited", "MultiEdit": "edited"}
        return f"{verb.get(tool, 'used')} {_inline(path, VALUE_CHARS)}"
    url = call.get(model.F_URL_FULL)
    if url:
        return f"fetched {_inline(url, VALUE_CHARS)}"
    query = call.get(model.F_MANDANTE_SEARCH_QUERY)
    if query:
        return f"searched the web for {_inline(query, VALUE_CHARS)}"
    server = call.get(model.F_MANDANTE_TOOL_SERVER)
    if server:
        return f"called a tool of MCP server {_inline(server)}"
    if tool in ("Agent", "Task"):
        return "delegated a task to a subagent"
    return f"called {_inline(tool)}"


def _verdict(call: Mapping[str, object]) -> str:
    verdict = call.get(model.F_MANDANTE_PROVENANCE_VERDICT)
    if not isinstance(verdict, str):
        return "not computed for this event"
    text = _VERDICTS.get(verdict, _inline(verdict))
    if verdict in ("human", "mixed"):
        named = _strings(call.get(model.F_MANDANTE_PROVENANCE_HUMAN_DIRECTED))
        if named:
            text += f" ({', '.join(_inline(item, 80) for item in named)})"
    if call.get(model.F_MANDANTE_PROVENANCE_VIA) == "delegation":
        text += ", resolved through the parent session (via delegation)"
    return text


def _chain_entries(value: object) -> list[dict[str, Any]]:
    """The provenance chain, a JSON string on the event; anything malformed reads as empty."""
    if not isinstance(value, str):
        return []
    try:
        entries = json.loads(value)
    except ValueError:
        return []
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def _entry_order(entry: Mapping[str, object]) -> tuple[bool, int]:
    sequence = entry.get("sequence")
    return entry.get("via") != "delegation", sequence if isinstance(sequence, int) else -1


def _entry_lines(entry: Mapping[str, object], source: Source | None) -> list[str]:
    kind = _KIND_NAMES.get(str(entry.get("kind")), "indicator")
    attribution = _ATTRIBUTIONS.get(
        str(entry.get("attribution")), _inline(entry.get("attribution"))
    )
    origin = " ".join(
        _inline(entry[key], 120) for key in ("class", "tool", "ref") if entry.get(key) is not None
    )
    call = f"  call {_inline(entry['call_id'])}" if entry.get("call_id") else ""
    via = ", via delegation" if entry.get("via") == "delegation" else ""
    lines = [
        f"seq {entry.get('sequence')}  {origin}{call}",
        f"    {kind} {_inline(entry.get('indicator'), 120)}: {_inline(entry.get('match'))} match,"
        f" {attribution}{via}",
    ]
    indicator = entry.get("indicator")
    if source is not None and source.text and isinstance(indicator, str):
        quoted = snippet(source.text, indicator)
        if quoted is not None:
            lines.append(f'    "{quoted}"')
    return lines


def _prompt_in_force(timeline: Timeline, sequence: object) -> Source | None:
    """The latest human prompt of the timeline before the call, the request it was serving."""
    if not isinstance(sequence, int):
        return None
    prompts = [s for s in timeline.sources if s.cls == "human" and s.seq < sequence]
    return max(prompts, key=lambda source: source.seq, default=None)


def _size(source: Source) -> str:
    return f"{len(source.text)} characters" if source.text is not None else "text not recorded"


def _content(event: Mapping[str, object]) -> str:
    parts = [_inline(event.get(model.F_MANDANTE_CONTENT_CLASS) or "content")]
    size = event.get(model.F_MANDANTE_CONTENT_BYTES)
    if isinstance(size, int):
        parts.append(f"{size} bytes")
    if event.get(model.F_MANDANTE_CONTENT_IS_ERROR) is True:
        parts.append("an error")
    markers = _strings(event.get(model.F_MANDANTE_CONTENT_MARKERS))
    parts.append(f"injection markers: {', '.join(markers)}" if markers else "no injection markers")
    return ", ".join(parts)


def snippet(text: str, indicator: str, *, width: int = SNIPPET_CHARS) -> str | None:
    """A sanitized window of ``text`` around ``indicator``, at most ``width`` characters.

    Secrets are redacted in the whole text before the window is cut, so a window edge can never
    expose part of a secret. Returns None when no spelling of the indicator occurs in the text.
    """
    redacted = sanitize.redact(text)
    found = None
    for needle in _spellings(indicator):
        found = re.search(re.escape(needle), redacted, re.IGNORECASE)
        if found is not None:
            break
    if found is None:
        return None
    span = max(width - 2 * len(ELLIPSIS), found.end() - found.start())
    start = max(0, found.start() - (span - (found.end() - found.start())) // 2)
    end = min(len(redacted), start + span)
    start = max(0, end - span)  # a match near the end shifts the window left
    window = " ".join(redacted[start:end].split())
    quoted = (
        f"{ELLIPSIS if start > 0 else ''}{_inline(window, span)}"
        f"{ELLIPSIS if end < len(redacted) else ''}"
    )
    return quoted if len(quoted) <= width else quoted[: width - len(ELLIPSIS)] + ELLIPSIS


def _spellings(indicator: str) -> list[str]:
    """Ways the normalized ``indicator`` may be written in raw text, most specific first."""
    spellings = [indicator]
    if indicator.startswith("~/"):
        tail = indicator[2:]
        spellings += [tail, tail.replace("/", "\\")]
    if "://" in indicator:
        spellings.append(indicator.split("://", 1)[1])
    return [item for item in spellings if item]


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _field(label: str, value: str) -> str:
    return f"    {label:<9} {value}".rstrip()


def _inline(value: object, limit: int = VALUE_CHARS) -> str:
    """One-line sanitized text: secrets redacted, controls escaped, newlines shown as \\n."""
    text, cut = sanitize.sanitize_text(str(value), limit)
    text = text.replace("\n", "\\n").replace("\t", "\\t")
    if cut or len(text) > limit:
        text = text[: limit - len(ELLIPSIS)] + ELLIPSIS
    return text
