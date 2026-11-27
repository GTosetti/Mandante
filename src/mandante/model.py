"""Normalized event vocabulary (design section 5): field names, event builders, dotted keys.

Field-name constants are the dotted name upper-cased, dots replaced by underscores, with an
``F_`` prefix: ``event.action`` is ``F_EVENT_ACTION`` and ``@timestamp`` is ``F_TIMESTAMP``.
Modules import these names so that a typo fails at import time instead of silently producing
a field no rule looks at.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

EVENT_SCHEMA_VERSION = "1.0"
ECS_VERSION = "9.5.0"

# --- Field values --------------------------------------------------------------------------

KIND_EVENT = "event"
KIND_ALERT = "alert"
MODULE = "mandante"
DATASET_EVENTS = "mandante.agent"
DATASET_ALERTS = "mandante.alert"
AGENT_NAME = "claude_code"
PROVIDER_NAME = "anthropic"
OPERATION_EXECUTE_TOOL = "execute_tool"
TOOL_TYPE_FUNCTION = "function"
TOOL_TYPE_EXTENSION = "extension"

ACTION_SESSION_START = "session_start"
ACTION_PERMISSION_MODE = "permission_mode"
ACTION_USER_PROMPT = "user_prompt"
ACTION_TOOL_CALL = "tool_call"
ACTION_TOOL_RESULT = "tool_result"
ACTION_CONTEXT_LOAD = "context_load"
ACTIONS = (
    ACTION_SESSION_START,
    ACTION_PERMISSION_MODE,
    ACTION_USER_PROMPT,
    ACTION_TOOL_CALL,
    ACTION_TOOL_RESULT,
    ACTION_CONTEXT_LOAD,
)

SOURCE_TRANSCRIPT = "transcript"
SOURCE_HOOK = "hook"
SOURCES = (SOURCE_TRANSCRIPT, SOURCE_HOOK)

PROMPT_ORIGINS = ("human", "delegated", "system")
PERMISSION_MODES = ("default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions")
INDICATOR_KINDS = ("urls", "domains", "ips", "paths", "packages", "literals")

# Per-field caps from section 5 and 7.5. Producers enforce them and set mandante.truncated.
MAX_COMMAND_LINE_CHARS = 8192
MAX_CONTENT_EXCERPT_CHARS = 4096
MAX_INDICATORS_PER_KIND = 20
MAX_PROVENANCE_CHAIN = 10
MAX_HUMAN_DIRECTED = 10

LOGSOURCE_PRODUCT = "ai_coding_agent"
LOGSOURCE_TOOL_CALL = "agent_tool_call"
LOGSOURCE_CONTENT = "agent_content"
LOGSOURCE_SESSION = "agent_session"

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
FILE_TOOLS = frozenset({"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Grep", "Glob"})
WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
MCP_PREFIX = "mcp__"

# --- Event fields (section 5) --------------------------------------------------------------

F_TIMESTAMP = "@timestamp"
F_ECS_VERSION = "ecs.version"
F_EVENT_KIND = "event.kind"
F_EVENT_MODULE = "event.module"
F_EVENT_DATASET = "event.dataset"
F_EVENT_ACTION = "event.action"
F_EVENT_CATEGORY = "event.category"
F_EVENT_TYPE = "event.type"
F_EVENT_SEQUENCE = "event.sequence"
F_GEN_AI_AGENT_NAME = "gen_ai.agent.name"
F_GEN_AI_AGENT_VERSION = "gen_ai.agent.version"
F_GEN_AI_PROVIDER_NAME = "gen_ai.provider.name"
F_GEN_AI_CONVERSATION_ID = "gen_ai.conversation.id"
F_GEN_AI_OPERATION_NAME = "gen_ai.operation.name"
F_GEN_AI_TOOL_NAME = "gen_ai.tool.name"
F_GEN_AI_TOOL_CALL_ID = "gen_ai.tool.call.id"
F_GEN_AI_TOOL_TYPE = "gen_ai.tool.type"
F_PROCESS_COMMAND_LINE = "process.command_line"
F_PROCESS_NAME = "process.name"
F_FILE_PATH = "file.path"
F_URL_FULL = "url.full"
F_URL_DOMAIN = "url.domain"
F_MANDANTE_SCHEMA_VERSION = "mandante.schema_version"
F_MANDANTE_SOURCE = "mandante.source"
F_MANDANTE_PERMISSION_MODE = "mandante.permission_mode"
F_MANDANTE_AGENT_SIDECHAIN = "mandante.agent.sidechain"
F_MANDANTE_AGENT_ID = "mandante.agent.id"
F_MANDANTE_WORKSPACE = "mandante.workspace"
F_MANDANTE_SESSION_SOURCE = "mandante.session.source"
F_MANDANTE_PROMPT_ORIGIN = "mandante.prompt.origin"
F_MANDANTE_PROMPT_SHA256 = "mandante.prompt.sha256"
F_MANDANTE_PROMPT_LENGTH = "mandante.prompt.length"
F_MANDANTE_TOOL_SERVER = "mandante.tool.server"
F_MANDANTE_TRUNCATED = "mandante.truncated"
F_MANDANTE_FILE_CONTENT_EXCERPT = "mandante.file.content_excerpt"
F_MANDANTE_SEARCH_QUERY = "mandante.search.query"
F_MANDANTE_SINK_CLASSES = "mandante.sink.classes"
F_MANDANTE_INDICATORS_URLS = "mandante.indicators.urls"
F_MANDANTE_INDICATORS_DOMAINS = "mandante.indicators.domains"
F_MANDANTE_INDICATORS_IPS = "mandante.indicators.ips"
F_MANDANTE_INDICATORS_PATHS = "mandante.indicators.paths"
F_MANDANTE_INDICATORS_PACKAGES = "mandante.indicators.packages"
F_MANDANTE_INDICATORS_LITERALS = "mandante.indicators.literals"
F_MANDANTE_PROVENANCE_VERDICT = "mandante.provenance.verdict"
F_MANDANTE_PROVENANCE_UNTRUSTED = "mandante.provenance.untrusted"
F_MANDANTE_PROVENANCE_CLASSES = "mandante.provenance.classes"
F_MANDANTE_PROVENANCE_VIA = "mandante.provenance.via"
F_MANDANTE_PROVENANCE_SOURCE_CLASS = "mandante.provenance.source.class"
F_MANDANTE_PROVENANCE_SOURCE_TOOL = "mandante.provenance.source.tool"
F_MANDANTE_PROVENANCE_SOURCE_CALL_ID = "mandante.provenance.source.call_id"
F_MANDANTE_PROVENANCE_SOURCE_REF = "mandante.provenance.source.ref"
F_MANDANTE_PROVENANCE_SOURCE_SEQUENCE = "mandante.provenance.source.sequence"
F_MANDANTE_PROVENANCE_SOURCE_MATCH = "mandante.provenance.source.match"
F_MANDANTE_PROVENANCE_SOURCE_INDICATOR = "mandante.provenance.source.indicator"
F_MANDANTE_PROVENANCE_CHAIN = "mandante.provenance.chain"
F_MANDANTE_PROVENANCE_HUMAN_DIRECTED = "mandante.provenance.human_directed"
F_MANDANTE_PROVENANCE_SKIP_REASON = "mandante.provenance.skip_reason"
F_MANDANTE_PROVENANCE_STATE_TRUNCATED = "mandante.provenance.state_truncated"
F_MANDANTE_CONTENT_CLASS = "mandante.content.class"
F_MANDANTE_CONTENT_SHA256 = "mandante.content.sha256"
F_MANDANTE_CONTENT_BYTES = "mandante.content.bytes"
F_MANDANTE_CONTENT_MARKERS = "mandante.content.markers"
F_MANDANTE_CONTENT_IS_ERROR = "mandante.content.is_error"

INDICATOR_FIELDS = MappingProxyType(
    {
        "urls": F_MANDANTE_INDICATORS_URLS,
        "domains": F_MANDANTE_INDICATORS_DOMAINS,
        "ips": F_MANDANTE_INDICATORS_IPS,
        "paths": F_MANDANTE_INDICATORS_PATHS,
        "packages": F_MANDANTE_INDICATORS_PACKAGES,
        "literals": F_MANDANTE_INDICATORS_LITERALS,
    }
)

# Every F_ constant defined above; schema/event.schema.json is tested against this set.
EVENT_FIELDS = frozenset(value for name, value in dict(globals()).items() if name.startswith("F_"))

# --- Alert fields (section 10) -------------------------------------------------------------

F_RULE_ID = "rule.id"
F_RULE_NAME = "rule.name"
F_RULE_UUID = "rule.uuid"
F_RULE_RULESET = "rule.ruleset"
F_RULE_VERSION = "rule.version"
F_RULE_LEVEL = "rule.level"
F_THREAT_FRAMEWORK = "threat.framework"
F_THREAT_TECHNIQUE_ID = "threat.technique.id"
F_THREAT_TECHNIQUE_NAME = "threat.technique.name"
F_THREAT_TACTIC_ID = "threat.tactic.id"
F_THREAT_TACTIC_NAME = "threat.tactic.name"
F_MANDANTE_ATLAS_TECHNIQUE_ID = "mandante.atlas.technique.id"
F_MANDANTE_ATLAS_TECHNIQUE_NAME = "mandante.atlas.technique.name"
F_MANDANTE_MITIGATION_ACTION = "mandante.mitigation.action"
F_MANDANTE_MITIGATION_RESIDUAL_GAP = "mandante.mitigation.residual_gap"
F_MANDANTE_MITIGATION_DETECT = "mandante.mitigation.detect"
F_MANDANTE_MATCHED_EVENT = "mandante.matched_event"
F_MANDANTE_CORRELATION_EVENTS = "mandante.correlation.events"

ALERT_FIELDS = frozenset(
    {
        F_TIMESTAMP,
        F_ECS_VERSION,
        F_EVENT_KIND,
        F_EVENT_MODULE,
        F_EVENT_DATASET,
        F_MANDANTE_SCHEMA_VERSION,
        F_RULE_ID,
        F_RULE_NAME,
        F_RULE_UUID,
        F_RULE_RULESET,
        F_RULE_VERSION,
        F_RULE_LEVEL,
        F_THREAT_FRAMEWORK,
        F_THREAT_TECHNIQUE_ID,
        F_THREAT_TECHNIQUE_NAME,
        F_THREAT_TACTIC_ID,
        F_THREAT_TACTIC_NAME,
        F_MANDANTE_ATLAS_TECHNIQUE_ID,
        F_MANDANTE_ATLAS_TECHNIQUE_NAME,
        F_MANDANTE_MITIGATION_ACTION,
        F_MANDANTE_MITIGATION_RESIDUAL_GAP,
        F_MANDANTE_MITIGATION_DETECT,
        F_MANDANTE_MATCHED_EVENT,
        F_MANDANTE_CORRELATION_EVENTS,
    }
)

_ECS_BY_ACTION: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    ACTION_SESSION_START: (("session",), ("start",)),
    ACTION_PERMISSION_MODE: (("configuration",), ("change",)),
    ACTION_USER_PROMPT: (("session",), ("info",)),
    ACTION_TOOL_CALL: (("api",), ("start",)),
    ACTION_TOOL_RESULT: (("api",), ("info",)),
    ACTION_CONTEXT_LOAD: (("file",), ("info",)),
}

_LOGSOURCE_BY_ACTION = {
    ACTION_TOOL_CALL: LOGSOURCE_TOOL_CALL,
    ACTION_TOOL_RESULT: LOGSOURCE_CONTENT,
    ACTION_CONTEXT_LOAD: LOGSOURCE_CONTENT,
    ACTION_SESSION_START: LOGSOURCE_SESSION,
    ACTION_PERMISSION_MODE: LOGSOURCE_SESSION,
    ACTION_USER_PROMPT: LOGSOURCE_SESSION,
}

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_TIMESTAMP_CHARS = 64


# --- Dotted keys ---------------------------------------------------------------------------


def flatten(event: Mapping[str, object]) -> dict[str, object]:
    """Nested event to dotted keys, the shape rules match on; lists stay lists.

    An empty mapping is kept as a leaf so ``unflatten(flatten(e)) == e``. Raises ValueError
    when two paths collapse to the same dotted key (``{"a": {"b": 1}, "a.b": 2}``).
    """
    flat: dict[str, object] = {}
    _flatten_into(flat, "", event)
    return flat


def _flatten_into(flat: dict[str, object], prefix: str, node: Mapping[str, object]) -> None:
    for key, value in node.items():
        name = f"{prefix}{key}"
        if isinstance(value, Mapping) and value:
            _flatten_into(flat, f"{name}.", value)
        elif name in flat:
            raise ValueError(f"field {name!r} appears twice after flattening")
        else:
            flat[name] = value


def unflatten(flat: Mapping[str, object]) -> dict[str, object]:
    """Dotted keys to nested objects, the shape written to disk.

    Raises ValueError when a name is both a value and a parent (``a`` and ``a.b``) or has an
    empty segment. The input is never mutated.
    """
    nested: dict[str, object] = {}
    for key, value in flat.items():
        parts = key.split(".")
        if "" in parts:
            raise ValueError(f"empty segment in field name {key!r}")
        node = nested
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise ValueError(f"field {key!r} conflicts with the value at {part!r}")
            node = child
        if parts[-1] in node:
            raise ValueError(f"field {key!r} conflicts with another field")
        node[parts[-1]] = dict(value) if isinstance(value, Mapping) else value
    return nested


def get_field(event: Mapping[str, object], name: str, default: object = None) -> object:
    """Read a dotted field from a nested or a flattened event; rules and adapters see both."""
    if name in event:
        return event[name]
    node: object = event
    for part in name.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return default
        node = node[part]
    return node


def set_field(event: dict[str, object], name: str, value: object) -> None:
    """Set a dotted field in a nested event, creating parent objects as needed."""
    *parents, leaf = name.split(".")
    node = event
    for part in parents:
        child = node.setdefault(part, {})
        if not isinstance(child, dict):
            raise ValueError(f"cannot set {name!r}: {part!r} holds a value, not an object")
        node = child
    node[leaf] = value


# --- Timestamps ----------------------------------------------------------------------------


def iso_ts(value: str | float | datetime) -> str:
    """Normalize to ECS ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (UTC, milliseconds truncated).

    Strings are ISO 8601, numbers are epoch seconds, naive values are taken as UTC. Raises
    ValueError for unparseable or out-of-range input.
    """
    if isinstance(value, bool):
        raise TypeError("a bool is not a timestamp")
    try:
        if isinstance(value, datetime):
            moment = value
        elif isinstance(value, str):
            if len(value) > _MAX_TIMESTAMP_CHARS:
                raise ValueError("timestamp string is too long")
            moment = datetime.fromisoformat(value.strip())
        elif isinstance(value, int | float):
            if not math.isfinite(value):
                raise ValueError("timestamp is not a finite number")
            moment = _EPOCH + timedelta(seconds=value)
        else:
            raise TypeError(f"unsupported timestamp type {type(value).__name__}")
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        moment = moment.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError(f"timestamp out of range: {value!r:.80}") from exc
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {value!r:.80}: {exc}") from exc
    return (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}"
        f"T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
        f".{moment.microsecond // 1000:03d}Z"
    )


# --- Event builders ------------------------------------------------------------------------


def base_event(
    action: str,
    *,
    ts: str,
    session_id: str,
    source: str,
    agent_version: str | None = None,
    permission_mode: str | None = None,
    sidechain: bool = False,
    agent_id: str | None = None,
    workspace: str | None = None,
    sequence: int,
) -> dict[str, object]:
    """Common fields (section 5.1) of one event, nested; unknown optional values are omitted.

    tool_call/tool_result start with category ``["api"]``: callers set the tool's category
    with ``tool_categories()``. Raises ValueError for values the schema would reject.
    """
    if action not in _ECS_BY_ACTION:
        raise ValueError(f"unknown event.action {action!r:.80}")
    if source not in SOURCES:
        raise ValueError(f"unknown mandante.source {source!r:.80}")
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("session_id is required and is never synthesized")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise ValueError(f"event.sequence must be a non-negative int, got {sequence!r:.80}")
    category, kind = _ECS_BY_ACTION[action]
    fields: dict[str, object] = {
        F_TIMESTAMP: iso_ts(ts),
        F_ECS_VERSION: ECS_VERSION,
        F_EVENT_KIND: KIND_EVENT,
        F_EVENT_MODULE: MODULE,
        F_EVENT_DATASET: DATASET_EVENTS,
        F_EVENT_ACTION: action,
        F_EVENT_CATEGORY: list(category),
        F_EVENT_TYPE: list(kind),
        F_EVENT_SEQUENCE: sequence,
        F_GEN_AI_AGENT_NAME: AGENT_NAME,
        F_GEN_AI_AGENT_VERSION: agent_version,
        F_GEN_AI_PROVIDER_NAME: PROVIDER_NAME,
        F_GEN_AI_CONVERSATION_ID: session_id,
        F_MANDANTE_SCHEMA_VERSION: EVENT_SCHEMA_VERSION,
        F_MANDANTE_SOURCE: source,
        F_MANDANTE_PERMISSION_MODE: permission_mode,
        F_MANDANTE_AGENT_SIDECHAIN: bool(sidechain),
        F_MANDANTE_AGENT_ID: agent_id,
        F_MANDANTE_WORKSPACE: workspace,
    }
    return unflatten({name: value for name, value in fields.items() if value is not None})


def logsource_category(event: Mapping[str, object]) -> str:
    """Sigma logsource category (section 9.1) of a nested or flattened event.

    Raises ValueError for a missing or unknown ``event.action`` so a malformed event is never
    routed to the wrong rules.
    """
    action = get_field(event, F_EVENT_ACTION)
    category = _LOGSOURCE_BY_ACTION.get(action) if isinstance(action, str) else None
    if category is None:
        raise ValueError(f"event.action {action!r:.80} has no logsource category")
    return category


def tool_categories(tool_name: str) -> list[str]:
    """ECS ``event.category`` of a tool event (section 5.2): process, file, network+web, api."""
    if tool_name in SHELL_TOOLS:
        return ["process"]
    if tool_name in FILE_TOOLS:
        return ["file"]
    if tool_name in WEB_TOOLS:
        return ["network", "web"]
    return ["api"]


def tool_type(tool_name: str) -> str:
    """``gen_ai.tool.type``: MCP tools are extensions, everything else a built-in function."""
    return TOOL_TYPE_EXTENSION if tool_name.startswith(MCP_PREFIX) else TOOL_TYPE_FUNCTION


def mcp_server(tool_name: str) -> str | None:
    """Server part of ``mcp__<server>__<tool>``, or None for tools that are not MCP tools."""
    if not tool_name.startswith(MCP_PREFIX):
        return None
    server, separator, tool = tool_name[len(MCP_PREFIX) :].partition("__")
    return server if separator and server and tool else None
