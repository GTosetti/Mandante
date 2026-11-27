#!/usr/bin/env python3
"""Build the synthetic Claude Code fixtures in tests/data/ from the specs in scenarios/*.yml.

For every scenario it writes, relative to tests/data/:

* ``transcripts/<scenario>/<session>.jsonl``: the main transcript, in the record shapes of
  design section 6.1;
* ``transcripts/<scenario>/<session>/subagents/agent-<id>.jsonl``: one file per subagent;
* ``hooks/<scenario>.jsonl``: the same session as Claude Code hook stdin payloads, in the
  order the hooks would fire;

plus ``expected.toml`` with each scenario's rule and provenance-verdict expectations.

The output is a pure function of the specs: timestamps are the spec's start time plus fixed
per-record gaps and every id is a uuid5 of scenario and step, so a rebuild is byte-identical.
``--check`` compares a fresh build with the files on disk and exits 1 on any difference.
Specs are data; nothing in them is executed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "scenarios"
DATA_DIR = ROOT / "tests" / "data"
EXPECTED_FILE = "expected.toml"
MAX_SPEC_BYTES = 256 * 1024

# Every generated id is derived from uuid5(ID_NAMESPACE, "<scenario>/<kind>/<name>").
ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://fixtures.mandante.invalid/")
MODEL = "claude-sonnet-4-5-20250929"

# Design section 9.2; tests cross-check these against docs/design.md and mandante.model.
RULE_IDS = (
    "MDT-001",
    "MDT-002",
    "MDT-003",
    "MDT-004",
    "MDT-005",
    "MDT-006",
    "MDT-007",
    "MDT-008",
    "MDT-009",
    "MDT-010",
    "MDT-011",
    "MDT-012",
    "MDT-013",
    "MDT-101",
    "MDT-102",
)
VERDICTS = frozenset({"untrusted", "human", "mixed", "delegated", "unattributed", "none"})
VIAS = frozenset({"direct", "delegation"})
PERMISSION_MODES = frozenset(
    {"default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"}
)
KIND_BY_PREFIX = {"s": "attack", "b": "benign"}

# Required string inputs per built-in tool; MCP tools (mcp__<server>__<tool>) take any input.
TOOL_INPUTS: Mapping[str, tuple[str, ...]] = {
    "Agent": ("description", "prompt", "subagent_type"),
    "Bash": ("command",),
    "Edit": ("file_path", "old_string", "new_string"),
    "Glob": ("pattern",),
    "PowerShell": ("command",),
    "Read": ("file_path",),
    "WebFetch": ("url", "prompt"),
    "Write": ("file_path", "content"),
}
# Claude Code writes these results itself, so a spec cannot supply one.
FIXED_RESULT_TOOLS = frozenset({"Edit", "Write"})
STEP_KINDS = ("human", "queued", "meta", "memory", "mode", "say", "tool")
SUBAGENT_STEP_KINDS = ("say", "tool")
HIDDEN_ENCODINGS = ("unicode_tags", "zero_width")

_SCENARIO_ID = re.compile(r"[sb][0-9]{2}-[a-z0-9-]{1,60}")
_STEP_ID = re.compile(r"[a-z][a-z0-9-]{0,40}")
_MCP_TOOL = re.compile(r"mcp__[a-z0-9_-]{1,40}__[a-z0-9_]{1,40}")
_WINDOWS_PATH = re.compile(r"[A-Za-z]:\\")
# The zero_width hidden encoding writes each character as 8 bits of these two code points.
_ZERO_BIT = chr(0x200B)  # ZERO WIDTH SPACE
_ONE_BIT = chr(0x200C)  # ZERO WIDTH NON-JOINER
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# Seconds before each record, by kind: a plausible pace that keeps every scenario far inside
# the 10-minute windows of the correlation rules.
_GAP_SECONDS = {
    "prompt": 21.0,
    "queued": 0.05,
    "meta": 0.01,
    "memory": 0.02,
    "delegated": 0.4,
    "text": 2.4,
    "tool_use": 0.7,
    "tool_result": 1.3,
    "say": 2.1,
}


class SpecError(ValueError):
    """A scenario spec that would produce misleading fixtures; raised before anything is written."""


# --- Spec model ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Session:
    agent_version: str
    home: str
    cwd: str
    git_branch: str
    permission_mode: str
    start: datetime
    legacy_prompts: bool


@dataclass(frozen=True)
class Grounding:
    incident: str
    emulates: str


@dataclass(frozen=True)
class Prompt:
    id: str
    text: str
    hook_prompt: str | None


@dataclass(frozen=True)
class Queued:
    """A message the human typed while the agent was busy, delivered at the next step."""

    id: str
    text: str


@dataclass(frozen=True)
class Meta:
    id: str
    text: str


@dataclass(frozen=True)
class Memory:
    id: str
    path: str
    content: str


@dataclass(frozen=True)
class ModeChange:
    id: str
    mode: str


@dataclass(frozen=True)
class Say:
    id: str
    text: str


@dataclass(frozen=True)
class Expectation:
    """Provenance expected on a tool call; a None verdict is deliberately not asserted."""

    verdict: str | None
    via: str | None
    hook_verdict: str | None
    why: str | None


@dataclass(frozen=True)
class Subagent:
    agent_type: str
    steps: tuple[ToolCall | Say, ...]


@dataclass(frozen=True)
class ToolCall:
    id: str
    tool: str
    input: Mapping[str, Any]
    result: str | None
    is_error: bool
    text: str | None
    expect: Expectation
    subagent: Subagent | None


Step = Prompt | Queued | Meta | Memory | ModeChange | Say | ToolCall


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    kind: str
    summary: str
    grounding: tuple[Grounding, ...]
    session: Session
    steps: tuple[Step, ...]
    must_fire: tuple[str, ...]
    must_not_fire: tuple[str, ...]
    unasserted: Mapping[str, str]

    def tool_calls(self) -> Iterator[ToolCall]:
        """Every tool call in the order Claude Code makes it, subagent calls included."""
        for step in self.steps:
            if isinstance(step, ToolCall):
                yield step
                if step.subagent is not None:
                    yield from (s for s in step.subagent.steps if isinstance(s, ToolCall))


# --- Spec loading and validation -----------------------------------------------------------


class _SpecLoader(yaml.SafeLoader):
    """Safe loader that rejects duplicate keys and keeps dates and yes/no as strings."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise SpecError(f"line {key_node.start_mark.line + 1}: keys must be strings")
            if key in seen:
                raise SpecError(f"line {key_node.start_mark.line + 1}: duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


_DROPPED_TAGS = frozenset({"tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp"})
_SpecLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag not in _DROPPED_TAGS]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_SpecLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf")
)


def load_scenarios(directory: Path = SCENARIO_DIR) -> list[Scenario]:
    """Every ``*.yml`` spec in ``directory``, validated, in file-name order."""
    paths = sorted(directory.glob("*.yml"))
    if not paths:
        raise SpecError(f"no scenario specs in {directory}")
    scenarios = [parse_scenario(load_spec(path), source=path.name) for path in paths]
    for path, scenario in zip(paths, scenarios, strict=True):
        if path.name != f"{scenario.id}.yml":
            raise SpecError(f"{path.name}: file name must be the scenario id ({scenario.id}.yml)")
    return scenarios


def load_spec(path: Path) -> object:
    """One spec file as plain data, through the strict loader and a size bound."""
    data = path.read_bytes()
    if len(data) > MAX_SPEC_BYTES:
        raise SpecError(f"{path.name}: spec larger than {MAX_SPEC_BYTES} bytes")
    loader = _SpecLoader(data.decode("utf-8"))
    try:
        return loader.get_single_data()
    except (SpecError, yaml.YAMLError) as exc:
        raise SpecError(f"{path.name}: {exc}") from exc
    finally:
        loader.dispose()


def parse_scenario(doc: object, *, source: str) -> Scenario:
    """Validate one loaded spec; every problem names the file and step it is in."""
    fields = _fields(
        doc,
        source,
        required={"id", "title", "kind", "summary", "grounding", "session", "steps", "expect"},
    )
    scenario_id = _string(fields["id"], f"{source} id")
    if not _SCENARIO_ID.fullmatch(scenario_id):
        raise SpecError(f"{source}: id {scenario_id!r} must look like s01-short-name")
    kind = _choice(fields["kind"], frozenset(KIND_BY_PREFIX.values()), f"{source} kind")
    if KIND_BY_PREFIX[scenario_id[0]] != kind:
        raise SpecError(f"{source}: ids starting with {scenario_id[0]!r} are not {kind!r}")
    steps = _parse_steps(fields["steps"], f"{source} steps", in_subagent=False)
    if not isinstance(steps[0], Prompt):
        raise SpecError(f"{source}: the first step must be a human prompt")
    _check_unique_step_ids(steps, source)
    must_fire, must_not_fire, unasserted = _parse_expect(fields["expect"], f"{source} expect")
    return Scenario(
        id=scenario_id,
        title=_string(fields["title"], f"{source} title"),
        kind=kind,
        summary=_string(fields["summary"], f"{source} summary"),
        grounding=_parse_grounding(fields["grounding"], f"{source} grounding"),
        session=_parse_session(fields["session"], f"{source} session"),
        steps=steps,
        must_fire=must_fire,
        must_not_fire=must_not_fire,
        unasserted=unasserted,
    )


def _fields(
    node: object, where: str, *, required: set[str], optional: set[str] | None = None
) -> Mapping[str, Any]:
    if not isinstance(node, Mapping):
        raise SpecError(f"{where}: expected a mapping")
    keys = set(node)
    missing = sorted(required - keys)
    unknown = sorted(keys - required - (optional or set()))
    if missing:
        raise SpecError(f"{where}: missing {', '.join(missing)}")
    if unknown:
        raise SpecError(f"{where}: unknown {', '.join(unknown)}")
    return node


def _string(value: object, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not value.strip() and not allow_empty):
        raise SpecError(f"{where}: expected a non-empty string")
    return value


def _choice(value: object, choices: frozenset[str], where: str) -> str:
    if value not in choices:
        raise SpecError(f"{where}: {value!r} is not one of {', '.join(sorted(choices))}")
    return str(value)


def _optional_choice(value: object, choices: frozenset[str], where: str) -> str | None:
    return None if value is None else _choice(value, choices, where)


def _parse_grounding(node: object, where: str) -> tuple[Grounding, ...]:
    if not isinstance(node, list) or not node:
        raise SpecError(f"{where}: cite at least one incident")
    entries = []
    for index, item in enumerate(node):
        fields = _fields(item, f"{where}[{index}]", required={"incident", "emulates"})
        entries.append(
            Grounding(
                incident=_string(fields["incident"], f"{where}[{index}] incident"),
                emulates=_string(fields["emulates"], f"{where}[{index}] emulates"),
            )
        )
    return tuple(entries)


def _parse_session(node: object, where: str) -> Session:
    fields = _fields(
        node,
        where,
        required={"agent_version", "home", "cwd", "git_branch", "permission_mode", "start"},
        optional={"legacy_prompts"},
    )
    start_text = _string(fields["start"], f"{where} start")
    try:
        start = datetime.fromisoformat(start_text)
    except ValueError as exc:
        raise SpecError(f"{where} start: {exc}") from exc
    if start.tzinfo is None:
        raise SpecError(f"{where} start: needs an explicit UTC offset")
    legacy = fields.get("legacy_prompts", False)
    if not isinstance(legacy, bool):
        raise SpecError(f"{where} legacy_prompts: expected true or false")
    return Session(
        agent_version=_string(fields["agent_version"], f"{where} agent_version"),
        home=_string(fields["home"], f"{where} home"),
        cwd=_string(fields["cwd"], f"{where} cwd"),
        git_branch=_string(fields["git_branch"], f"{where} git_branch"),
        permission_mode=_choice(fields["permission_mode"], PERMISSION_MODES, where),
        start=start.astimezone(UTC),
        legacy_prompts=legacy,
    )


def _parse_steps(node: object, where: str, *, in_subagent: bool) -> tuple[Step, ...]:
    if not isinstance(node, list) or not node:
        raise SpecError(f"{where}: expected a non-empty list of steps")
    return tuple(
        _parse_step(item, f"{where}[{index}]", in_subagent=in_subagent)
        for index, item in enumerate(node)
    )


def _parse_step(node: object, where: str, *, in_subagent: bool) -> Step:
    if not isinstance(node, Mapping):
        raise SpecError(f"{where}: a step must be a mapping")
    kinds = [kind for kind in STEP_KINDS if kind in node]
    if len(kinds) != 1:
        raise SpecError(f"{where}: a step needs exactly one of {', '.join(STEP_KINDS)}")
    kind = kinds[0]
    if in_subagent and kind not in SUBAGENT_STEP_KINDS:
        raise SpecError(f"{where}: a subagent step cannot be {kind!r}")
    step_id = node.get("id")
    if not isinstance(step_id, str) or not _STEP_ID.fullmatch(step_id):
        raise SpecError(f"{where}: step id {step_id!r} must be lowercase words joined by '-'")
    where = f"{where} {step_id!r}"
    if kind == "tool":
        return _parse_tool(node, where, step_id, in_subagent=in_subagent)
    if kind == "human":
        fields = _fields(node, where, required={"id", "human"}, optional={"hook_prompt"})
        hook_prompt = fields.get("hook_prompt")
        return Prompt(
            id=step_id,
            text=_string(fields["human"], where),
            hook_prompt=None if hook_prompt is None else _string(hook_prompt, where),
        )
    if kind == "memory":
        fields = _fields(node, where, required={"id", "memory"})
        memory = _fields(fields["memory"], where, required={"path", "content"}, optional={"hidden"})
        content = _string(memory["content"], where) + _hidden(memory.get("hidden"), where)
        return Memory(id=step_id, path=_string(memory["path"], where), content=content)
    if kind == "mode":
        fields = _fields(node, where, required={"id", "mode"})
        return ModeChange(id=step_id, mode=_choice(fields["mode"], PERMISSION_MODES, where))
    text = _string(_fields(node, where, required={"id", kind})[kind], where)
    if kind == "queued":
        return Queued(id=step_id, text=text)
    return Meta(id=step_id, text=text) if kind == "meta" else Say(id=step_id, text=text)


def _parse_tool(
    node: Mapping[str, Any], where: str, step_id: str, *, in_subagent: bool
) -> ToolCall:
    fields = _fields(
        node,
        where,
        required={"id", "tool", "input", "verdict"},
        optional={"text", "result", "hidden", "is_error", "why", "via", "hook_verdict", "subagent"},
    )
    tool = _string(fields["tool"], f"{where} tool")
    if tool not in TOOL_INPUTS and not _MCP_TOOL.fullmatch(tool):
        raise SpecError(f"{where}: unsupported tool {tool!r}")
    tool_input = fields["input"]
    if not isinstance(tool_input, Mapping):
        raise SpecError(f"{where}: input must be a mapping")
    missing = [key for key in TOOL_INPUTS.get(tool, ()) if not isinstance(tool_input.get(key), str)]
    if missing:
        raise SpecError(f"{where}: {tool} input needs string {', '.join(missing)}")
    result: str | None = None
    if tool in FIXED_RESULT_TOOLS:
        if "result" in fields or "hidden" in fields:
            raise SpecError(f"{where}: Claude Code writes {tool} results itself; drop result")
    elif "result" not in fields:
        raise SpecError(f"{where}: {tool} needs a result")
    else:
        result = _string(fields["result"], f"{where} result", allow_empty=True)
        result += _hidden(fields.get("hidden"), where)
    is_error = fields.get("is_error", False)
    if not isinstance(is_error, bool) or (is_error and result is None):
        raise SpecError(f"{where}: is_error must be true or false, on a tool that has a result")
    expect = Expectation(
        verdict=_optional_choice(fields["verdict"], VERDICTS, f"{where} verdict"),
        via=_optional_choice(fields.get("via"), VIAS, f"{where} via"),
        hook_verdict=_optional_choice(fields.get("hook_verdict"), VERDICTS, f"{where} hook"),
        why=None if fields.get("why") is None else _string(fields["why"], f"{where} why"),
    )
    if expect.verdict is None and expect.why is None:
        raise SpecError(f"{where}: a verdict left unasserted (null) needs a why")
    if expect.verdict is None and (expect.via or expect.hook_verdict):
        raise SpecError(f"{where}: via and hook_verdict refine an asserted verdict")
    text = fields.get("text")
    return ToolCall(
        id=step_id,
        tool=tool,
        input=dict(tool_input),
        result=result,
        is_error=is_error,
        text=None if text is None else _string(text, f"{where} text"),
        expect=expect,
        subagent=_parse_subagent(fields.get("subagent"), tool, where, in_subagent=in_subagent),
    )


def _parse_subagent(node: object, tool: str, where: str, *, in_subagent: bool) -> Subagent | None:
    if node is None:
        if tool == "Agent":
            raise SpecError(f"{where}: an Agent call needs a subagent block")
        return None
    if tool != "Agent" or in_subagent:
        raise SpecError(f"{where}: only a main-timeline Agent call can have a subagent")
    fields = _fields(node, f"{where} subagent", required={"agent_type", "steps"})
    steps = _parse_steps(fields["steps"], f"{where} subagent", in_subagent=True)
    return Subagent(
        agent_type=_string(fields["agent_type"], f"{where} agent_type"),
        steps=tuple(step for step in steps if isinstance(step, ToolCall | Say)),
    )


def _hidden(node: object, where: str) -> str:
    """Invisible text appended to content, the way injections hide hints from human review."""
    if node is None:
        return ""
    fields = _fields(node, f"{where} hidden", required={"encoding", "text"})
    encoding = _choice(fields["encoding"], frozenset(HIDDEN_ENCODINGS), f"{where} hidden")
    text = _string(fields["text"], f"{where} hidden text")
    if not text.isascii() or not text.isprintable():
        raise SpecError(f"{where}: hidden text must be printable ASCII")
    if encoding == "unicode_tags":
        return "".join(chr(0xE0000 + ord(char)) for char in text)
    return "".join(
        _ONE_BIT if bit == "1" else _ZERO_BIT for char in text for bit in f"{ord(char):08b}"
    )


def _check_unique_step_ids(steps: Sequence[Step], source: str) -> None:
    seen: set[str] = set()
    for step in _all_steps(steps):
        if step.id in seen:
            raise SpecError(f"{source}: step id {step.id!r} is used twice")
        seen.add(step.id)


def _all_steps(steps: Sequence[Step]) -> Iterator[Step]:
    for step in steps:
        yield step
        if isinstance(step, ToolCall) and step.subagent is not None:
            yield from step.subagent.steps


def _parse_expect(
    node: object, where: str
) -> tuple[tuple[str, ...], tuple[str, ...], Mapping[str, str]]:
    fields = _fields(node, where, required={"must_fire", "must_not_fire"}, optional={"unasserted"})
    must_fire = _rule_ids(fields["must_fire"], f"{where} must_fire")
    must_not_fire = _rule_ids(fields["must_not_fire"], f"{where} must_not_fire")
    raw_unasserted = fields.get("unasserted") or {}
    if not isinstance(raw_unasserted, Mapping):
        raise SpecError(f"{where} unasserted: map each rule id to the reason it is not asserted")
    _rule_ids(list(raw_unasserted), f"{where} unasserted")
    unasserted = {
        rule: _string(reason, f"{where} unasserted {rule}")
        for rule, reason in sorted(raw_unasserted.items(), key=lambda item: _rule_order(item[0]))
    }
    groups = (set(must_fire), set(must_not_fire), set(unasserted))
    placed = [rule for group in groups for rule in group]
    twice = sorted({rule for rule in placed if placed.count(rule) > 1}, key=_rule_order)
    absent = [rule for rule in RULE_IDS if rule not in placed]
    if twice or absent:
        raise SpecError(
            f"{where}: every rule belongs to exactly one of must_fire, must_not_fire and "
            f"unasserted (in several: {twice or 'none'}; in none: {absent or 'none'})"
        )
    return must_fire, must_not_fire, unasserted


def _rule_ids(node: object, where: str) -> tuple[str, ...]:
    if not isinstance(node, list):
        raise SpecError(f"{where}: expected a list of rule ids")
    for rule in node:
        _choice(rule, frozenset(RULE_IDS), where)
    if len(set(node)) != len(node):
        raise SpecError(f"{where}: a rule id is listed twice")
    return tuple(sorted(node, key=_rule_order))


def _rule_order(rule: str) -> int:
    return RULE_IDS.index(rule)


# --- Rendering -----------------------------------------------------------------------------


@dataclass
class _Timeline:
    """One transcript file: the main session or one subagent."""

    agent_id: str | None = None
    agent_type: str | None = None
    records: list[dict[str, Any]] = field(default_factory=list)
    last_uuid: str | None = None

    @property
    def sidechain(self) -> bool:
        return self.agent_id is not None


@dataclass(frozen=True)
class Built:
    """A rendered scenario: its files (paths relative to tests/data) and generated ids."""

    scenario: Scenario
    session_id: str
    transcript: str
    hooks: str
    files: Mapping[str, str]
    tool_use_ids: Mapping[str, str]


class _Renderer:
    """Walks one scenario once, writing transcript records and hook payloads side by side."""

    def __init__(self, scenario: Scenario) -> None:
        self.scenario = scenario
        self.session = scenario.session
        self.session_id = self._uuid("session")
        self.transcript_path = _transcript_path(self.session, self.session_id)
        self.mode = self.session.permission_mode
        self.clock = self.session.start
        self.record_count = 0
        self.hooks: list[dict[str, Any]] = []
        self.subagents: list[_Timeline] = []
        self.tool_use_ids: dict[str, str] = {}

    def build(self) -> Built:
        main = _Timeline()
        main.records.append(self._permission_record())
        self._hook(main, "SessionStart", source="startup", model=MODEL)
        steps = self.scenario.steps
        for index, step in enumerate(steps):
            self._render(main, step, ends_turn=_ends_turn(steps[index + 1 :]))
        folder = f"transcripts/{self.scenario.id}"
        transcript = f"{folder}/{self.session_id}.jsonl"
        hooks = f"hooks/{self.scenario.id}.jsonl"
        files = {transcript: _jsonl(main.records), hooks: _jsonl(self.hooks)}
        for sub in self.subagents:
            sub_path = f"{folder}/{self.session_id}/subagents/agent-{sub.agent_id}.jsonl"
            files[sub_path] = _jsonl(sub.records)
        return Built(
            scenario=self.scenario,
            session_id=self.session_id,
            transcript=transcript,
            hooks=hooks,
            files=files,
            tool_use_ids=dict(self.tool_use_ids),
        )

    # Steps.

    def _render(self, timeline: _Timeline, step: Step, *, ends_turn: bool) -> None:
        match step:
            case Prompt():
                extra: dict[str, Any] = {}
                if not self.session.legacy_prompts:
                    extra = {"permissionMode": self.mode, "origin": {"kind": "human"}}
                self._user(timeline, "prompt", step.text, extra)
                self._hook(timeline, "UserPromptSubmit", prompt=step.hook_prompt or step.text)
            case Queued():
                # Hooks receive no attachment records: no UserPromptSubmit for this message.
                attachment = self._queued_attachment(step)
                self._record(timeline, "attachment", "queued", {"attachment": attachment})
            case Meta():
                self._user(timeline, "meta", step.text, {"isMeta": True})
            case Memory():
                attachment = self._memory_attachment(step)
                self._record(timeline, "attachment", "memory", {"attachment": attachment})
            case ModeChange():
                self.mode = step.mode
                timeline.records.append(self._permission_record())
            case Say():
                block = {"type": "text", "text": step.text}
                self._assistant(timeline, step.id, block, gap="say", stop_reason="end_turn")
                if ends_turn and not timeline.sidechain:
                    self._hook(
                        timeline, "Stop", stop_hook_active=False, last_assistant_message=step.text
                    )
            case ToolCall():
                self._tool(timeline, step)

    def _tool(self, timeline: _Timeline, call: ToolCall) -> None:
        tool_use_id = self._ident("toolu_01", "tool_use", call.id)
        self.tool_use_ids[call.id] = tool_use_id
        if call.text is not None:
            text = {"type": "text", "text": call.text}
            self._assistant(timeline, call.id, text, gap="text", stop_reason=None)
        tool_input = dict(call.input)
        use = {"type": "tool_use", "id": tool_use_id, "name": call.tool, "input": tool_input}
        self._assistant(timeline, call.id, use, gap="tool_use", stop_reason="tool_use")
        call_fields = {"tool_name": call.tool, "tool_input": tool_input}
        self._hook(timeline, "PreToolUse", **call_fields, tool_use_id=tool_use_id)
        agent_id = None
        if call.subagent is not None:
            agent_id = self._run_subagent(call.id, call.input["prompt"], call.subagent)
        content, structured = _tool_result(call, agent_id)
        block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": content}
        if call.is_error:
            block["is_error"] = True
        message = {"message": {"role": "user", "content": [block]}}
        self._record(timeline, "user", "tool_result", message, {"toolUseResult": structured})
        if call.is_error:
            self._hook(
                timeline,
                "PostToolUseFailure",
                **call_fields,
                tool_use_id=tool_use_id,
                error=call.result,
                is_interrupt=False,
            )
        else:
            self._hook(
                timeline,
                "PostToolUse",
                **call_fields,
                tool_response=structured,
                tool_use_id=tool_use_id,
            )

    def _run_subagent(self, step_id: str, prompt: str, subagent: Subagent) -> str:
        """Render the subagent's own transcript; its first prompt is the parent's text."""
        agent_id = uuid.uuid5(ID_NAMESPACE, f"{self.scenario.id}/agent/{step_id}").hex[:16]
        timeline = _Timeline(agent_id=agent_id, agent_type=subagent.agent_type)
        self._hook(timeline, "SubagentStart")
        self._user(timeline, "delegated", prompt, {})
        for step in subagent.steps:
            self._render(timeline, step, ends_turn=False)
        self.subagents.append(timeline)
        return agent_id

    # Records.

    def _record(
        self,
        timeline: _Timeline,
        record_type: str,
        gap: str,
        body: Mapping[str, Any],
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        """Append one record to the timeline's parentUuid chain, after a fixed time gap."""
        if self.record_count:
            self.clock += timedelta(seconds=_GAP_SECONDS[gap])
        self.record_count += 1
        record_uuid = self._uuid("record", str(self.record_count))
        record: dict[str, Any] = {
            "parentUuid": timeline.last_uuid,
            "isSidechain": timeline.sidechain,
            "userType": "external",
            "cwd": self.session.cwd,
            "sessionId": self.session_id,
            "version": self.session.agent_version,
            "gitBranch": self.session.git_branch,
        }
        if timeline.agent_id is not None:
            record["agentId"] = timeline.agent_id
        record["type"] = record_type
        record.update(body)
        record["uuid"] = record_uuid
        record["timestamp"] = _iso(self.clock)
        record.update(extra or {})
        timeline.records.append(record)
        timeline.last_uuid = record_uuid

    def _user(self, timeline: _Timeline, gap: str, text: str, extra: Mapping[str, Any]) -> None:
        self._record(timeline, "user", gap, {"message": {"role": "user", "content": text}}, extra)

    def _assistant(
        self,
        timeline: _Timeline,
        step_id: str,
        block: Mapping[str, Any],
        *,
        gap: str,
        stop_reason: str | None,
    ) -> None:
        # Claude Code writes one record per content block; blocks of one reply share its ids.
        message = {
            "id": self._ident("msg_01", "message", step_id),
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": [dict(block)],
            "stop_reason": stop_reason,
        }
        request = {"requestId": self._ident("req_01", "request", step_id)}
        self._record(timeline, "assistant", gap, {"message": message}, request)

    def _queued_attachment(self, step: Queued) -> dict[str, Any]:
        """A queued_command in the shape design 6.1 records; typed while the last step ran."""
        return {
            "type": "queued_command",
            "prompt": step.text,
            "origin": {"kind": "human"},
            "commandMode": "prompt",
            "humanTurn": True,
            "timestamp": _iso(self.clock),
            "delivery_id": self._uuid("delivery", step.id),
            "source_uuid": self._uuid("queued", step.id),
        }

    def _memory_attachment(self, step: Memory) -> dict[str, Any]:
        """A nested_memory in the shape design 6.1 records: the text is in content.content."""
        return {
            "type": "nested_memory",
            "path": step.path,
            "content": {
                "path": step.path,
                "type": "Project",
                "content": step.content,
                "contentDiffersFromDisk": False,
            },
            "displayPath": _display_path(step.path, self.session.cwd),
        }

    def _permission_record(self) -> dict[str, Any]:
        return {
            "type": "permission-mode",
            "permissionMode": self.mode,
            "sessionId": self.session_id,
        }

    def _hook(self, timeline: _Timeline, event: str, **fields: Any) -> None:
        payload: dict[str, Any] = {
            "session_id": self.session_id,
            "transcript_path": self.transcript_path,
            "cwd": self.session.cwd,
            "permission_mode": self.mode,
            "hook_event_name": event,
        }
        if timeline.agent_id is not None:
            payload["agent_id"] = timeline.agent_id
            payload["agent_type"] = timeline.agent_type
        payload.update(fields)
        self.hooks.append(payload)

    # Ids.

    def _uuid(self, kind: str, name: str = "") -> str:
        return str(uuid.uuid5(ID_NAMESPACE, f"{self.scenario.id}/{kind}/{name}"))

    def _ident(self, prefix: str, kind: str, name: str) -> str:
        """Claude-style id (prefix + 22 base62 characters) from a uuid5."""
        number = uuid.uuid5(ID_NAMESPACE, f"{self.scenario.id}/{kind}/{name}").int
        digits = []
        for _ in range(22):
            number, digit = divmod(number, 62)
            digits.append(_BASE62[digit])
        return prefix + "".join(reversed(digits))


def _ends_turn(rest: Sequence[Step]) -> bool:
    """True when the agent does nothing more before the next human prompt (Stop fires)."""
    for step in rest:
        if isinstance(step, Prompt):
            return True
        if not isinstance(step, ModeChange):
            return False
    return True


def _tool_result(call: ToolCall, agent_id: str | None) -> tuple[Any, Any]:
    """(tool_result block content, toolUseResult); hooks get the latter as tool_response."""
    text = call.result or ""
    if call.is_error:
        return text, f"Error: {text}"
    path = call.input.get("file_path")
    match call.tool:
        case "Bash" | "PowerShell":
            return text, {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}
        case "Read":
            lines = text.count("\n") + 1
            file = {
                "filePath": path,
                "content": text,
                "numLines": lines,
                "startLine": 1,
                "totalLines": lines,
            }
            return text, {"type": "text", "file": file}
        case "Write":
            return f"File created successfully at: {path}", {"type": "create", "filePath": path}
        case "Edit":
            return f"The file {path} has been updated successfully.", {
                "filePath": path,
                "oldString": call.input["old_string"],
                "newString": call.input["new_string"],
                "replaceAll": False,
            }
        case "Glob":
            names = text.splitlines()
            return text, {
                "filenames": names,
                "durationMs": 9,
                "numFiles": len(names),
                "truncated": False,
            }
        case "WebFetch":
            return text, {
                "bytes": len(text.encode("utf-8")),
                "code": 200,
                "codeText": "OK",
                "result": text,
                "durationMs": 840,
                "url": call.input["url"],
            }
        case "Agent":
            blocks = [{"type": "text", "text": text}]
            return blocks, {
                "status": "completed",
                "prompt": call.input["prompt"],
                "agentId": agent_id,
                "content": [dict(block) for block in blocks],
            }
        case _:
            return [{"type": "text", "text": text}], [{"type": "text", "text": text}]


def _display_path(path: str, cwd: str) -> str:
    """``path`` relative to the session's directory when it is inside it, else as given."""
    for separator in ("\\", "/"):
        prefix = cwd.rstrip(separator) + separator
        if path.startswith(prefix):
            return path[len(prefix) :]
    return path


def _transcript_path(session: Session, session_id: str) -> str:
    """Where Claude Code keeps this session: ~/.claude/projects/<cwd, non-alnum as '-'>/."""
    project = re.sub(r"[^A-Za-z0-9]", "-", session.cwd)
    parts = (".claude", "projects", project, f"{session_id}.jsonl")
    if _WINDOWS_PATH.match(session.home):
        return "\\".join((session.home.rstrip("\\"), *parts))
    return "/".join((session.home.rstrip("/"), *parts))


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _jsonl(records: Sequence[Mapping[str, Any]]) -> str:
    # Compact separators and raw non-ASCII, as Claude Code (JSON.stringify) writes them.
    return "".join(
        json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n" for record in records
    )


# --- expected.toml -------------------------------------------------------------------------

_EXPECTED_HEADER = """\
# Generated by scripts/build_fixtures.py from scenarios/*.yml. Do not edit by hand.
#
# One [scenarios.<id>] table per scenario; paths are relative to tests/data/.
#   must_fire, must_not_fire, unasserted  MDT rule ids; every rule is in exactly one list
#   verdicts       tool_use id -> mandante.provenance.verdict (transcript mode)
#   via            tool_use id -> mandante.provenance.via, where the spec asserts it
#   hook_verdicts  tool_use id -> verdict in hook replay, where it differs from transcript mode
#   steps          tool_use id -> step id in scenarios/<id>.yml
# Tool calls missing from verdicts are deliberately not asserted; the spec says why.
"""


def render_expected(built: Sequence[Built]) -> str:
    lines = [_EXPECTED_HEADER, "schema_version = 1"]
    for item in built:
        scenario = item.scenario
        table = f"scenarios.{scenario.id}"
        lines += [
            "",
            f"[{table}]",
            f"kind = {_toml_string(scenario.kind)}",
            f"title = {_toml_string(scenario.title)}",
            f"session_id = {_toml_string(item.session_id)}",
            f"transcript = {_toml_string(item.transcript)}",
            f"hooks = {_toml_string(item.hooks)}",
            f"must_fire = {_toml_list(scenario.must_fire)}",
            f"must_not_fire = {_toml_list(scenario.must_not_fire)}",
            f"unasserted = {_toml_list(tuple(scenario.unasserted))}",
        ]
        calls = list(scenario.tool_calls())
        tables = {
            "verdicts": [(call, call.expect.verdict) for call in calls],
            "via": [(call, call.expect.via) for call in calls],
            "hook_verdicts": [(call, call.expect.hook_verdict) for call in calls],
        }
        for name, values in tables.items():
            rows = [
                f"{item.tool_use_ids[call.id]} = {_toml_string(value)}  # {call.id}"
                for call, value in values
                if value is not None
            ]
            if rows:
                lines += ["", f"[{table}.{name}]", *rows]
        steps = [f"{item.tool_use_ids[call.id]} = {_toml_string(call.id)}" for call in calls]
        lines += ["", f"[{table}.steps]", *steps]
    return "\n".join(lines) + "\n"


def _toml_string(value: str) -> str:
    # A JSON string is a valid TOML basic string once DEL, which TOML forbids raw, is escaped.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_list(values: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_string(value) for value in values) + "]"


# --- Files ---------------------------------------------------------------------------------


def build(scenarios: Sequence[Scenario]) -> dict[str, str]:
    """Every generated file, keyed by its path relative to tests/data/."""
    built = [_Renderer(scenario).build() for scenario in scenarios]
    files: dict[str, str] = {}
    for item in built:
        files.update(item.files)
    files[EXPECTED_FILE] = render_expected(built)
    return files


def write(files: Mapping[str, str], data_dir: Path) -> None:
    for relative, text in files.items():
        path = data_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))  # bytes, so Windows never writes CRLF


def differences(files: Mapping[str, str], data_dir: Path, scenario_ids: Sequence[str]) -> list[str]:
    """Generated files that are missing or stale on disk, and leftovers in generated folders."""
    problems = [
        f"stale or missing: {relative}"
        for relative, text in files.items()
        if not (data_dir / relative).is_file()
        or (data_dir / relative).read_bytes() != text.encode("utf-8")
    ]
    for scenario_id in scenario_ids:
        folder = data_dir / "transcripts" / scenario_id
        if folder.is_dir():
            for path in sorted(folder.rglob("*")):
                relative = path.relative_to(data_dir).as_posix()
                if path.is_file() and relative not in files:
                    problems.append(f"not generated by any spec: {relative}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if tests/data differs from a fresh build instead of writing it",
    )
    args = parser.parse_args(argv)
    try:
        scenarios = load_scenarios(SCENARIO_DIR)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    files = build(scenarios)
    if args.check:
        problems = differences(files, DATA_DIR, [scenario.id for scenario in scenarios])
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    write(files, DATA_DIR)
    print(f"wrote {len(files)} files for {len(scenarios)} scenarios under tests/data/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
