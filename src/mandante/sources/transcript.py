"""Claude Code transcript adapter (design 6.1): a session's JSON Lines files to normalized events.

The transcript format is internal to Claude Code and changes between releases, so reading is
defensive: a malformed line or a record type the adapter does not know is skipped and counted
in ``Session.stats``, and nothing raises except OSError for a file that cannot be read.

A session is the main transcript plus the subagent transcripts in ``<session>/subagents/``;
each file is a timeline. Events are numbered main timeline first, then each subagent in start
order. Provenance is computed once every timeline is read, because a subagent's delegated
prompt is resolved through the sources its parent saw before the subagent started (design 7.4).
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from mandante import model, normalize, provenance, sinks
from mandante.indicators import normalize_path
from mandante.provenance import Source
from mandante.sinks import Sink
from mandante.sources.events import MALFORMED, OVERSIZED, json_lines

# Real tool results with screenshots reach a few MiB per line; anything larger is not text an
# agent read, and skipping it bounds memory.
MAX_LINE_BYTES = 32 * 1024 * 1024
# Source.text kept for `mandante explain` per session; later sources keep keys, not text.
MAX_SESSION_TEXT_BYTES = 64 * 1024 * 1024
SUBAGENTS_DIR = "subagents"
# Record types Claude Code writes that carry nothing provenance uses (titles and agent names,
# checkpoints, status lines, input queue bookkeeping, PR links, the last-prompt marker); counted
# apart from types the adapter does not know. Other bookkeeping types stay unknown on purpose:
# that count is the signal that the format drifted (design 6.1).
IGNORED_TYPES = frozenset(
    {
        "summary", "system", "file-history-snapshot", "queue-operation", "last-prompt",
        "ai-title", "pr-link", "agent-name",
    }
)  # fmt: skip
STAT_KEYS = (
    "files",
    "records",
    "skipped_malformed",
    "skipped_oversized",
    "unknown_types",
    "ignored_records",
    "ignored_attachments",
    "malformed_attachments",
    "unknown_origins",
    "malformed_blocks",
    "orphan_results",
    "duplicate_records",
    "skipped_no_timestamp",
    "sources_without_text",
)

_HANDLED_TYPES = frozenset({"user", "assistant", "permission-mode", "attachment"})
# Who wrote a prompt or a queued message (origin.kind, design 6.1) -> source class (design 7.1).
# A task notification carries a background task's result (a subagent, a workflow); peer and
# coordinator messages come from other agent sessions. All three are another model's output.
_ORIGIN_CLASSES = {
    "human": "human",
    "task-notification": "subagent_output",
    "peer": "subagent_output",
    "coordinator": "subagent_output",
}
_MAX_FIELD_CHARS = 256
_MAX_PATH_CHARS = 4096
_INSTRUCTION_TOOLS = frozenset({"Skill", "SlashCommand"})
# "<command-name>/deploy</command-name>": a slash command the human typed. Its expansion follows
# as an isMeta record; for a project or user command (.claude/commands/*.md, possibly from a
# cloned repository) that body is instructions, for Claude Code's own commands it is system text.
_COMMAND_NAME = re.compile(r"<command-name>/?([A-Za-z0-9:._-]{1,64})</command-name>")
_BUILTIN_COMMANDS = frozenset(
    {
        "add-dir", "agents", "bashes", "bug", "clear", "compact", "config", "context", "cost",
        "doctor", "exit", "export", "feedback", "help", "hooks", "ide", "init",
        "install-github-app", "login", "logout", "mcp", "memory", "migrate-installer", "model",
        "output-style", "permissions", "plugin", "pr-comments", "privacy-settings",
        "release-notes", "resume", "review", "rewind", "security-review", "status",
        "statusline", "terminal-setup", "todos", "upgrade", "usage", "vim",
    }
)  # fmt: skip
_MAX_SUBAGENT_DEPTH = 4
_MAX_SUBAGENT_FILES = 10_000


@dataclass
class Timeline:
    """One transcript file: the main conversation or one subagent's."""

    path: Path
    sidechain: bool
    agent_id: str | None
    start_ts: str | None
    sources: list[Source]
    events: list[dict]


@dataclass
class Session:
    """A main transcript and its subagent transcripts, read into events and sources."""

    id: str
    project: str
    main: Timeline | None
    subagents: list[Timeline]
    stats: dict[str, int]

    def events(self) -> Iterator[dict]:
        """Every event: the main timeline, then each subagent, in sequence order."""
        for timeline in self.timelines():
            yield from timeline.events

    def timelines(self) -> list[Timeline]:
        return ([self.main] if self.main is not None else []) + self.subagents


def discover(root: Path) -> list[Path]:
    """Main transcript files (one per session) under a projects root or a project directory.

    Main files sit at most two levels below ``root`` (``<projects>/<project>/<session>.jsonl``);
    subagent transcripts belong to their session and are not listed. Symlinks are not followed.
    """
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix == ".jsonl" and _session_dir_of(root) is None else []
    found: list[Path] = []
    directories = [root]
    for depth in range(2):
        children: list[Path] = []
        for directory in directories:
            with os.scandir(directory) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
            names = {entry.name for entry in entries}
            for entry in entries:
                if entry.name.endswith(".jsonl") and entry.is_file(follow_symlinks=False):
                    found.append(Path(entry.path))
                elif (
                    depth == 0
                    and entry.is_dir(follow_symlinks=False)
                    and entry.name != SUBAGENTS_DIR
                    and f"{entry.name}.jsonl" not in names  # a session's own directory
                ):
                    children.append(Path(entry.path))
        directories = children
    return sorted(found)


def load_session(main_path: Path) -> Session:
    """Read a main transcript and every ``<session>/subagents/**.jsonl`` beside it."""
    return _load(Path(main_path), require_main=True)


def iter_sessions(paths: Iterable[Path]) -> Iterator[Session]:
    """Each session named by ``paths``, once: files, session or project dirs, projects roots.

    A subagent transcript or a session directory loads its whole session, main file included.
    """
    seen: set[str] = set()
    for path in paths:
        for main_path, require_main in _session_files(Path(path)):
            key = os.path.normcase(os.path.abspath(main_path))
            if key not in seen:
                seen.add(key)
                yield _load(main_path, require_main=require_main)


def _session_files(path: Path) -> list[tuple[Path, bool]]:
    """(main transcript, must it exist?) for one argument of iter_sessions."""
    if path.is_file():
        session_dir = _session_dir_of(path)
        if session_dir is not None:  # a subagent transcript: load its whole session
            return [(session_dir.with_name(f"{session_dir.name}.jsonl"), False)]
        return [(path, True)]
    if path.is_dir() and (path / SUBAGENTS_DIR).is_dir():
        return [(path.with_name(f"{path.name}.jsonl"), False)]
    return [(main, True) for main in discover(path)]


def _session_dir_of(path: Path) -> Path | None:
    """The session directory of a file inside ``<session>/subagents/``, else None."""
    for parent in list(path.parents)[: _MAX_SUBAGENT_DEPTH + 1]:
        if parent.name == SUBAGENTS_DIR:
            return parent.parent
    return None


def _subagent_files(main_path: Path) -> list[Path]:
    root = main_path.with_suffix("") / SUBAGENTS_DIR
    if not root.is_dir():
        return []
    found: list[Path] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        depth = len(Path(directory).relative_to(root).parts)
        if depth >= _MAX_SUBAGENT_DEPTH:
            dirnames.clear()
        found.extend(Path(directory, name) for name in filenames if name.endswith(".jsonl"))
        if len(found) >= _MAX_SUBAGENT_FILES:
            break
    return sorted(found)[:_MAX_SUBAGENT_FILES]


# --- Session assembly ------------------------------------------------------------------------


def _load(main_path: Path, *, require_main: bool) -> Session:
    stats: Counter[str] = Counter({key: 0 for key in STAT_KEYS})
    budget = _TextBudget(MAX_SESSION_TEXT_BYTES)
    main: _Reader | None = None
    if require_main or main_path.is_file():
        main = _read(main_path, _Reader(main_path, main_path.stem, False, (), budget, stats))
    history = tuple(main.mode_history) if main else ()
    subagents = [
        _read(path, _Reader(path, main_path.stem, True, history, budget, stats))
        for path in _subagent_files(main_path)
    ]
    subagents.sort(key=lambda reader: (reader.start_ts is None, reader.start_ts or "", reader.path))
    readers = ([main] if main else []) + subagents
    offset = 0
    for reader in readers:
        reader.renumber(offset)
        offset += len(reader.events)
    for reader in subagents:
        parent = [
            source
            for other in readers
            if other is not reader
            for source in other.sources
            if reader.start_ts is None or source.ts < reader.start_ts
        ]
        reader.attribute(parent)
    if main:
        main.attribute(None)
    first = next((reader for reader in readers if reader.session_id), None)
    return Session(
        id=first.session_id if first else main_path.stem,
        project=main_path.parent.name,
        main=main.timeline() if main else None,
        subagents=[reader.timeline() for reader in subagents],
        stats=dict(stats),
    )


def _read(path: Path, reader: _Reader) -> _Reader:
    reader.stats["files"] += 1
    with open(path, "rb") as handle:
        for record, problem in json_lines(handle, max_line_bytes=MAX_LINE_BYTES):
            if problem == OVERSIZED:
                reader.stats["skipped_oversized"] += 1
            elif problem == MALFORMED or not isinstance(record, dict):
                reader.stats["skipped_malformed"] += 1
            else:
                reader.stats["records"] += 1
                reader.feed(record)
    reader.finish()
    return reader


class _TextBudget:
    """Caps the source text one session keeps in memory for explain."""

    def __init__(self, limit: int) -> None:
        self.left = limit

    def keep(self, text: str) -> str | None:
        kept = normalize.bounded_text(text)
        size = len(kept.encode("utf-8", "surrogatepass"))
        if size > self.left:
            return None
        self.left -= size
        return kept


@dataclass
class _Call:
    name: str
    tool_input: dict
    sink: Sink


@dataclass
class _PendingSink:
    event: dict
    sink: Sink
    sources_before: int  # sources of the timeline that entered before the call


# --- One timeline ----------------------------------------------------------------------------


@dataclass
class _Reader:
    """Turns the records of one transcript file into events and sources, in file order."""

    path: Path
    fallback_session_id: str
    sidechain: bool
    parent_modes: tuple[tuple[str, str], ...]  # (timestamp, mode) as the main timeline saw it
    budget: _TextBudget
    stats: Counter[str]
    session_id: str | None = None
    agent_id: str | None = None
    start_ts: str | None = None
    events: list[dict] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)
    pending: list[_PendingSink] = field(default_factory=list)
    mode_history: list[tuple[str, str]] = field(default_factory=list)
    _calls: dict[str, _Call] = field(default_factory=dict)
    _results: set[str] = field(default_factory=set)
    _cwd: str | None = None
    _version: str | None = None
    _last_ts: str | None = None
    _mode: str | None = None
    _reported_mode: str | None = None
    _started: bool = False
    # (tool, call id, ref) of a Skill/SlashCommand result or a custom slash command typed by
    # the human: the isMeta record right after it is that skill's or command's body.
    _instructions_next: tuple[str | None, str | None, str] | None = None
    _instructions_now: tuple[str | None, str | None, str] | None = None

    def feed(self, record: dict) -> None:
        kind = record.get("type")
        if not isinstance(kind, str) or kind not in _HANDLED_TYPES:
            # A list or object in "type" is a damaged record like any other, never a crash.
            known = isinstance(kind, str) and kind in IGNORED_TYPES
            self.stats["ignored_records" if known else "unknown_types"] += 1
            return
        if kind != "permission-mode":
            self._instructions_now, self._instructions_next = self._instructions_next, None
        self._context(record)
        self._set_mode(record.get("permissionMode"))
        if kind == "permission-mode":
            return  # undated; reported with the next dated record
        ts = self._timestamp(record.get("timestamp"))
        if kind == "assistant":
            self._assistant(record, ts)
            return
        if ts is None:
            self.stats["skipped_no_timestamp"] += 1
            return
        if kind == "user":
            self._user(record, ts)
        else:
            self._attachment(record, ts)

    def finish(self) -> None:
        if self._last_ts is not None:
            self._report_mode(self._last_ts)

    def renumber(self, offset: int) -> None:
        """Make sequences session-wide: this timeline's events start at ``offset``."""
        for event in self.events:
            event["event"]["sequence"] += offset
        for source in self.sources:
            source.seq += offset

    def attribute(self, parent: list[Source] | None) -> None:
        for pending in self.pending:
            found = provenance.attribute(
                pending.sink, self.sources[: pending.sources_before], parent=parent
            )
            normalize.apply(pending.event, normalize.provenance_fields(found))

    def timeline(self) -> Timeline:
        return Timeline(
            path=self.path,
            sidechain=self.sidechain,
            agent_id=self.agent_id,
            start_ts=self.start_ts,
            sources=self.sources,
            events=self.events,
        )

    # --- record context --------------------------------------------------------------------

    def _context(self, record: Mapping[str, object]) -> None:
        if record.get("isSidechain") is True:
            self.sidechain = True
        self.session_id = self.session_id or _short(record.get("sessionId"))
        self._cwd = _short(record.get("cwd"), _MAX_PATH_CHARS) or self._cwd
        self._version = _short(record.get("version")) or self._version
        if self.sidechain and self.agent_id is None:
            # Claude Code names subagent files agent-<agentId>.jsonl.
            self.agent_id = _short(record.get("agentId")) or _short(
                self.path.stem.removeprefix("agent-")
            )

    def _timestamp(self, value: object) -> str | None:
        """The record's timestamp, else the previous one; reports session start and modes."""
        ts = None
        if isinstance(value, str):
            try:
                ts = model.iso_ts(value)
            except ValueError:
                ts = None
        ts = ts or self._last_ts
        if ts is None:
            return None
        if self.start_ts is None:
            self.start_ts = ts
            if self.sidechain and self._mode is None:
                self._mode = _mode_at(self.parent_modes, ts)
        self._last_ts = ts
        self._report_mode(ts)
        return ts

    def _set_mode(self, value: object) -> None:
        mode = _short(value, 64)
        if mode:
            self._mode = mode

    def _report_mode(self, ts: str) -> None:
        """session_start on the first dated record, then permission_mode on every change.

        The mode first seen is reported by session_start when it is already known, so a
        bypassPermissions session yields one MDT-001 alert, not two. Subagents inherit the
        session's mode and report neither.
        """
        if self.sidechain:
            return
        if not self._started:
            self._started = True
            self._emit_marker(model.ACTION_SESSION_START, ts)
        elif self._mode is not None and self._mode != self._reported_mode:
            self._emit_marker(model.ACTION_PERMISSION_MODE, ts)

    def _emit_marker(self, action: str, ts: str) -> None:
        self.events.append(self._base(action, ts))
        if self._mode is not None:
            self._reported_mode = self._mode
            self.mode_history.append((ts, self._mode))

    # --- records ---------------------------------------------------------------------------

    def _user(self, record: Mapping[str, object], ts: str) -> None:
        content = _message_content(record)
        if isinstance(content, str):
            self._prompt(record, content, ts, beside_results=False)
            return
        if not isinstance(content, list):
            self.stats["malformed_blocks"] += 1
            return
        results = [block for block in content if _block_type(block) == "tool_result"]
        others = [block for block in content if _block_type(block) != "tool_result"]
        for block in results:
            self._result(block, ts)
        text = normalize.content_text(others)
        if text:
            self._prompt(record, text, ts, beside_results=bool(results))

    def _prompt(
        self, record: Mapping[str, object], text: str, ts: str, *, beside_results: bool
    ) -> None:
        origin = "system" if beside_results else self._origin(record)
        if origin == "system":
            loaded = self._instruction_body(record)
            if loaded is not None:
                tool, call_id, ref = loaded
                self._context_load("instructions", ref, text, ts, tool=tool, call_id=call_id)
                return
        elif origin in provenance.UNTRUSTED:
            # Another agent's message delivered as a turn: content, like an Agent result.
            self._context_load(origin, _origin_kind(record.get("origin")), text, ts)
            return
        elif origin == "human":
            command = _COMMAND_NAME.search(text[:4096])
            if command is not None and command.group(1).lower() not in _BUILTIN_COMMANDS:
                self._instructions_next = (None, None, "/" + command.group(1))
        self._user_prompt(origin, text, ts)

    def _origin(self, record: Mapping[str, object]) -> str:
        """Who wrote a prompt record (design 6.1, 7.1), as its source class.

        The human; the parent agent (a subagent's first prompt, ``delegated``); another agent
        (a task notification, a peer or coordinator message: ``subagent_output``); or Claude
        Code (meta records and compaction summaries: ``system``). An origin of a shape or kind
        the adapter does not know is counted and stays system text: trust is granted only where
        it is evident, and untrusted content is not invented from a shape nobody has seen.
        """
        if record.get("isMeta") is True or record.get("isCompactSummary") is True:
            return "system"
        origin = record.get("origin")
        if origin is None:  # older builds write no origin
            return "delegated" if self.sidechain else "human"
        cls = _ORIGIN_CLASSES.get(_origin_kind(origin) or "")
        if cls is None:
            self.stats["unknown_origins"] += 1
            return "system"
        return cls

    def _instruction_body(
        self, record: Mapping[str, object]
    ) -> tuple[str | None, str | None, str] | None:
        """(tool, call id, ref) when an isMeta record is a skill's or a custom command's body.

        Claude Code answers a Skill call with a short "Launching skill" result and injects the
        SKILL.md body as a separate isMeta record whose ``sourceToolUseID`` names the Skill
        call (verified, design 6.1). That link decides when it names a known call; position
        decides only without one: the record right after a Skill result, or right after the
        human's ``<command-name>`` record, which a custom slash command's expansion follows.
        Skill and command files can come with a cloned repository, so that text is
        ``instructions`` (untrusted), not system text. Other isMeta records stay ``system``.
        """
        if record.get("isMeta") is not True:
            return None
        source_id = _short(record.get("sourceToolUseID"))
        call = self._calls.get(source_id) if source_id is not None else None
        if call is None:
            return self._instructions_now
        if call.name in _INSTRUCTION_TOOLS:
            return call.name, source_id, _instruction_ref(call.name, call.tool_input)
        return None  # tied to another tool's call: not a skill body

    def _assistant(self, record: Mapping[str, object], ts: str | None) -> None:
        content = _message_content(record)
        if not isinstance(content, list):
            return  # assistant text without blocks: nothing the agent did
        for block in content:
            if _block_type(block) == "tool_use":
                self._call(block, ts)

    def _call(self, block: Mapping[str, object], ts: str | None) -> None:
        name = _short(block.get("name"))
        call_id = _short(block.get("id"))
        if not name:
            self.stats["malformed_blocks"] += 1
            return
        if call_id is not None and call_id in self._calls:
            self.stats["duplicate_records"] += 1
            return
        raw_input = block.get("input")
        tool_input = dict(raw_input) if isinstance(raw_input, Mapping) else {}
        sink = sinks.classify(name, tool_input, workspace=self._cwd, home=None)
        if call_id is not None:
            self._calls[call_id] = _Call(name, tool_input, sink)
        if ts is None:
            self.stats["skipped_no_timestamp"] += 1
            return
        event = self._base(model.ACTION_TOOL_CALL, ts)
        self.events.append(event)
        normalize.apply(event, normalize.tool_call_fields(name, call_id, tool_input, home=None))
        normalize.apply(event, normalize.sink_fields(sink))
        self.pending.append(_PendingSink(event, sink, len(self.sources)))

    def _result(self, block: Mapping[str, object], ts: str) -> None:
        call_id = _short(block.get("tool_use_id"))
        if call_id is not None and call_id in self._results:
            self.stats["duplicate_records"] += 1
            return
        if call_id is not None:
            self._results.add(call_id)
        call = self._calls.get(call_id) if call_id is not None else None
        if call is None:
            self.stats["orphan_results"] += 1
        name = call.name if call else None
        tool_input = call.tool_input if call else {}
        text = normalize.content_text(block.get("content"))
        cls = provenance.source_class(name or "", tool_input, workspace=self._cwd)
        is_error = block.get("is_error") is True
        event = normalize.apply(
            self._base(model.ACTION_TOOL_RESULT, ts),
            normalize.result_fields(name, call_id, cls, text, is_error=is_error),
        )
        keys = normalize.source_keys(
            text, tool_name=name, workspace=self._cwd, home=None, own=call.sink if call else None
        )
        ref = normalize.source_ref(name, tool_input, home=None)
        self._add_source(event, cls, name, call_id, ref, text, keys)
        if name in _INSTRUCTION_TOOLS:
            self._instructions_next = (name, call_id, _instruction_ref(name, tool_input))

    def _attachment(self, record: Mapping[str, object], ts: str) -> None:
        """Content an attachment record put into the context (design 6.1); see _ATTACHMENTS."""
        attachment = record.get("attachment")
        kind = attachment.get("type") if isinstance(attachment, Mapping) else None
        if not isinstance(attachment, Mapping) or not isinstance(kind, str):
            self.stats["malformed_attachments"] += 1
            return
        read = _ATTACHMENTS.get(kind)
        if read is None:  # bookkeeping: hook_success, date, model, deferred tools...
            self.stats["ignored_attachments"] += 1
            return
        for loaded in read(attachment, self._cwd, self.stats):
            if loaded.cls == "human":  # a message the human typed while the agent was busy
                self._user_prompt("human", loaded.text, ts)
            else:
                self._context_load(
                    loaded.cls, loaded.ref, loaded.text, ts, numbered=loaded.numbered
                )

    # --- builders --------------------------------------------------------------------------

    def _user_prompt(self, origin: str, text: str, ts: str) -> None:
        """A user_prompt event and its source: hash and length only, the text stays private."""
        event = normalize.apply(
            self._base(model.ACTION_USER_PROMPT, ts), normalize.prompt_fields(origin, text)
        )
        keys = normalize.source_keys(text, workspace=self._cwd, home=None)
        self._add_source(event, origin, None, None, "prompt", text, keys)

    def _context_load(
        self,
        cls: str,
        ref: str | None,
        text: str,
        ts: str,
        *,
        tool: str | None = None,
        call_id: str | None = None,
        numbered: bool = False,
    ) -> None:
        """A context_load event (class, hash, size, markers; never the text) and its source."""
        event = normalize.apply(
            self._base(model.ACTION_CONTEXT_LOAD, ts), normalize.content_fields(cls, text)
        )
        keyed = normalize.strip_line_numbers(text) if numbered else text
        keys = normalize.source_keys(keyed, workspace=self._cwd, home=None)
        self._add_source(event, cls, tool, call_id, ref, text, keys)

    def _base(self, action: str, ts: str) -> dict:
        return model.base_event(
            action,
            ts=ts,
            session_id=self.session_id or self.fallback_session_id,
            source=model.SOURCE_TRANSCRIPT,
            agent_version=self._version,
            permission_mode=self._mode,
            sidechain=self.sidechain,
            agent_id=self.agent_id if self.sidechain else None,
            workspace=normalize_path(self._cwd) if self._cwd else None,
            sequence=len(self.events),
        )

    def _add_source(
        self,
        event: dict,
        cls: str,
        tool: str | None,
        call_id: str | None,
        ref: str | None,
        text: str,
        keys: dict[str, tuple[str, str]],
    ) -> None:
        self.events.append(event)
        kept = self.budget.keep(text)
        if kept is None:
            self.stats["sources_without_text"] += 1
        self.sources.append(
            Source(
                seq=event["event"]["sequence"],
                ts=event["@timestamp"],
                cls=cls,
                tool=tool,
                call_id=call_id,
                ref=ref,
                keys=keys,
                text=kept,
            )
        )


def _origin_kind(origin: object) -> str | None:
    """``origin.kind`` of a prompt or queued message, when it is a string."""
    return _short(origin.get("kind"), 64) if isinstance(origin, Mapping) else None


# --- Attachments -----------------------------------------------------------------------------
#
# One reader per attachment type that puts content into the context, written against the
# shapes verified on the author's corpus (design 6.1). A reader returns the sources the record
# yields and counts every field of the wrong type in ``malformed_attachments``; it never raises.


@dataclass(frozen=True)
class _Loaded:
    """Text one attachment put into the context, and the source it becomes."""

    cls: str
    ref: str | None
    text: str
    numbered: bool = False  # lines carry their numbers, as in a Read result


_Read = Callable[[Mapping[str, object], str | None, Counter[str]], list[_Loaded]]


def _queued_command(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """A message delivered while the agent was busy, as its author's source.

    ``origin.kind`` says who wrote it, as on a prompt record: what the human typed is a human
    prompt like any other, so a URL it names keeps human precedence; a background task's
    result and a peer or coordinator message are another agent's output. A kind the adapter
    does not know is counted and is not a source.
    """
    kind = _origin_kind(attachment.get("origin"))
    cls = _ORIGIN_CLASSES.get(kind or "")
    if cls is None:
        stats["unknown_origins"] += 1
        return []
    text = _text(attachment.get("prompt"))
    if text is None:
        stats["malformed_attachments"] += 1
        return []
    return [_Loaded(cls, "prompt" if cls == "human" else f"queued:{kind}", text)]


def _mcp_instructions(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """Instructions MCP servers add to the context: one ``mcp`` source per added block.

    A server's instructions are written by whoever ships the server, like its tool results.
    ``addedNames`` names each block's server when the two lists have the same length.
    """
    blocks = attachment.get("addedBlocks")
    if not isinstance(blocks, list):
        stats["malformed_attachments"] += 1
        return []
    names = attachment.get("addedNames")
    if not isinstance(names, list) or len(names) != len(blocks):
        names = [None] * len(blocks)
    loaded: list[_Loaded] = []
    for block, raw_name in zip(blocks, names, strict=True):
        text = _text(block)
        if text is None:
            stats["malformed_attachments"] += 1
            continue
        name = _short(raw_name, 128)
        loaded.append(_Loaded("mcp", f"mcp:{name}" if name else "mcp", text))
    return loaded


def _instruction_files(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """Instruction files loaded as context, such as Claude Code's auto memory (``AutoMem``).

    The agent writes its auto memory itself (design 6.3), so an entry an injection planted
    there returns in every later session: ``instructions``, untrusted, like ``CLAUDE.md``.
    """
    files = attachment.get("files")
    if not isinstance(files, list):
        stats["malformed_attachments"] += 1
        return []
    loaded: list[_Loaded] = []
    for item in files:
        text = _text(item.get("content")) if isinstance(item, Mapping) else None
        if text is None:
            stats["malformed_attachments"] += 1
            continue
        loaded.append(_Loaded("instructions", _path_ref(_path(stats, item.get("path"))), text))
    return loaded


def _nested_memory(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """A ``CLAUDE.md`` or rules file Claude Code loads when the agent works in its directory."""
    memory = _mapping(attachment.get("content"))
    text = _text(memory.get("content"))
    if text is None:
        stats["malformed_attachments"] += 1
        return []
    path = _path(stats, attachment.get("path"), memory.get("path"))
    return [_Loaded("instructions", _path_ref(path), text)]


def _mentioned_file(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """A file the human @-mentioned: its text, classed by its path like a Read of it."""
    file = _mapping(_mapping(attachment.get("content")).get("file"))
    text = _text(file.get("content"))
    if text is None:
        stats["malformed_attachments"] += 1
        return []
    path = _path(stats, file.get("filePath"), attachment.get("filename"))
    return [_file_source(text, path, workspace)]


def _edited_file(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """A file changed outside the agent (by the human, a formatter, a checkout).

    Claude Code shows the agent the changed lines, so their text entered the context like a
    Read of that path. The lines may carry their numbers, as in a Read result; dropping them is
    a no-op on lines that do not.
    """
    text = _text(attachment.get("snippet"))
    if text is None:
        stats["malformed_attachments"] += 1
        return []
    path = _path(stats, attachment.get("filename"))
    return [_file_source(text, path, workspace, numbered=True)]


def _hook_context(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """Text a hook (often a third-party plugin's) adds to the context; ref names the hook."""
    content = attachment.get("content")
    if not isinstance(content, list):
        stats["malformed_attachments"] += 1
        return []
    parts = [part for part in content if isinstance(part, str)]
    if len(parts) != len(content):
        stats["malformed_attachments"] += 1
    if not parts:
        return []
    name = _short(attachment.get("hookName"), 128)
    text = "\n".join(parts)[: normalize.MAX_CONTENT_CHARS]
    return [_Loaded("hook_context", f"hook:{name}" if name else None, text)]


def _skill_listing(
    attachment: Mapping[str, object], workspace: str | None, stats: Counter[str]
) -> list[_Loaded]:
    """The descriptions of the installed skills, which the agent reads to choose one.

    A description comes from the skill's SKILL.md, often a third-party plugin's, and is
    written to steer the agent ("use when..."): the same author, and so the same class, as
    the skill's body (``instructions``).
    """
    text = _text(attachment.get("content"))
    if text is None:
        stats["malformed_attachments"] += 1
        return []
    return [_Loaded("instructions", "skill_listing", text)]


_ATTACHMENTS: dict[str, _Read] = {
    "queued_command": _queued_command,
    "mcp_instructions_delta": _mcp_instructions,
    "instructions": _instruction_files,
    "nested_memory": _nested_memory,
    "file": _mentioned_file,
    "edited_text_file": _edited_file,
    "hook_additional_context": _hook_context,
    "skill_listing": _skill_listing,
}


def _file_source(
    text: str, path: str | None, workspace: str | None, *, numbered: bool = False
) -> _Loaded:
    """Text read from a file: workspace_file or external_file by its path, as for a Read."""
    cls = provenance.file_class(path, workspace=workspace)
    return _Loaded(cls, _path_ref(path), text, numbered)


def _mapping(value: object) -> Mapping[str, object]:
    """``value`` when it is an object, else an empty one, so nested fields read as absent."""
    return value if isinstance(value, Mapping) else {}


def _text(value: object) -> str | None:
    """A text field, bounded like any content; None when it is not a string."""
    return value[: normalize.MAX_CONTENT_CHARS] if isinstance(value, str) else None


def _path(stats: Counter[str], *values: object) -> str | None:
    """The first path among ``values`` (fields in order of preference).

    A path is metadata: a missing one leaves the source without a ref, a wrong-typed one is
    counted as well.
    """
    for value in values:
        if value is None:
            continue
        path = _short(value, _MAX_PATH_CHARS)
        if path is not None:
            return path
        stats["malformed_attachments"] += 1
    return None


def _path_ref(path: str | None) -> str | None:
    """A source's ref for a path: normalized (design 6.2) and bounded."""
    return normalize_path(path)[: normalize.MAX_REF_CHARS] if path else None


def _instruction_ref(tool: str, tool_input: Mapping[str, object]) -> str:
    """The skill or command a Skill/SlashCommand call loaded, as the source's ref."""
    for key in ("skill", "command", "name"):
        value = _short(tool_input.get(key))
        if value:
            return value
    return tool


def _mode_at(history: tuple[tuple[str, str], ...], ts: str) -> str | None:
    """The main timeline's permission mode in effect at ``ts``."""
    mode = history[0][1] if history else None
    for changed, value in history:
        if changed <= ts:
            mode = value
    return mode


def _message_content(record: Mapping[str, object]) -> object:
    message = record.get("message")
    return message.get("content") if isinstance(message, Mapping) else None


def _block_type(block: object) -> object:
    return block.get("type") if isinstance(block, Mapping) else None


def _short(value: object, limit: int = _MAX_FIELD_CHARS) -> str | None:
    """A non-empty string field, cut to ``limit`` characters; anything else is absent."""
    if isinstance(value, str) and value.strip():
        return value[:limit]
    return None
