"""Live Claude Code hook sensor (design 7.6, 8): one payload in, enriched events out, fail-open.

Claude Code starts the sensor for every hook event it is registered for and waits for it, so
the sensor must never break, block or slow the agent: it always exits 0, never writes to stdout
(Claude Code reads stdout as hook output) and reads at most 8 MiB of stdin. Each invocation has
a 2 s wall-clock budget: classification, extraction and attribution run in a worker that is
abandoned when the budget runs out, and the event is written without what did not finish
(``mandante.provenance.verdict: "skipped"``). Failures go to one capped error log next to the
event log.

A hook process sees one payload and exits, so what provenance needs is kept per session in the
state directory, keyed by a sanitized session id:

- ``<id>.jsonl``: one line per source (design 7.6) holding salted sha256 hashes of its
  indicators, never content or plaintext indicators; plus one line per subagent start. Past
  MAX_STATE_BYTES only its last MAX_STATE_BYTES are read, and the tool call says so
  (``mandante.provenance.state_truncated``);
- ``<id>.prompts.jsonl``: a copy of the human and delegated prompt lines and the subagent
  starts, read in full when the main file is cut, so human precedence and subagent scoping
  survive a long session;
- ``<id>.seq``: one byte per emitted event, so ``event.sequence`` follows arrival order;
- ``<id>.mode``: the main conversation's last permission mode.

Subagent payloads share the parent's session id. A subagent's tool call sees its own results
and the delegated prompts written before it started, and resolves those through the rest of the
session, as the transcript adapter does with the parent timeline.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import stat
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from mandante import emit, indicators, model, normalize, provenance, sanitize, sinks
from mandante.provenance import Provenance, Source
from mandante.sinks import Sink

BUDGET_SECONDS = 2.0
# Part of the budget kept for writing the event once analysis is done or abandoned.
WRITE_RESERVE_SECONDS = 0.2
MAX_STDIN_BYTES = 8 * 1024 * 1024
MAX_STATE_BYTES = 32 * 1024 * 1024
MAX_ERROR_LOG_BYTES = 1024 * 1024
ROTATE_BYTES = 50 * 1024 * 1024
STATE_MAX_AGE_SECONDS = 30 * 24 * 3600
SALT_BYTES = 32
MAX_SESSION_FILE_ID = 128
ERROR_LOG_NAME = "sensor-errors.log"
SALT_NAME = "salt"
MAX_PROMPT_STATE_BYTES = 4 * 1024 * 1024
STATE_SUFFIXES = (".prompts.jsonl", ".jsonl", ".seq", ".mode")
_PROMPT_CLASSES = frozenset({"human", "delegated"})

_TOOL_EVENTS = frozenset({"PreToolUse", "PostToolUse", "PostToolUseFailure"})
HANDLED_EVENTS = frozenset(
    {
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "SubagentStart",
    }
)

_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
# Device names Windows reserves in any directory, with or without an extension.
_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{digit}" for digit in range(10)}
    | {f"lpt{digit}" for digit in range(10)}
)
_MAX_FIELD_CHARS = 512
_MAX_CLEANUP_ENTRIES = 10_000
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)
_HASH_LENGTH = 64


class PayloadError(ValueError):
    """The payload of a handled hook event lacks what the sensor needs."""


class BudgetExceeded(Exception):
    """A step did not finish within the invocation's wall-clock budget."""


def handle(
    payload: dict,
    *,
    log_path: Path,
    state_dir: Path,
    now: float | None = None,
    excerpts: bool = True,
) -> dict | None:
    """Process one hook payload; returns the event it emitted, before output sanitization.

    Returns None for events the sensor does not handle and for SubagentStart, which only
    updates the state. When a permission-mode change is reported as well, the
    ``permission_mode`` event is written first and the payload's own event is returned.
    ``excerpts=False`` drops the tool-input excerpts (``--no-excerpts``, design 12).
    Raises PayloadError for a malformed payload and OSError when the state or log cannot be
    written; ``main`` is the fail-open boundary.
    """
    return _handle(
        payload,
        log_path=Path(log_path),
        state_dir=Path(state_dir),
        now=now,
        deadline=time.monotonic() + BUDGET_SECONDS,
        excerpts=excerpts,
    )


def main(argv: list[str] | None = None, stdin: IO | None = None) -> int:
    """``mandante hook``: read one payload from stdin and handle it. Always returns 0.

    ``argv`` holds the arguments after ``hook`` (``--log PATH``, ``--state-dir DIR``,
    ``--no-excerpts``); None means none. ``stdin`` defaults to the process's standard input.
    """
    deadline = time.monotonic() + BUDGET_SECONDS
    log_path: Path | None = None
    context = "hook"
    try:
        options = _options(argv or [], os.environ)
        log_path = options.log_path
        for problem in options.problems:
            _record_error(log_path, context, PayloadError(problem))
        payload = json.loads(_read_stdin(stdin, deadline))
        if isinstance(payload, dict) and isinstance(payload.get("hook_event_name"), str):
            context = payload["hook_event_name"][:64]
        _handle(
            payload,
            log_path=log_path,
            state_dir=options.state_dir,
            now=None,
            deadline=deadline,
            excerpts=options.excerpts,
        )
    except BaseException as exc:  # fail-open: no error, exit or interrupt may reach the agent
        _record_error(log_path, context, exc)
    return 0


def state_file_id(session_id: str) -> str:
    """File-name-safe id for a session: the id itself when it is plainly safe, else its hash.

    Session ids come from the payload, so a hostile one (``../../x``, ``NUL``, 10 KB long)
    must not choose where the sensor writes.
    """
    safe = (
        0 < len(session_id) <= MAX_SESSION_FILE_ID
        and session_id[0].isascii()
        and session_id[0].isalnum()
        and all(char in _ID_CHARS for char in session_id)
        and session_id.split(".", 1)[0].lower() not in _RESERVED_NAMES
    )
    if safe:
        return session_id
    return "sid-" + hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()


# --- One payload -----------------------------------------------------------------------------


def _handle(
    payload: object,
    *,
    log_path: Path,
    state_dir: Path,
    now: float | None,
    deadline: float,
    excerpts: bool,
) -> dict | None:
    if not isinstance(payload, Mapping):
        raise PayloadError("the payload is not a JSON object")
    name = payload.get("hook_event_name")
    if name not in HANDLED_EVENTS:
        return None
    hook = _Payload.read(payload)
    sensor = _Sensor(
        hook=hook,
        state=_State(state_dir, hook.session_id),
        ts=model.iso_ts(time.time() if now is None else now),
        deadline=deadline,
        log_path=log_path,
    )
    events = sensor.run()
    if not events:
        return None
    if not excerpts:
        events = [normalize.without_excerpts(event) for event in events]
    with emit.JsonlWriter(log_path, rotate_bytes=ROTATE_BYTES) as writer:
        for event in events:
            writer.write(event)
    return events[-1]


@dataclass(frozen=True)
class _Payload:
    """The fields of a hook payload the sensor uses, type-checked and bounded."""

    event: str
    session_id: str
    cwd: str | None
    mode: str | None
    agent_id: str | None
    tool_name: str | None
    call_id: str | None
    tool_input: dict
    raw: Mapping[str, object]

    @classmethod
    def read(cls, payload: Mapping[str, object]) -> _Payload:
        """Raises PayloadError before any state changes when a required field is missing."""
        event = str(payload["hook_event_name"])
        session_id = _field(payload, "session_id")
        if session_id is None:
            raise PayloadError(f"{event} payload has no session_id")
        tool_input = payload.get("tool_input")
        hook = cls(
            event=event,
            session_id=session_id,
            cwd=_field(payload, "cwd", 4096),
            mode=_field(payload, "permission_mode", 64),
            agent_id=_field(payload, "agent_id"),
            tool_name=_field(payload, "tool_name"),
            call_id=_field(payload, "tool_use_id"),
            tool_input=dict(tool_input) if isinstance(tool_input, Mapping) else {},
            raw=payload,
        )
        if event in _TOOL_EVENTS and hook.tool_name is None:
            raise PayloadError(f"{event} payload has no tool_name")
        if event == "UserPromptSubmit" and not isinstance(payload.get("prompt"), str):
            raise PayloadError(f"{event} payload has no prompt")
        if event == "SubagentStart" and hook.agent_id is None:
            raise PayloadError(f"{event} payload has no agent_id")
        return hook

    @property
    def tool(self) -> str:
        return self.tool_name or ""  # read() guarantees a name for tool events


@dataclass
class _Sensor:
    """Turns one validated payload into events and state updates."""

    hook: _Payload
    state: _State
    ts: str
    deadline: float
    log_path: Path
    _failure: str = "error"  # why the last analysis step returned nothing (skip_reason)

    def run(self) -> list[dict]:
        hook = self.hook
        if hook.event == "SubagentStart":
            # The marker orders sources only; it takes no sequence, so a gap in event.sequence
            # always means a lost event.
            seq = self.state.peek_sequence()
            self.state.append({"seq": seq, "ts": self.ts, "agent_start": hook.agent_id})
            return []
        mode_changed = self._mode_changed()
        seq = self.state.next_sequence(2 if mode_changed else 1)
        events = []
        if mode_changed:
            events.append(self._base(model.ACTION_PERMISSION_MODE, seq))
            seq += 1
        if hook.event == "SessionStart":
            events.append(self._session_start(seq))
        elif hook.event == "UserPromptSubmit":
            events.append(self._prompt(seq))
        elif hook.event == "PreToolUse":
            events.append(self._tool_call(seq))
        else:
            events.append(self._tool_result(seq))
        return events

    def _mode_changed(self) -> bool:
        """Report the main conversation's mode when first seen or changed (design 5.2).

        SessionStart carries the mode itself, so it is recorded without a separate event;
        subagent payloads carry the session's mode and never report it.
        """
        hook = self.hook
        if hook.agent_id is not None or hook.mode is None:
            return False
        previous = self.state.mode()
        if previous == hook.mode:
            return False
        self.state.set_mode(hook.mode)
        return hook.event != "SessionStart"

    def _session_start(self, seq: int) -> dict:
        _remove_stale_state(self.state.directory, keep={self.log_path.name})
        event = self._base(model.ACTION_SESSION_START, seq)
        source = _field(self.hook.raw, "source", 64)
        if source:
            model.set_field(event, model.F_MANDANTE_SESSION_SOURCE, source)
        return event

    def _prompt(self, seq: int) -> dict:
        prompt = str(self.hook.raw["prompt"])
        event = normalize.apply(
            self._base(model.ACTION_USER_PROMPT, seq), normalize.prompt_fields("human", prompt)
        )
        self._record_source(seq, "human", None, None, "prompt", self._keys(prompt))
        return event

    def _tool_call(self, seq: int) -> dict:
        hook = self.hook
        name = hook.tool
        event = self._base(model.ACTION_TOOL_CALL, seq)
        normalize.apply(
            event, normalize.tool_call_fields(name, hook.call_id, hook.tool_input, home=None)
        )
        sink = self._within_budget(
            "sink classification",
            lambda: sinks.classify(name, hook.tool_input, workspace=hook.cwd, home=None),
        )
        found = None
        reason = self._failure
        if sink is not None:
            normalize.apply(event, normalize.sink_fields(sink))
            salt = self._salt()
            if salt is None:
                reason = "salt"
            else:
                found = self._within_budget("attribution", lambda: self._attribute(sink, salt))
                reason = self._failure
        normalize.apply(event, normalize.provenance_fields(found, skip_reason=reason))
        if found is not None and self.state.truncated:
            model.set_field(event, model.F_MANDANTE_PROVENANCE_STATE_TRUNCATED, True)
        prompt = normalize.delegated_prompt(name, hook.tool_input, workspace=hook.cwd)
        if prompt is not None:
            # The subagent's first prompt, recorded as its transcript records it: only the
            # subagent's own calls look it up.
            self._record_source(seq, "delegated", None, None, "prompt", self._keys(prompt))
        return event

    def _tool_result(self, seq: int) -> dict:
        hook = self.hook
        name = hook.tool
        failed = hook.event == "PostToolUseFailure"
        error = hook.raw.get("error")
        if failed:
            text = error if isinstance(error, str) else ""
        else:
            text = normalize.response_text(hook.raw.get("tool_response"))
        cls = provenance.source_class(name, hook.tool_input, workspace=hook.cwd)
        event = normalize.apply(
            self._base(model.ACTION_TOOL_RESULT, seq),
            normalize.result_fields(name, hook.call_id, cls, text, is_error=failed),
        )
        ref = normalize.source_ref(name, hook.tool_input, home=None)
        self._record_source(seq, cls, name, hook.call_id, ref, self._keys(text, tool_name=name))
        return event

    def _attribute(self, sink: Sink, salt: bytes) -> Provenance:
        sources, parent = _visible_sources(self.state.read(), self.hook.agent_id)
        return provenance.attribute(sink, sources, parent=parent, salt=salt)

    def _salt(self) -> bytes | None:
        """The salt, read or created here: never in a worker the budget may abandon mid-write."""
        try:
            return self.state.salt()
        except (OSError, ValueError) as exc:
            _record_error(self.log_path, f"{self.hook.event} salt", exc)
            return None

    def _keys(self, text: str, *, tool_name: str | None = None) -> list[str]:
        """Salted keys of a source; empty when extraction does not fit in the budget."""
        hook = self.hook
        salt = self._salt()
        if salt is None:
            return []

        def extract() -> list[str]:
            own = None
            if tool_name is not None:
                own = sinks.classify(tool_name, hook.tool_input, workspace=hook.cwd, home=None)
            keys = normalize.source_keys(
                text,
                tool_name=tool_name,
                workspace=hook.cwd,
                home=None,
                salt=salt,
                own=own,
            )
            return sorted(keys)

        return self._within_budget("indicator extraction", extract) or []

    def _within_budget[T](self, step: str, work: Callable[[], T]) -> T | None:
        """``work()``, or None after logging why when it fails or outlasts the budget.

        Any failure of an analysis step costs that step only: the event is still written.
        """
        try:
            return _run_until(work, self.deadline - WRITE_RESERVE_SECONDS)
        except Exception as exc:
            self._failure = "budget" if isinstance(exc, BudgetExceeded) else "error"
            _record_error(self.log_path, f"{self.hook.event} {step}", exc)
            return None

    def _record_source(
        self,
        seq: int,
        cls: str,
        tool: str | None,
        call_id: str | None,
        ref: str | None,
        keys: list[str],
    ) -> None:
        line: dict[str, object] = {
            "seq": seq,
            "class": cls,
            "tool": tool,
            "call_id": call_id,
            "ref": sanitize.sanitize_text(ref, 256)[0] if ref is not None else None,
            "ts": self.ts,
            "h": keys,
        }
        if self.hook.agent_id is not None:
            line["agent"] = self.hook.agent_id
        self.state.append(line)

    def _base(self, action: str, seq: int) -> dict:
        hook = self.hook
        return model.base_event(
            action,
            ts=self.ts,
            session_id=hook.session_id,
            source=model.SOURCE_HOOK,
            permission_mode=hook.mode,
            sidechain=hook.agent_id is not None,
            agent_id=hook.agent_id,
            workspace=indicators.normalize_path(hook.cwd) if hook.cwd else None,
            sequence=seq,
        )


def _run_until[T](work: Callable[[], T], deadline: float) -> T:
    """``work()`` if it finishes before ``deadline``; raises BudgetExceeded otherwise.

    Classification and extraction cost depends on hostile text in ways no input cap bounds
    tightly, so they run in a daemon thread. One that outlasts the budget is abandoned: it
    only computes (state is read and written by the caller), and it dies with the process,
    which exits right after writing the event. The deadline is kept to within one regex call,
    which holds the GIL; those are linear and capped (indicators.MAX_SCAN_CHARS).
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BudgetExceeded("no time left in the budget")
    results: list[T] = []
    errors: list[BaseException] = []
    done = threading.Event()

    def run() -> None:
        try:
            results.append(work())
        except BaseException as exc:  # re-raised in the caller's thread below
            errors.append(exc)
        finally:
            done.set()

    threading.Thread(target=run, name="mandante-budget", daemon=True).start()
    if not done.wait(remaining):
        raise BudgetExceeded(f"still running after the {BUDGET_SECONDS:g} s budget")
    if errors:
        raise errors[0]
    return results[0]


def _visible_sources(
    lines: list[dict], agent_id: str | None
) -> tuple[list[Source], list[Source] | None]:
    """The sources a call can have seen, and the parent sources delegation resolves through.

    The main conversation sees its own sources. A subagent sees its own and the delegated
    prompts written before it started; everything else in the session is its parent's.
    """
    started = None
    if agent_id is not None:
        starts = (line.get("seq") for line in lines if line.get("agent_start") == agent_id)
        started = next((seq for seq in starts if isinstance(seq, int)), None)
    own: list[Source] = []
    parent: list[Source] = []
    for line in lines:
        source = _source(line)
        if source is None:
            continue
        agent = line.get("agent")
        if agent_id is None:
            if agent is None and source.cls != "delegated":
                own.append(source)
        elif agent == agent_id:
            own.append(source)
        elif source.cls == "delegated":
            if started is None or source.seq < started:
                own.append(source)
        else:
            parent.append(source)
    return own, (parent if agent_id is not None else None)


def _source(line: dict) -> Source | None:
    """A state line as a Source, or None for subagent markers and damaged lines."""
    seq, cls, ts, hashes = line.get("seq"), line.get("class"), line.get("ts"), line.get("h")
    if not (
        isinstance(seq, int)
        and cls in provenance.SOURCE_CLASSES
        and isinstance(ts, str)
        and isinstance(hashes, list)
    ):
        return None
    keys = {
        value: ("", "")  # attribution tests membership only; the hash hides kind and value
        for value in hashes
        if isinstance(value, str) and len(value) == _HASH_LENGTH
    }
    return Source(
        seq=seq,
        ts=ts,
        cls=str(cls),
        tool=_field(line, "tool"),
        call_id=_field(line, "call_id"),
        ref=_field(line, "ref", 4096),
        keys=keys,
    )


# --- State files -----------------------------------------------------------------------------


class _State:
    """The per-session state files; never follows a symlink where the platform allows."""

    def __init__(self, directory: Path, session_id: str) -> None:
        self.directory = directory
        self.stem = state_file_id(session_id)
        self._salt: bytes | None = None
        self.truncated = False  # the last read() saw only the tail of the source file
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    def path(self, suffix: str) -> Path:
        return self.directory / f"{self.stem}{suffix}"

    def next_sequence(self, count: int) -> int:
        """Reserve ``count`` consecutive event sequences (atomic appends, see emit.open_append)."""
        fd = emit.open_append(self.path(".seq"))
        try:
            os.write(fd, b"." * count)
            return os.lseek(fd, 0, os.SEEK_CUR) - count
        finally:
            os.close(fd)

    def peek_sequence(self) -> int:
        """The sequence the next event will get, without reserving it."""
        try:
            return os.stat(self.path(".seq"), follow_symlinks=False).st_size
        except FileNotFoundError:
            return 0

    def mode(self) -> str | None:
        data = _read_capped(self.path(".mode"), 64)
        return data.decode("utf-8", "replace") if data else None

    def set_mode(self, mode: str) -> None:
        fd = _open(self.path(".mode"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
        try:
            os.write(fd, mode.encode("utf-8", "surrogatepass")[:64])
        finally:
            os.close(fd)

    def append(self, line: Mapping[str, object]) -> None:
        data = (json.dumps(line, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        _append(self.path(".jsonl"), data)
        if line.get("class") in _PROMPT_CLASSES or "agent_start" in line:
            _append(self.path(".prompts.jsonl"), data)

    def read(self) -> list[dict]:
        """The session's state lines, in the order they were written.

        A session can outgrow MAX_STATE_BYTES (about 17,000 typical sources, or 2,400 padded to
        the 200-indicator cap). Refusing the file then would leave every later call of the
        session unattributed, so the last MAX_STATE_BYTES are read instead and ``truncated``
        is set. Older untrusted sources are no longer searched; older prompts and subagent
        starts come from the prompts file, so a value the human named stays human-directed.
        """
        data, self.truncated = _read_tail(self.path(".jsonl"), MAX_STATE_BYTES)
        lines = _parse_lines(data)
        if not self.truncated:
            return lines
        first = next((line["seq"] for line in lines if isinstance(line.get("seq"), int)), None)
        prompts, _ = _read_tail(self.path(".prompts.jsonl"), MAX_PROMPT_STATE_BYTES)
        older = [
            line
            for line in _parse_lines(prompts)
            if first is None or (isinstance(line.get("seq"), int) and line["seq"] < first)
        ]
        return older + lines

    def salt(self) -> bytes:
        """The installation's random salt, created 0600 on first use."""
        if self._salt is None:
            path = self.directory / SALT_NAME
            data = _read_capped(path, SALT_BYTES * 2)
            if data is None:
                _create_salt(path)
                data = _read_capped(path, SALT_BYTES * 2)
            if data is None or len(data) != SALT_BYTES:
                raise ValueError(f"{SALT_NAME} in the state directory is not {SALT_BYTES} bytes")
            self._salt = data
        return self._salt


def _open(path: Path, flags: int) -> int:
    """os.open without following a final symlink (O_NOFOLLOW, or a check where it is missing)."""
    if not _NOFOLLOW and path.is_symlink():
        raise OSError(f"refusing to follow a symlink: {path.name}")
    return os.open(path, flags | _NOFOLLOW | _BINARY, 0o600)


def _append(path: Path, data: bytes) -> None:
    fd = emit.open_append(path)
    try:
        os.write(fd, data)  # one atomic append per line (emit.open_append)
    finally:
        os.close(fd)


def _read_tail(path: Path, cap: int) -> tuple[bytes, bool]:
    """The last ``cap`` bytes of a line file, from its first whole line; and whether it was cut."""
    try:
        fd = _open(path, os.O_RDONLY)
    except FileNotFoundError:
        return b"", False
    with os.fdopen(fd, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if size <= cap:
            return handle.read(cap + 1), False
        handle.seek(size - cap)
        data = handle.read(cap)
    return data.partition(b"\n")[2], True


def _parse_lines(data: bytes) -> list[dict]:
    lines: list[dict] = []
    for raw in data.splitlines():
        try:
            line = json.loads(raw)
        except (ValueError, RecursionError):
            continue  # a torn or damaged line costs that line only
        if isinstance(line, dict):
            lines.append(line)
    return lines


def _read_capped(path: Path, cap: int) -> bytes | None:
    """File contents, None when it does not exist; ValueError when larger than ``cap``."""
    try:
        fd = _open(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise ValueError(f"{path.name} is larger than {cap} bytes")
    return data


def _create_salt(path: Path) -> None:
    """Write the salt under a temporary name and link it into place, so a concurrent first
    run never reads a partial salt and two runs never end up with different salts."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = _open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        os.write(fd, secrets.token_bytes(SALT_BYTES))
    finally:
        os.close(fd)
    try:
        os.link(temporary, path)
    except FileExistsError:
        pass  # another run created it first; its salt wins
    except OSError:
        # No hard links on this file system: a rename, which on POSIX could replace a salt
        # created a moment ago, is the fallback.
        if not path.exists():
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _remove_stale_state(directory: Path, *, keep: set[str]) -> None:
    """Delete state files untouched for 30 days (design 7.6); checked at session start only."""
    cutoff = time.time() - STATE_MAX_AGE_SECONDS  # file times are wall-clock, whatever `now` is
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries):
            if count >= _MAX_CLEANUP_ENTRIES:
                return
            stem, dot, suffix = entry.name.rpartition(".")
            if entry.name in keep or not dot or f".{suffix}" not in STATE_SUFFIXES:
                continue
            if state_file_id(stem) != stem:
                continue  # not a name the sensor writes
            with contextlib.suppress(OSError):
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                    os.unlink(entry.path)


# --- Process boundary ------------------------------------------------------------------------


@dataclass(frozen=True)
class _Options:
    log_path: Path
    state_dir: Path
    excerpts: bool
    problems: list[str]


def _options(argv: list[str], environ: Mapping[str, str]) -> _Options:
    """Flags, else MANDANTE_LOG / MANDANTE_STATE_DIR / MANDANTE_NO_EXCERPTS, else defaults
    under ~/.mandante; bad arguments are reported, not fatal, so the payload is still handled."""
    values = {
        "--log": environ.get("MANDANTE_LOG") or None,
        "--state-dir": environ.get("MANDANTE_STATE_DIR") or None,
    }
    excerpts = environ.get("MANDANTE_NO_EXCERPTS", "") in ("", "0")
    problems: list[str] = []
    args = iter(argv)
    for arg in args:
        option, equals, value = arg.partition("=")
        if arg == "--no-excerpts":
            excerpts = False
            continue
        if option not in values:
            problems.append(f"unknown argument {sanitize.sanitize_text(arg, 80)[0]!r}")
            continue
        if not equals:
            value = next(args, "")
        if value:
            values[option] = value
        else:
            problems.append(f"{option} needs a value")
    log, state = values["--log"], values["--state-dir"]
    log_path = Path(log).expanduser() if log else _default_dir() / "events.jsonl"
    state_dir = Path(state).expanduser() if state else _default_dir() / "state"
    return _Options(log_path, state_dir, excerpts, problems)


def _default_dir() -> Path:
    return Path.home() / ".mandante"


def _read_stdin(stdin: IO | None, deadline: float) -> bytes:
    if stdin is None:
        data = _read_fd(0, MAX_STDIN_BYTES + 1, timeout=max(0.0, deadline - time.monotonic()))
        if data is None:
            raise PayloadError("stdin was not closed within the time budget")
    else:
        data = getattr(stdin, "buffer", stdin).read(MAX_STDIN_BYTES + 1)
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogatepass")
    if len(data) > MAX_STDIN_BYTES:
        raise PayloadError(f"stdin holds more than {MAX_STDIN_BYTES} bytes")
    return data.removeprefix(b"\xef\xbb\xbf")


def _read_fd(fd: int, limit: int, *, timeout: float) -> bytes | None:
    """Read up to ``limit`` bytes until EOF, or None if that takes longer than ``timeout``.

    The read runs in a daemon thread on the raw descriptor, so a writer that never closes the
    pipe cannot hold the process past its budget.
    """
    chunks: list[bytes] = []
    done = threading.Event()

    def read() -> None:
        try:
            size = 0
            while size < limit:
                chunk = os.read(fd, min(1 << 16, limit - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        finally:
            done.set()

    threading.Thread(target=read, name="mandante-stdin", daemon=True).start()
    if not done.wait(timeout):
        return None
    return b"".join(chunks)


def _record_error(log_path: Path | None, context: str, exc: BaseException) -> None:
    """Append one sanitized line to ``sensor-errors.log`` beside the log, up to 1 MiB."""
    if log_path is None:
        return
    with contextlib.suppress(Exception):
        path = log_path.parent / ERROR_LOG_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = emit.open_append(path)
        try:
            if os.fstat(fd).st_size >= MAX_ERROR_LOG_BYTES:
                return
            message, _ = sanitize.sanitize_text(f"{type(exc).__name__}: {exc}", 1000)
            where, _ = sanitize.sanitize_text(context, 64)
            line = f"{model.iso_ts(time.time())} {where} {message}".replace("\n", " ")
            os.write(fd, line.encode("utf-8", "replace") + b"\n")
        finally:
            os.close(fd)


def _field(values: Mapping[str, object], key: str, limit: int = _MAX_FIELD_CHARS) -> str | None:
    """A non-empty string field cut to ``limit`` characters; anything else counts as absent."""
    value = values.get(key)
    if isinstance(value, str) and value.strip():
        return value[:limit]
    return None
