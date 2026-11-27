"""JSON Lines output shared by the hook sensor and the scanner: sanitized, bounded, Wazuh-safe.

Wazuh's JSON decoder cannot read arrays of objects and drops oversized lines, so every line
holds scalars or arrays of scalars and stays under ``max_line_bytes`` (65,000 by default).
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import TracebackType
from typing import IO, Any, Self

from mandante import model, sanitize

MAX_LINE_BYTES = 65000
LOCK_SUFFIX = ".lock"

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)
# Windows access rights for an append-only handle (winnt.h): with FILE_APPEND_DATA and without
# FILE_WRITE_DATA, the kernel performs every WriteFile at the current end of file, atomically.
_FILE_APPEND_DATA = 0x0004
_FILE_READ_ATTRIBUTES = 0x0080
_SYNCHRONIZE = 0x00100000
_FILE_SHARE_ALL = 0x1 | 0x2 | 0x4  # read, write, delete: readers and rotation keep working
_OPEN_ALWAYS = 4
_FILE_ATTRIBUTE_NORMAL = 0x80


def open_append(path: str | os.PathLike[str]) -> int:
    """A file descriptor whose every ``os.write`` is one atomic append at the end of the file.

    Concurrent hook processes (parallel tool calls, several sessions) append to the same event
    log and state files. On POSIX ``O_APPEND`` makes each write an atomic end-of-file append.
    The Windows C runtime only emulates ``O_APPEND`` with a seek followed by a write, which
    loses and tears lines across processes, so on Windows the file is opened through
    ``CreateFile`` with append-only access instead. After a write, ``os.lseek(fd, 0,
    SEEK_CUR)`` is the end of that write on both platforms, which makes the ``.seq`` file a
    reservation counter. A final symlink is never followed. The file is created owner-only
    where modes apply.
    """
    target = Path(path)
    if sys.platform != "win32":
        return os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
    import _winapi  # noqa: PLC0415 - Windows only
    import msvcrt  # noqa: PLC0415 - Windows only

    if target.is_symlink():
        raise OSError(f"refusing to follow a symlink: {target.name}")
    handle = _winapi.CreateFile(
        str(target),
        _FILE_APPEND_DATA | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
        _FILE_SHARE_ALL,
        0,
        _OPEN_ALWAYS,
        _FILE_ATTRIBUTE_NORMAL,
        0,
    )
    try:
        # No O_APPEND here: the C runtime would add its seek-then-write emulation back.
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | _BINARY)
    except BaseException:
        _winapi.CloseHandle(handle)
        raise


@contextlib.contextmanager
def try_lock(path: str | os.PathLike[str]) -> Iterator[bool]:
    """Hold an exclusive lock on the sidecar file ``path`` if it is free; never waits.

    Yields whether the lock was taken. A hook must not wait on another process, so a caller
    that does not get the lock skips the step it guards. The lock is on a separate file so that
    no byte of the data file is locked (Windows locks are mandatory and would block readers).
    """
    target = Path(path)
    try:
        if not _NOFOLLOW and target.is_symlink():
            raise OSError(f"refusing to follow a symlink: {target.name}")
        # Read-write, not open_append: Windows byte-range locks need read or write access.
        fd = os.open(target, os.O_RDWR | os.O_CREAT | _NOFOLLOW | _BINARY, 0o600)
    except OSError:
        yield False
        return
    try:
        yield _lock(fd)
    finally:
        os.close(fd)  # closing the descriptor releases the lock on both platforms


def _lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt  # noqa: PLC0415 - Windows only

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl  # noqa: PLC0415 - POSIX only

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def dumps_event(
    event: Mapping[str, object], *, max_line_bytes: int = MAX_LINE_BYTES, strict: bool = False
) -> str:
    """One event as a single JSON line, without the newline, of at most ``max_line_bytes``.

    Strings are sanitized; keys are sorted so output is deterministic. An array that holds
    objects or arrays becomes a JSON string (section 5), or raises ValueError when ``strict``.
    An oversized event loses text from its largest strings and gets ``mandante.truncated``.
    """
    clean, truncated = sanitize.sanitize_event(event, max_chars=max_line_bytes)
    _stringify_nested_arrays(clean, path="", strict=strict)
    if truncated:
        model.set_field(clean, model.F_MANDANTE_TRUNCATED, True)
    return _fit(clean, max_line_bytes)


class JsonlWriter:
    """Append-only JSON Lines file, with optional rotation to ``<name>.1`` (one generation).

    Each line is one atomic append (``open_append``), so hook processes running side by side
    (parallel tool calls) never interleave or overwrite each other's lines. Rotation is
    serialized by a sidecar ``<name>.lock`` and re-checked under it, so two writers that both
    measured the file just under the limit cannot rotate twice and drop the older generation.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        max_line_bytes: int = MAX_LINE_BYTES,
        rotate_bytes: int | None = None,
        strict: bool = False,
    ) -> None:
        self.path = Path(path)
        self.max_line_bytes = max_line_bytes
        self.rotate_bytes = rotate_bytes
        self.strict = strict
        self._file: IO[bytes] | None = None
        self._size = 0

    def write(self, event: Mapping[str, object]) -> int:
        """Append one event; returns the bytes written, newline included."""
        line = dumps_event(event, max_line_bytes=self.max_line_bytes, strict=self.strict) + "\n"
        data = line.encode("utf-8")
        handle = self._open()
        rotate = self.rotate_bytes is not None and self._size + len(data) > self.rotate_bytes
        if rotate and self._size:
            handle = self._rotate(len(data))
        elif self.rotate_bytes is not None and not self._current():
            handle = self._reopen()  # another writer rotated since this handle was opened
        handle.write(data)
        self._size += len(data)
        return len(data)

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _open(self) -> IO[bytes]:
        if self._file is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Owner-only where modes apply: events name paths.
            self._file = open(open_append(self.path), "wb", buffering=0)  # noqa: SIM115
            self._size = os.fstat(self._file.fileno()).st_size
        return self._file

    def _reopen(self) -> IO[bytes]:
        self.close()
        return self._open()

    def _current(self) -> bool:
        """Whether ``path`` still names the file this writer's handle appends to."""
        if self._file is None:
            return False
        try:
            named = os.stat(self.path)
        except OSError:
            return False
        held = os.fstat(self._file.fileno())
        return (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino)

    def _rotate(self, incoming: int) -> IO[bytes]:
        """Rotate under the sidecar lock, after checking that no other writer just did."""
        lock = self.path.with_name(self.path.name + LOCK_SUFFIX)
        with try_lock(lock) as locked:
            if not locked:
                return self._open()  # another writer is rotating: append, never wait
            if not self._current():
                return self._reopen()  # it already rotated: append to the new file
            limit = self.rotate_bytes if self.rotate_bytes is not None else 0
            if os.stat(self.path).st_size + incoming > limit:
                self.close()
                # On Windows a reader (the Wazuh agent) can hold the file open without delete
                # sharing and make the rename fail; keep appending rather than lose the event.
                with contextlib.suppress(OSError):
                    os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
            return self._reopen()


def _dumps(value: object) -> str:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False
    )


def _stringify_nested_arrays(node: dict[str, object], *, path: str, strict: bool) -> None:
    for key, value in node.items():
        if isinstance(value, dict):
            _stringify_nested_arrays(value, path=f"{path}{key}.", strict=strict)
        elif isinstance(value, list) and any(isinstance(item, dict | list) for item in value):
            if strict:
                raise ValueError(f"{path}{key}: arrays of objects or arrays are not allowed")
            node[key] = _dumps(value)


def _fit(event: dict[str, object], max_bytes: int) -> str:
    """Serialize, shortening the largest strings until the line fits in ``max_bytes``."""
    line = _dumps(event)
    if len(line.encode("utf-8")) <= max_bytes:
        return line
    model.set_field(event, model.F_MANDANTE_TRUNCATED, True)
    while True:
        line = _dumps(event)
        excess = len(line.encode("utf-8")) - max_bytes
        if excess <= 0:
            return line
        largest = _largest_string(event)
        if largest is None or not largest[2]:
            raise ValueError(f"event does not fit in {max_bytes} bytes even without its text")
        holder, key, text = largest
        # Each byte removed shortens the JSON by at least one byte, so one cut of a string
        # longer than the excess is enough; shorter strings are emptied and the loop goes on.
        encoded = text.encode("utf-8")
        holder[key] = encoded[: max(0, len(encoded) - excess)].decode("utf-8", "ignore")


# (container, key or index, string) of the longest string anywhere in an event.
_StringSlot = tuple[dict[str, object] | list[object], Any, str]


def _largest_string(node: dict[str, object] | list[object]) -> _StringSlot | None:
    best: _StringSlot | None = None
    items = node.items() if isinstance(node, dict) else enumerate(node)
    for key, value in items:
        if isinstance(value, str):
            candidate = (node, key, value)
        elif isinstance(value, dict | list):
            candidate = _largest_string(value)
        else:
            continue
        if candidate is not None and (best is None or len(candidate[2]) > len(best[2])):
            best = candidate
    return best
