"""JSON Lines output shared by the hook sensor and the scanner: sanitized, bounded, Wazuh-safe.

Wazuh's JSON decoder cannot read arrays of objects and drops oversized lines, so every line
holds scalars or arrays of scalars and stays under ``max_line_bytes`` (65,000 by default).
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from types import TracebackType
from typing import IO, Any, Self

from mandante import model, sanitize

MAX_LINE_BYTES = 65000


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

    Each line is one unbuffered append, so hook processes running side by side (parallel tool
    calls) never interleave pieces of their lines.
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
            handle = self._rotate()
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
            self._file = open(self.path, "ab", buffering=0, opener=_owner_only)
            self._size = os.fstat(self._file.fileno()).st_size
        return self._file

    def _rotate(self) -> IO[bytes]:
        self.close()
        # On Windows a reader (the Wazuh agent) can hold the file open and make the rename
        # fail; keep appending to the current file rather than lose the event.
        with contextlib.suppress(OSError):
            os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
        return self._open()


def _owner_only(path: str, flags: int) -> int:
    """Create log files readable by their owner only where modes apply: events name paths."""
    return os.open(path, flags, 0o600)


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
