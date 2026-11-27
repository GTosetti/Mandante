"""Read JSON Lines files defensively: normalized event logs and, through it, transcripts.

Lines are read with a byte cap, so one enormous line costs bounded memory, and every line is
parsed on its own, so a torn write or a hostile line costs that line only.
"""

from __future__ import annotations

import codecs
import json
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

# Emitted events are at most 65,000 bytes per line (emit.MAX_LINE_BYTES); allow headroom for
# logs written by other tools that pretty-print or re-encode them.
MAX_EVENT_LINE_BYTES = 1024 * 1024

MALFORMED = "malformed"
OVERSIZED = "oversized"


def read_events(path: Path) -> Iterator[dict]:
    """Event objects of a JSON Lines log in file order; malformed and oversized lines are skipped.

    Raises OSError when the file cannot be opened or read.
    """
    with open(path, "rb") as handle:
        for record, problem in json_lines(handle, max_line_bytes=MAX_EVENT_LINE_BYTES):
            if problem is None and isinstance(record, dict):
                yield record


def json_lines(handle: BinaryIO, *, max_line_bytes: int) -> Iterator[tuple[object, str | None]]:
    """``(value, None)`` per JSON line, or ``(None, MALFORMED | OVERSIZED)``; blank lines skipped.

    A line longer than ``max_line_bytes`` is consumed in bounded chunks and reported once.
    """
    first = True
    while True:
        line = handle.readline(max_line_bytes + 1)
        if not line:
            return
        if len(line) > max_line_bytes and not line.endswith(b"\n"):
            _skip_rest_of_line(handle, max_line_bytes)
            first = False
            yield None, OVERSIZED
            continue
        if first:
            line = line.removeprefix(codecs.BOM_UTF8)
            first = False
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line), None
        except (ValueError, RecursionError):  # bad JSON or UTF-8, absurd numbers, deep nesting
            yield None, MALFORMED


def _skip_rest_of_line(handle: BinaryIO, chunk: int) -> None:
    while True:
        rest = handle.readline(chunk)
        if not rest or rest.endswith(b"\n"):
            return
