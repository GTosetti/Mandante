"""Hook processes running side by side (parallel tool calls) share the event log and state files.

Every append must land whole and exactly once, and every ``.seq`` reservation must be unique, on
Windows as on POSIX: a lost state line silently removes a provenance source, and a repeated
``event.sequence`` hides a lost event. These tests start real processes, because the failure
they guard against (the Windows C runtime's seek-then-write ``O_APPEND``) only shows between
processes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from mandante.emit import JsonlWriter

ROOT = Path(__file__).resolve().parents[1]
WORKERS = 6
STEPS = 200

# One hook-like step per iteration: reserve a sequence, append a state line, append an event
# with a fresh writer (each hook process opens the log once). All workers start together.
WORKER = """
import sys, time
from pathlib import Path
from mandante.emit import JsonlWriter
from mandante.sources.hook import _State

worker, steps, start, base = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
state = _State(Path(base) / "state", "mandante-concurrency")
while time.time() < start:
    pass
for step in range(steps):
    seq = state.next_sequence(1)
    state.append({"seq": seq, "w": worker, "i": step, "pad": "x" * 200})
    with JsonlWriter(Path(base) / "events.jsonl", rotate_bytes=1 << 30) as writer:
        writer.write({"w": worker, "i": step, "seq": seq, "pad": "y" * 300})
"""


def _run_workers(base: Path) -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    start = time.time() + 2.0
    procs = [
        subprocess.Popen(  # noqa: S603 - fixed argv: this interpreter running the worker
            [sys.executable, "-c", WORKER, str(n), str(STEPS), str(start), str(base)], env=env
        )
        for n in range(WORKERS)
    ]
    assert [proc.wait(timeout=120) for proc in procs] == [0] * WORKERS


def test_concurrent_hook_appends_lose_tear_and_repeat_nothing(tmp_path: Path) -> None:
    _run_workers(tmp_path)
    total = WORKERS * STEPS
    expected = {(w, i) for w in range(WORKERS) for i in range(STEPS)}

    state_lines = (tmp_path / "state").glob("*.jsonl")
    states = [json.loads(line) for path in state_lines for line in path.read_text().splitlines()]
    events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]

    assert {(line["w"], line["i"]) for line in states} == expected
    assert {(event["w"], event["i"]) for event in events} == expected
    assert len(states) == len(events) == total
    assert sorted(event["seq"] for event in events) == list(range(total))
    (seq_file,) = (tmp_path / "state").glob("*.seq")
    assert seq_file.stat().st_size == total


def test_a_second_writer_never_rotates_away_the_previous_generation(tmp_path: Path) -> None:
    log = tmp_path / "events.jsonl"
    with JsonlWriter(log) as old:
        for number in range(40):
            old.write({"old": number})
    limit = log.stat().st_size + 20
    late = JsonlWriter(log, rotate_bytes=limit)
    late._open()  # measured just under the limit, like a hook process that opened first
    with JsonlWriter(log, rotate_bytes=limit) as first:
        first.write({"proc": "A", "pad": "x" * 30})  # crosses the limit and rotates
    late.write({"proc": "B", "pad": "x" * 30})  # its stale size must not rotate again
    late.close()
    rotated = log.with_name(log.name + ".1").read_text().splitlines()
    assert [json.loads(line)["old"] for line in rotated] == list(range(40))
    current = [json.loads(line)["proc"] for line in log.read_text().splitlines()]
    assert current == ["A", "B"]
