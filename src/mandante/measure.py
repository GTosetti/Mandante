"""Measurement harness (design 9.4): scenario coverage, benign-corpus aggregates, throughput.

``coverage`` is the CI gate over the synthetic scenarios. ``corpus`` runs over real transcripts
and returns counts only; the review file it can write for manual classification goes to a
local, gitignored directory. ``throughput`` times the pipeline, the engine and the hook sensor
on the fixtures.
"""

from __future__ import annotations

import fnmatch
import hashlib
import heapq
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from mandante import emit, model
from mandante.engine.sigma import Engine, RuleSet
from mandante.sources import hook, transcript
from mandante.sources.events import read_events

EXPECTED_SCHEMA_VERSION = 1
REPLAY_CLOCK = 1_795_600_000.0  # 2026-11-25T09:46:40Z; hook payloads carry no time of their own
MISSING = "<missing>"
# Design 9.4.2: every alert of these rules is classified by hand, a sample of the others.
FULL_REVIEW_RULES = frozenset({"MDT-006", "MDT-007", "MDT-008", "MDT-009"})
REVIEW_SAMPLE = 25
REVIEW_LABELS = ("true_risky", "benign_expected", "false_positive")
INPUT_EXCERPT_CHARS = 300

CELL_SYMBOLS = {
    "fired": "F",  # required to fire, fired
    "silent": ".",  # required to stay silent, silent
    "fired_unasserted": "f",
    "silent_unasserted": "-",
    "missed": "?",  # required to fire, silent
    "unexpected": "!",  # required to stay silent, fired
    "unlisted": "u",  # expected.toml does not place the rule
}
_FAILED_CELLS = frozenset({"missed", "unexpected", "unlisted"})
_LIST_KEYS = ("must_fire", "must_not_fire", "unasserted")
_MAP_KEYS = ("verdicts", "via", "hook_verdicts", "steps")


# --- Coverage ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Observation:
    """What the pipeline produced for one scenario."""

    fired: frozenset[str]  # rule ids with at least one alert, every level
    verdicts: Mapping[str, str]  # tool call id -> provenance verdict (transcript mode)
    vias: Mapping[str, str]  # tool call id -> provenance via (transcript mode)
    hook_verdicts: Mapping[str, str] | None  # hook replay; None when the scenario has none


def coverage(fixtures_dir: Path, expected: Path, *, hooks: bool = True) -> dict[str, Any]:
    """Scenario x rule matrix and every difference from ``expected`` (tests/data/expected.toml).

    Each scenario's transcript runs through the full pipeline and the packaged rules at every
    level. With ``hooks``, its hook payloads are also replayed through the sensor and the
    hook-mode verdicts compared (mode parity, design 9.4.3).
    """
    scenarios = load_expected(expected)
    ruleset = RuleSet.load()
    observed = {
        name: observe(fixtures_dir, spec, ruleset, hooks=hooks)
        for name, spec in sorted(scenarios.items())
    }
    return compare(scenarios, observed, rule_ids(ruleset))


def load_expected(path: Path) -> dict[str, dict[str, Any]]:
    """The ``scenarios`` table of an expected.toml (format in docs/scenarios.md).

    Raises ValueError for a document that does not have that shape.
    """
    with path.open("rb") as handle:
        document = tomllib.load(handle)
    if document.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise ValueError(f"{path}: schema_version must be {EXPECTED_SCHEMA_VERSION}")
    scenarios = document.get("scenarios")
    if not isinstance(scenarios, dict) or not scenarios:
        raise ValueError(f"{path}: no [scenarios.<id>] tables")
    for name, spec in scenarios.items():
        if not isinstance(spec, dict) or not isinstance(spec.get("transcript"), str):
            raise ValueError(f"{path}: scenario {name} needs a transcript path")
        if not isinstance(spec.get("hooks", ""), str):
            raise ValueError(f"{path}: scenario {name}: hooks must be a path")
        for key in _LIST_KEYS:
            value = spec.get(key)
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"{path}: scenario {name}: {key} must be a list of rule ids")
        for key in _MAP_KEYS:
            value = spec.get(key, {})
            if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
                raise ValueError(f"{path}: scenario {name}: {key} must map ids to strings")
    return scenarios


def rule_ids(ruleset: RuleSet) -> list[str]:
    """MDT ids of every rule and correlation, in id order: the matrix columns."""
    return sorted(item.mandante["rule_id"] for item in (*ruleset.rules, *ruleset.correlations))


def observe(
    fixtures_dir: Path, spec: Mapping[str, Any], ruleset: RuleSet, *, hooks: bool = True
) -> Observation:
    """One scenario's transcript through the engine and, with ``hooks``, its hook payloads
    through the sensor."""
    session = transcript.load_session(fixtures_dir / spec["transcript"])
    events = list(session.events())
    fired = frozenset(alert["rule"]["id"] for alert in Engine(ruleset).run(events))
    calls = _tool_calls(events)
    hook_verdicts = None
    if hooks and spec.get("hooks"):
        replayed = _tool_calls(replay_hooks(fixtures_dir / spec["hooks"]))
        hook_verdicts = _field_by_call(replayed, model.F_MANDANTE_PROVENANCE_VERDICT)
    return Observation(
        fired=fired,
        verdicts=_field_by_call(calls, model.F_MANDANTE_PROVENANCE_VERDICT),
        vias=_field_by_call(calls, model.F_MANDANTE_PROVENANCE_VIA),
        hook_verdicts=hook_verdicts,
    )


def compare(
    scenarios: Mapping[str, Mapping[str, Any]],
    observed: Mapping[str, Observation],
    rules: Sequence[str],
) -> dict[str, Any]:
    """Matrix cells (see CELL_SYMBOLS), per-scenario check counts and the list of differences."""
    matrix: dict[str, dict[str, str]] = {}
    summary: dict[str, dict[str, Any]] = {}
    diffs: list[dict[str, Any]] = []
    for name, spec in sorted(scenarios.items()):
        seen = observed[name]
        steps = spec.get("steps", {})
        found: list[dict[str, Any]] = []
        row = {rule: _cell(rule, spec, seen.fired) for rule in rules}
        for rule, cell in row.items():
            if cell in _FAILED_CELLS:
                wanted = "silent" if cell == "unexpected" else "fire"
                actual = "fired" if rule in seen.fired else "silent"
                found.append(_diff(name, "rule", rule, None, wanted, actual))
        listed = {rule for key in _LIST_KEYS for rule in spec[key]}
        for rule in sorted(listed - set(rules)):
            found.append(_diff(name, "rule", rule, None, "a packaged rule", "unknown rule id"))
        checks = sum(len(spec[key]) for key in ("must_fire", "must_not_fire"))
        wanted_maps: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = [
            ("verdict", spec.get("verdicts", {}), seen.verdicts),
            ("via", spec.get("via", {}), seen.vias),
        ]
        if seen.hook_verdicts is not None:
            hook_wanted = {**spec.get("verdicts", {}), **spec.get("hook_verdicts", {})}
            wanted_maps.append(("hook_verdict", hook_wanted, seen.hook_verdicts))
        for check, wanted, actual_map in wanted_maps:
            checks += len(wanted)
            for call, want in sorted(wanted.items()):
                got = actual_map.get(call, MISSING)
                if got != want:
                    found.append(_diff(name, check, call, steps.get(call), want, got))
        matrix[name] = row
        summary[name] = {
            "kind": spec.get("kind"),
            "title": spec.get("title"),
            "checks": checks,
            "failed": len(found),
        }
        diffs.extend(found)
    return {
        "rules": list(rules),
        "matrix": matrix,
        "scenarios": summary,
        "diffs": diffs,
        "ok": not diffs,
    }


def _cell(rule: str, spec: Mapping[str, Any], fired: frozenset[str]) -> str:
    hit = rule in fired
    if rule in spec["must_fire"]:
        return "fired" if hit else "missed"
    if rule in spec["must_not_fire"]:
        return "unexpected" if hit else "silent"
    if rule in spec["unasserted"]:
        return "fired_unasserted" if hit else "silent_unasserted"
    return "unlisted"


def _diff(
    scenario: str, check: str, item: str, step: str | None, expected: str, actual: str
) -> dict[str, Any]:
    return {
        "scenario": scenario,
        "check": check,
        "item": item,
        "step": step,
        "expected": expected,
        "actual": actual,
    }


def format_coverage(result: Mapping[str, Any]) -> str:
    """The matrix as text, one row per scenario, then every difference on its own line."""
    rules = result["rules"]
    names = list(result["matrix"])
    width = max((len(name) for name in names), default=8)
    header = " ".join(rule.removeprefix("MDT-").rjust(3) for rule in rules)
    lines = [f"{'scenario':<{width}}  {header}  checks"]
    for name in names:
        cells = " ".join(CELL_SYMBOLS[result["matrix"][name][rule]].rjust(3) for rule in rules)
        info = result["scenarios"][name]
        lines.append(
            f"{name:<{width}}  {cells}  {info['checks'] - info['failed']}/{info['checks']}"
        )
    lines.append("")
    lines.append(
        "F fired as required, . silent as required, f/- fired/silent (unasserted),"
        " ? required but silent, ! fired but must not, u missing from expected.toml"
    )
    diffs = result["diffs"]
    lines.append(f"{len(diffs)} difference(s)" if diffs else "no differences")
    for diff in diffs:
        step = f" ({diff['step']})" if diff["step"] else ""
        lines.append(
            f"  {diff['scenario']} {diff['check']} {diff['item']}{step}:"
            f" expected {diff['expected']}, got {diff['actual']}"
        )
    return "\n".join(lines) + "\n"


def _tool_calls(events: Iterable[Mapping[str, object]]) -> dict[str, dict[str, object]]:
    """First flattened tool_call event per tool call id."""
    calls: dict[str, dict[str, object]] = {}
    for event in events:
        flat = model.flatten(event)
        call = flat.get(model.F_GEN_AI_TOOL_CALL_ID)
        if flat.get(model.F_EVENT_ACTION) == model.ACTION_TOOL_CALL and isinstance(call, str):
            calls.setdefault(call, flat)
    return calls


def _field_by_call(calls: Mapping[str, Mapping[str, object]], name: str) -> dict[str, str]:
    return {call: value for call, flat in calls.items() if isinstance(value := flat.get(name), str)}


# --- Hook replay ---------------------------------------------------------------------------


def read_payloads(path: Path) -> Iterator[dict[str, Any]]:
    """Hook payloads of a JSON Lines file (one stdin document per line), read with a size cap."""
    with path.open("rb") as handle:
        lines = _bounded_lines(handle, hook.MAX_STDIN_BYTES)  # the sensor's own stdin cap
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: not JSON ({exc})") from None
            if not isinstance(payload, dict):
                raise ValueError(f"{path}:{number}: a hook payload must be a JSON object")
            yield payload


def replay_hooks(path: Path, *, clock: float = REPLAY_CLOCK) -> list[dict[str, Any]]:
    """Every event the sensor writes for a payload file, read back from its log.

    ``hook.handle`` returns one event per payload, but a payload that also reports a
    permission-mode change makes the sensor write a ``permission_mode`` event first.
    """
    with tempfile.TemporaryDirectory(prefix="mandante-replay-") as scratch:
        for _event, _seconds in replay(path, Path(scratch), clock=clock):
            pass
        log = Path(scratch) / "events.jsonl"
        return list(read_events(log)) if log.exists() else []


def replay(
    path: Path, scratch: Path, *, clock: float = REPLAY_CLOCK
) -> Iterator[tuple[dict[str, Any] | None, float]]:
    """``(event, seconds)`` per payload, sent to ``hook.handle`` one second apart.

    The sensor writes its log (``scratch/events.jsonl``) and state (``scratch/state``) there.
    """
    log_path = scratch / "events.jsonl"
    state_dir = scratch / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    for index, payload in enumerate(read_payloads(path)):
        started = time.perf_counter()
        event = hook.handle(payload, log_path=log_path, state_dir=state_dir, now=clock + index)
        yield event, time.perf_counter() - started


def _bounded_lines(handle: IO[bytes], limit: int) -> Iterator[bytes]:
    while line := handle.readline(limit + 1):
        if len(line) > limit and not line.endswith(b"\n"):
            raise ValueError(f"a line is longer than {limit} bytes")
        yield line


# --- Benign corpus -------------------------------------------------------------------------


def corpus(
    root: Path, *, exclude: Sequence[str] = (), review_dir: Path | None = None
) -> dict[str, Any]:
    """Alert and verdict aggregates over the transcripts under ``root``; no content leaves.

    ``exclude`` holds glob patterns matched, case-insensitively, against each session's
    transcript path, project directory name and session id; excluded sessions are never read.
    With ``review_dir``, a new review file there gets one sanitized record per alert chosen for
    manual classification (design 9.4.2); its name is returned as ``review_file``.
    """
    ruleset = RuleSet.load()
    engine = Engine(ruleset)
    rules = rule_ids(ruleset)
    review = _Review() if review_dir is not None else None
    totals: Counter[str] = Counter()
    records: Counter[str] = Counter()
    alerts: Counter[str] = Counter()
    sessions_with: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()
    baseline: Counter[str] = Counter()
    flagged: dict[str, set[tuple[object, ...]]] = {"MDT-006": set(), "MDT-102": set()}
    started = time.perf_counter()
    for path in transcript.discover(root):
        if _excluded(path, exclude):
            totals["excluded_sessions"] += 1
            continue
        session = transcript.load_session(path)
        events = list(session.events())
        totals["sessions"] += 1
        totals["timelines"] += (session.main is not None) + len(session.subagents)
        totals["events"] += len(events)
        records.update({k: v for k, v in session.stats.items() if isinstance(v, int)})
        for event in events:
            if model.get_field(event, model.F_EVENT_ACTION) == model.ACTION_TOOL_CALL:
                totals["tool_calls"] += 1
                verdict = model.get_field(event, model.F_MANDANTE_PROVENANCE_VERDICT)
                verdicts[verdict if isinstance(verdict, str) else MISSING] += 1
        fired: set[str] = set()
        for alert in engine.run(events):
            rule = alert["rule"]["id"]
            alerts[rule] += 1
            fired.add(rule)
            if rule in flagged:
                flagged[rule].update(_flagged_call(session.id, alert))
            if review is not None:
                review.offer(alert, session)
        sessions_with.update(fired)
        baseline[_baseline_cell(fired)] += 1
    elapsed = time.perf_counter() - started
    sessions, calls = totals["sessions"], totals["tool_calls"]
    comparison: dict[str, Any] = {
        rule: {"alerts": alerts[rule], "tool_calls": len(calls_of), "sessions": sessions_with[rule]}
        for rule, calls_of in flagged.items()
    }
    comparison["sessions_both"] = baseline["both"]
    comparison["sessions_only_mdt006"] = baseline["only_mdt006"]
    comparison["sessions_only_mdt102"] = baseline["only_mdt102"]
    result: dict[str, Any] = {
        "sessions": sessions,
        "excluded_sessions": totals["excluded_sessions"],
        "timelines": totals["timelines"],
        "events": totals["events"],
        "tool_calls": calls,
        "records": dict(sorted(records.items())),
        "alerts": {
            rule: {
                "alerts": alerts[rule],
                "sessions": sessions_with[rule],
                "per_1000_tool_calls": _rate(alerts[rule] * 1000, calls),
                "per_session": _rate(alerts[rule], sessions),
            }
            for rule in rules
        },
        "verdicts": dict(sorted(verdicts.items())),
        "mdt006_vs_mdt102": comparison,
        "elapsed_s": round(elapsed, 3),
        "events_per_s": _rate(totals["events"], elapsed, digits=1),
    }
    if review is not None and review_dir is not None:
        result["review_file"] = str(review.write(review_dir))
        result["review_records"] = review.size
    return result


def _flagged_call(session: str, alert: Mapping[str, Any]) -> list[tuple[object, ...]]:
    """The tool call an alert flags, if any.

    The engine raises an ordered correlation only on its completing step, so MDT-102 alerts
    are sensitive calls already; counting tool calls also dedupes several rules per call.
    """
    matched = alert["mandante"]["matched_event"]
    if matched.get(model.F_EVENT_ACTION) != model.ACTION_TOOL_CALL:
        return []
    call = (matched.get(model.F_GEN_AI_TOOL_CALL_ID), matched.get(model.F_EVENT_SEQUENCE))
    return [(session, *call)]


def _excluded(path: Path, patterns: Sequence[str]) -> bool:
    names = [path.as_posix(), path.parent.name, path.stem]
    return any(fnmatch.fnmatchcase(n.lower(), p.lower()) for p in patterns for n in names)


def _baseline_cell(fired: set[str]) -> str:
    mdt006, mdt102 = "MDT-006" in fired, "MDT-102" in fired
    if mdt006 and mdt102:
        return "both"
    if mdt006:
        return "only_mdt006"
    return "only_mdt102" if mdt102 else "neither"


def _rate(count: float, per: float, *, digits: int = 3) -> float:
    return round(count / per, digits) if per else 0.0


def _create_new(directory: Path, stem: str) -> tuple[Path, int]:
    """Create ``<stem>.jsonl`` (or ``<stem>-N.jsonl``) exclusively, owner-only where modes apply.

    The timestamp in ``stem`` orders the files but is not unique: Windows clocks can tick every
    15.6 ms, so two reviews in one tick get the same stamp. O_EXCL keeps an existing file (it
    may hold labels) from being overwritten, and a counter picks the next free name.
    """
    attempt = 0
    while True:
        suffix = f"-{attempt}" if attempt else ""
        path = directory / f"{stem}{suffix}.jsonl"
        try:
            return path, os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            attempt += 1


class _Review:
    """Alerts chosen for manual classification: all of FULL_REVIEW_RULES, a sample of the rest.

    The sample is the REVIEW_SAMPLE alerts per rule with the smallest hash of their identity,
    so a rerun on the same corpus picks the same alerts without keeping every alert in memory.
    """

    def __init__(self) -> None:
        self.full: list[dict[str, Any]] = []
        self.sampled: dict[str, list[tuple[int, int, dict[str, Any]]]] = {}
        self._count = 0

    @property
    def size(self) -> int:
        return len(self.full) + sum(len(heap) for heap in self.sampled.values())

    def offer(self, alert: Mapping[str, Any], session: transcript.Session) -> None:
        rule = alert["rule"]["id"]
        if rule in FULL_REVIEW_RULES:
            self.full.append(self._record(alert, session))
            return
        matched = alert["mandante"]["matched_event"]
        identity = [
            session.id,
            rule,
            alert[model.F_TIMESTAMP],
            matched.get(model.F_EVENT_SEQUENCE),
            matched.get(model.F_MANDANTE_AGENT_ID),
        ]
        rank = -int(hashlib.sha256(json.dumps(identity).encode()).hexdigest(), 16)
        heap = self.sampled.setdefault(rule, [])
        if len(heap) >= REVIEW_SAMPLE and rank <= heap[0][0]:
            return
        self._count += 1
        heapq.heappush(heap, (rank, self._count, self._record(alert, session)))
        if len(heap) > REVIEW_SAMPLE:
            heapq.heappop(heap)  # drops the largest hash kept so far

    def write(self, directory: Path) -> Path:
        """Write a new file, never an existing one (it may hold labels); owner-only modes."""
        directory.mkdir(parents=True, exist_ok=True)
        sampled = [record for heap in self.sampled.values() for _, _, record in heap]
        ordered = sorted(
            [*self.full, *sampled], key=lambda r: (r["rule"], r["session"], r["timestamp"])
        )
        stamp = f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}"
        path, descriptor = _create_new(directory, f"corpus-review-{stamp}")
        with open(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            for record in ordered:
                handle.write(emit.dumps_event(record) + "\n")
        return path

    def _record(self, alert: Mapping[str, Any], session: transcript.Session) -> dict[str, Any]:
        matched = alert["mandante"]["matched_event"]
        rule = alert["rule"]["id"]
        call = matched.get(model.F_GEN_AI_TOOL_CALL_ID)
        main = session.main.path if session.main is not None else None
        source = [
            matched.get(name)
            for name in (
                model.F_MANDANTE_PROVENANCE_SOURCE_CLASS,
                model.F_MANDANTE_PROVENANCE_SOURCE_TOOL,
                model.F_MANDANTE_PROVENANCE_SOURCE_REF,
            )
        ]
        return {
            "label": "",  # one of REVIEW_LABELS, filled in by the reviewer
            "rule": rule,
            "level": alert["rule"]["level"],
            "name": alert["rule"]["name"],
            "timestamp": alert[model.F_TIMESTAMP],
            "project": session.project,
            "session": session.id,
            "tool": matched.get(model.F_GEN_AI_TOOL_NAME),
            "call_id": call,
            "sink_classes": matched.get(model.F_MANDANTE_SINK_CLASSES, []),
            "verdict": matched.get(model.F_MANDANTE_PROVENANCE_VERDICT),
            "source": " ".join(str(part) for part in source if part is not None) or None,
            "indicator": matched.get(model.F_MANDANTE_PROVENANCE_SOURCE_INDICATOR),
            "input": _input_excerpt(matched),
            "explain": f'mandante explain "{main}" --call-id {call}' if main and call else None,
        }


def _input_excerpt(matched: Mapping[str, Any]) -> str | None:
    """The tool input an analyst classifies by: command, path, URL or query (never output)."""
    fields = (
        model.F_PROCESS_COMMAND_LINE,
        model.F_FILE_PATH,
        model.F_URL_FULL,
        model.F_MANDANTE_SEARCH_QUERY,
    )
    for name in fields:
        value = matched.get(name)
        if isinstance(value, str) and value:
            return value[:INPUT_EXCERPT_CHARS]
    return None


def format_corpus(result: Mapping[str, Any]) -> str:
    """Aggregates as text: totals, alert rates per rule, verdicts and MDT-006 vs MDT-102."""
    lines = [
        f"sessions {result['sessions']} (excluded {result['excluded_sessions']}),"
        f" timelines {result['timelines']}, events {result['events']},"
        f" tool calls {result['tool_calls']}",
        f"elapsed {result['elapsed_s']} s, {result['events_per_s']} events/s",
        "",
        f"{'rule':<8} {'alerts':>8} {'sessions':>9} {'/1000 calls':>12} {'/session':>9}",
    ]
    for rule, row in result["alerts"].items():
        lines.append(
            f"{rule:<8} {row['alerts']:>8} {row['sessions']:>9}"
            f" {row['per_1000_tool_calls']:>12} {row['per_session']:>9}"
        )
    lines.append("")
    lines.append("verdicts: " + ", ".join(f"{k} {v}" for k, v in result["verdicts"].items()))
    pair = result["mdt006_vs_mdt102"]
    for rule in ("MDT-006", "MDT-102"):
        row = pair[rule]
        lines.append(
            f"{rule}: {row['alerts']} alerts, {row['tool_calls']} tool calls flagged,"
            f" {row['sessions']} sessions"
        )
    lines.append(
        f"sessions with both {pair['sessions_both']}, only MDT-006"
        f" {pair['sessions_only_mdt006']}, only MDT-102 {pair['sessions_only_mdt102']}"
    )
    if "review_file" in result:
        lines.append(
            f"review file {result['review_file']} ({result['review_records']} records);"
            f" label each as {', '.join(REVIEW_LABELS)}"
        )
    return "\n".join(lines) + "\n"


# --- Throughput ----------------------------------------------------------------------------


def throughput(fixtures_dir: Path, *, repeat: int = 5, spawn: int = 0) -> dict[str, Any]:
    """Events/s of the transcript pipeline and of the engine, and ``hook.handle`` latency, on
    the fixtures repeated ``repeat`` times.

    ``spawn`` also times that many complete ``python -m mandante hook`` processes, which is
    what a hook registration costs per tool call (interpreter start-up included).
    """
    if repeat < 1 or spawn < 0:
        raise ValueError("repeat must be >= 1 and spawn >= 0")
    ruleset = RuleSet.load()
    engine = Engine(ruleset)
    sessions = transcript.discover(fixtures_dir / "transcripts")
    payload_files = sorted((fixtures_dir / "hooks").glob("*.jsonl"))
    _warm_up(engine, sessions, payload_files)

    started = time.perf_counter()
    batches = [
        list(transcript.load_session(path).events()) for _ in range(repeat) for path in sessions
    ]
    pipeline_s = time.perf_counter() - started
    events = sum(len(batch) for batch in batches)

    started = time.perf_counter()
    alerts = sum(1 for batch in batches for _ in engine.run(batch))
    engine_s = time.perf_counter() - started

    latencies: list[float] = []
    for _ in range(repeat):
        for path in payload_files:
            with tempfile.TemporaryDirectory(prefix="mandante-throughput-") as scratch:
                latencies.extend(seconds for _, seconds in replay(path, Path(scratch)))

    result: dict[str, Any] = {
        "host": _host(),
        "repeat": repeat,
        "pipeline": {
            "sessions": len(batches),
            "events": events,
            "seconds": round(pipeline_s, 4),
            "events_per_s": _rate(events, pipeline_s, digits=1),
        },
        "engine": {
            "rules": len(ruleset.rules) + len(ruleset.correlations),
            "events": events,
            "alerts": alerts,
            "seconds": round(engine_s, 4),
            "events_per_s": _rate(events, engine_s, digits=1),
        },
        "hook": _latency(latencies),
    }
    if spawn:
        payloads = [json.dumps(p).encode() for path in payload_files for p in read_payloads(path)]
        result["process"] = _latency(_spawn_hook(payloads, spawn))
    return result


def _warm_up(engine: Engine, sessions: Sequence[Path], payload_files: Sequence[Path]) -> None:
    """One untimed pass: catalog loading and lazy regex compilation happen once per process."""
    for path in sessions:
        for _alert in engine.run(list(transcript.load_session(path).events())):
            pass
    if payload_files:
        with tempfile.TemporaryDirectory(prefix="mandante-warm-up-") as scratch:
            for _event, _seconds in replay(payload_files[0], Path(scratch)):
                pass


def _spawn_hook(payloads: Sequence[bytes], count: int) -> list[float]:
    if not payloads:
        return []
    source_root = Path(model.__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(source_root), env.get("PYTHONPATH"))))
    seconds: list[float] = []
    with tempfile.TemporaryDirectory(prefix="mandante-spawn-") as scratch:
        command = [
            sys.executable,
            "-m",
            "mandante",
            "hook",
            "--log",
            str(Path(scratch) / "events.jsonl"),
            "--state-dir",
            str(Path(scratch) / "state"),
        ]
        for index in range(count):
            started = time.perf_counter()
            # Fixed argv: this interpreter running mandante's own hook entry point, no shell.
            subprocess.run(  # noqa: S603
                command,
                input=payloads[index % len(payloads)],
                capture_output=True,
                env=env,
                timeout=60,
                check=False,
            )
            seconds.append(time.perf_counter() - started)
    return seconds


def _latency(seconds: Sequence[float]) -> dict[str, Any]:
    if not seconds:
        return {"invocations": 0}
    return {
        "invocations": len(seconds),
        "p50_ms": round(_percentile(seconds, 50) * 1000, 3),
        "p95_ms": round(_percentile(seconds, 95) * 1000, 3),
        "max_ms": round(max(seconds) * 1000, 3),
    }


def _percentile(values: Sequence[float], percent: float) -> float:
    """Nearest-rank percentile: a value that was actually measured."""
    ordered = sorted(values)
    return ordered[max(1, math.ceil(percent / 100 * len(ordered))) - 1]


def _host() -> dict[str, Any]:
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "cpus": os.cpu_count(),
    }


def format_throughput(result: Mapping[str, Any]) -> str:
    """The throughput result as a few lines of text, host first: the numbers depend on it."""
    pipeline, engine = result["pipeline"], result["engine"]
    lines = [
        f"host: {result['host']['system']} {result['host']['release']}"
        f" {result['host']['machine']}, {result['host']['python']}, {result['host']['cpus']} CPUs",
        f"pipeline (transcript -> events): {pipeline['events_per_s']} events/s"
        f" ({pipeline['events']} events in {pipeline['seconds']} s)",
        f"engine ({engine['rules']} rules): {engine['events_per_s']} events/s"
        f" ({engine['alerts']} alerts)",
        _latency_line("hook.handle", result["hook"]),
    ]
    if "process" in result:
        lines.append(_latency_line("python -m mandante hook", result["process"]))
    return "\n".join(lines) + "\n"


def _latency_line(label: str, latency: Mapping[str, Any]) -> str:
    if not latency.get("invocations"):
        return f"{label}: no invocations"
    return (
        f"{label}: p50 {latency['p50_ms']} ms, p95 {latency['p95_ms']} ms,"
        f" max {latency['max_ms']} ms over {latency['invocations']} invocations"
    )
