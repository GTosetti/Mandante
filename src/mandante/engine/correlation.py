"""Correlation rules (``event_count``, ``temporal``, ``temporal_ordered``) over base-rule matches.

Semantics are pySigma 2.1.2's SigmaMatcher (sigma/matching/correlation_matcher.py), made
independent of input order: matches are collected while events arrive and evaluated when the
input ends, sorted by timestamp with ties kept in arrival order. pySigma assumes time-ordered
input; transcripts are not (subagent timelines interleave with the main one).

For each group (the ``group-by`` values) a sliding window keeps the matches no older than
``timespan`` before the newest one, boundary included. Every incoming match re-evaluates its
group, so a condition that stays true fires again on each later match, as in pySigma. State is
updated incrementally, so each match costs O(number of referenced rules).
"""

from __future__ import annotations

import json
import operator
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mandante.engine.sigma import Correlation

TYPES = ("event_count", "temporal", "temporal_ordered")
OPERATORS: Mapping[str, Callable[[int, int], bool]] = {
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
    "eq": operator.eq,
    "neq": operator.ne,
}
WINDOW_EDGE = 10  # matches kept from each end of the window for the alert


@dataclass(frozen=True, slots=True)
class BaseHit:
    """One base-rule match that a correlation references."""

    rule: str
    micros: int  # timestamp, microseconds since the epoch
    order: int  # arrival order, breaks timestamp ties
    timestamp: str  # ECS form, for the alert
    summary: Mapping[str, object]  # the event's key fields (alerts.key_fields)


@dataclass(frozen=True, slots=True)
class CorrelationHit:
    """A correlation that fired on ``trigger``; ``window`` holds the ends of its window."""

    correlation: Correlation
    trigger: BaseHit
    window: tuple[BaseHit, ...]  # the first and last WINDOW_EDGE matches
    window_size: int


class Collector:
    """Collects the matches of referenced rules during a run, then evaluates every correlation."""

    def __init__(self, correlations: Sequence[Correlation]) -> None:
        self._correlations = tuple(correlations)
        self._by_rule: dict[str, list[int]] = {}
        for index, correlation in enumerate(self._correlations):
            for name in correlation.rules:
                self._by_rule.setdefault(name, []).append(index)
        self._hits: list[list[tuple[tuple[object, ...], BaseHit]]] = [
            [] for _ in self._correlations
        ]
        self._order = 0

    def wants(self, rule: str) -> bool:
        return rule in self._by_rule

    def add(
        self,
        rule: str,
        *,
        micros: int,
        timestamp: str,
        fields: Mapping[str, object],
        summary: Mapping[str, object],
    ) -> None:
        """Record a match of ``rule``; ``fields`` is the flattened event, read for group-by."""
        indexes = self._by_rule.get(rule)
        if not indexes:
            return
        hit = BaseHit(rule, micros, self._order, timestamp, summary)
        self._order += 1
        for index in indexes:
            key = group_key(self._correlations[index].group_by, fields)
            self._hits[index].append((key, hit))

    def finish(self) -> list[CorrelationHit]:
        """Every firing, ordered by trigger time, then arrival, then correlation order."""
        ranked: list[tuple[int, int, int, CorrelationHit]] = []
        pairs = zip(self._correlations, self._hits, strict=True)
        for index, (correlation, hits) in enumerate(pairs):
            for fired in _evaluate(correlation, hits):
                ranked.append((fired.trigger.micros, fired.trigger.order, index, fired))
        ranked.sort(key=lambda item: item[:3])
        return [fired for *_, fired in ranked]


def group_key(names: Sequence[str], fields: Mapping[str, object]) -> tuple[object, ...]:
    """Group-by values; a missing field groups as None (pySigma's ``data.get``)."""
    return tuple(_hashable(fields.get(name)) for name in names)


def _hashable(value: object) -> object:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    # pySigma would fail on an unhashable group value; mandante groups by its JSON form.
    return ("json", json.dumps(value, sort_keys=True, ensure_ascii=False, default=str))


def _evaluate(
    correlation: Correlation, hits: list[tuple[tuple[object, ...], BaseHit]]
) -> list[CorrelationHit]:
    span = correlation.timespan * 1_000_000
    windows: dict[tuple[object, ...], _Window] = {}
    fired: list[CorrelationHit] = []
    for key, hit in sorted(hits, key=lambda item: (item[1].micros, item[1].order)):
        window = windows.get(key)
        if window is None:
            window = windows[key] = _Window(correlation)
        window.add(hit)
        window.evict_before(hit.micros - span)
        if window.fires():
            fired.append(
                CorrelationHit(correlation, hit, window.edges(), window_size=len(window.entries))
            )
    return fired


class _Window:
    """One group's matches inside the timespan, plus incremental condition state."""

    __slots__ = ("chain", "compare", "count", "counts", "entries", "first", "kind", "stage")

    def __init__(self, correlation: Correlation) -> None:
        self.kind = correlation.type
        # Only event_count reads the threshold; the temporal types have no condition.
        op, self.count = correlation.condition or ("gte", 1)
        self.compare = OPERATORS[op]
        self.stage = {name: index for index, name in enumerate(correlation.rules)}
        self.entries: deque[BaseHit] = deque()
        self.first = 0  # absolute index of entries[0]
        self.counts = dict.fromkeys(correlation.rules, 0)
        # chain[j]: latest absolute index at which an in-order run of rules[0..j] starts, or -1.
        self.chain = [-1] * len(correlation.rules)

    def add(self, hit: BaseHit) -> None:
        index = self.first + len(self.entries)
        self.entries.append(hit)
        self.counts[hit.rule] += 1
        stage = self.stage[hit.rule]
        if stage == 0:
            self.chain[0] = index
        elif self.chain[stage - 1] >= 0:
            self.chain[stage] = max(self.chain[stage], self.chain[stage - 1])

    def evict_before(self, cutoff: int) -> None:
        while self.entries and self.entries[0].micros < cutoff:
            self.counts[self.entries.popleft().rule] -= 1
            self.first += 1

    def fires(self) -> bool:
        if self.kind == "event_count":
            return self.compare(len(self.entries), self.count)
        if self.kind == "temporal":
            return all(self.counts.values())
        # temporal_ordered: pySigma walks the window in time order looking for the rules in
        # their listed order; a run that starts inside the window exists exactly when the
        # latest start of a complete run has not been evicted.
        return self.chain[-1] >= self.first

    def edges(self) -> tuple[BaseHit, ...]:
        entries = self.entries
        if len(entries) <= 2 * WINDOW_EDGE:
            return tuple(entries)
        return tuple(entries[i] for i in range(WINDOW_EDGE)) + tuple(
            entries[i] for i in range(-WINDOW_EDGE, 0)
        )
