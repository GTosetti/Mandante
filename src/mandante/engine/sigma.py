"""Sigma rules over mandante's logsource: loading and validation, and the Engine that runs them.

Rules load from YAML through :mod:`yamlsafe`, are validated against the subset in
docs/engine.md and compiled once; anything else is refused at load time with an error naming
the file, the document and the construct. A loaded rule matches exactly the events pySigma
2.1.2's SigmaMatcher matches, which tests/test_conformance_pysigma.py checks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import Any

from mandante import model
from mandante.engine import alerts, correlation, detection, yamlsafe

LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
CATEGORIES = (model.LOGSOURCE_TOOL_CALL, model.LOGSOURCE_CONTENT, model.LOGSOURCE_SESSION)
MAX_RULE_FILE_BYTES = 1 << 20
RULES_PACKAGE = "mandante"
RULES_DIR = "rules"

_COMMON_KEYS = frozenset(
    {
        "title", "id", "name", "related", "taxonomy", "status", "description", "license",
        "author", "references", "date", "modified", "falsepositives", "level", "tags",
        "mandante",
    }
)  # fmt: skip
_RULE_KEYS = _COMMON_KEYS | {"logsource", "detection", "fields", "scope"}
_CORRELATION_KEYS = _COMMON_KEYS | {"correlation", "generate"}
_CORRELATION_BLOCK_KEYS = frozenset(
    {"type", "rules", "group-by", "timespan", "condition", "generate"}
)
_RELATED_TYPES = ("derived", "obsolete", "merged", "renamed", "similar")
_MANDANTE_KEYS = frozenset({"rule_id", "wazuh_id", "attack", "atlas", "mitigation"})
_MITIGATION_KEYS = ("action", "residual_gap", "detect")

_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NAME = re.compile(r"[a-z0-9_]{1,128}")
_RULE_ID = re.compile(r"MDT-[0-9]{3}")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_TACTIC = re.compile(r"TA[0-9]{4}")
_ATLAS = re.compile(r"AML\.T[0-9]{4}(?:\.[0-9]{3})?")
_TIMESPAN = re.compile(r"([1-9][0-9]{0,5})([smhd])")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND = timedelta(microseconds=1)


class RuleError(ValueError):
    """Rules that cannot be loaded; ``errors`` holds one message per problem found."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = tuple(errors)
        super().__init__("\n".join(self.errors))


class _Invalid(ValueError):
    """One problem in one document; the loader adds where it is."""


# --- Loaded rules --------------------------------------------------------------------------


@dataclass(frozen=True)
class LogSource:
    """A rule's logsource; the product is always ai_coding_agent (docs/logsource.md)."""

    product: str
    category: str | None  # None applies the rule to every category


@dataclass(frozen=True, kw_only=True, eq=False)
class _Metadata:
    uuid: str
    name: str
    title: str
    level: str
    status: str | None
    description: str | None
    date: str | None
    modified: str | None
    tags: tuple[str, ...]
    mandante: dict[str, Any]  # rule_id, wazuh_id, attack, atlas, mitigation (validated)
    raw: dict[str, Any]  # the document as loaded
    source: str  # file it came from, with "#n" when the file holds several documents

    @property
    def version(self) -> str:
        """The rule's revision for ``rule.version``: its ``modified`` date, else its ``date``."""
        return self.modified or self.date or "0"


@dataclass(frozen=True, kw_only=True, eq=False)
class Rule(_Metadata):
    """A compiled base (detection) rule."""

    logsource: LogSource
    predicate: detection.Predicate = field(repr=False)


@dataclass(frozen=True, kw_only=True, eq=False)
class Correlation(_Metadata):
    """A correlation over base rules referenced by ``name``."""

    type: str  # one of correlation.TYPES
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    timespan: int  # seconds
    condition: tuple[str, int] | None  # (operator, count); event_count only
    generate: bool  # also alert on the referenced rules by themselves


@dataclass(frozen=True)
class RuleSet:
    """Loaded rules, base rules in dispatch order; build one with load() or parse()."""

    rules: list[Rule]
    correlations: list[Correlation]

    @classmethod
    def load(cls, paths: Iterable[Path] | None = None) -> RuleSet:
        """Rules from files and directories (their ``*.yml``), or the packaged rules for None.

        Raises RuleError listing every problem, or OSError for a path that cannot be read.
        """
        sources = _packaged_sources() if paths is None else _file_sources(paths)
        return cls.parse(sources)

    @classmethod
    def parse(cls, sources: Iterable[tuple[str, str]]) -> RuleSet:
        """Rules from ``(source name, YAML text)`` pairs; raises RuleError."""
        errors: list[str] = []
        rules: list[Rule] = []
        failed: set[str] = set()  # names of documents that did not load
        sequence: list[tuple[bool, str]] = []  # (is a correlation, name), document order
        pending: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for name, text in sources:
            try:
                documents = [item for item in yamlsafe.load_all(text) if item is not None]
            except yamlsafe.YamlError as exc:
                errors.append(f"{name}: {exc}")
                continue
            for number, document in enumerate(documents, start=1):
                where = name if len(documents) == 1 else f"{name}#{number}"
                try:
                    meta = _metadata(document, where)
                    if "correlation" in document:
                        pending.append((where, document, meta))
                        sequence.append((True, meta["name"]))
                    else:
                        rules.append(_rule(document, meta))
                        sequence.append((False, meta["name"]))
                except ValueError as exc:
                    errors.append(f"{where}: {exc}")
                    if isinstance(document, dict) and isinstance(document.get("name"), str):
                        failed.add(document["name"])
        base = {rule.name: rule for rule in rules}
        correlations: list[Correlation] = []
        for where, document, meta in pending:
            try:
                correlations.append(_correlation(document, meta, base, failed))
            except ValueError as exc:
                errors.append(f"{where}: {exc}")
        errors.extend(_duplicates([*rules, *correlations]))
        if errors:
            raise RuleError(errors)
        return cls(
            rules=_collection_order(rules, correlations, sequence), correlations=correlations
        )


def _completes(hit: correlation.CorrelationHit) -> bool:
    """Whether a firing is on the step that completes its correlation (see Engine.run)."""
    item = hit.correlation
    return item.type != "temporal_ordered" or hit.trigger.rule == item.rules[-1]


class Engine:
    """Evaluates a RuleSet: ``match`` for one event, ``run`` for a stream of alerts."""

    def __init__(self, ruleset: RuleSet, *, min_level: str = "informational") -> None:
        if min_level not in LEVELS:
            raise ValueError(f"unknown level {min_level!r:.40}; expected one of {LEVELS}")
        self.ruleset = ruleset
        self._min_rank = LEVELS.index(min_level)
        self._routes = _routes(ruleset.rules)
        referenced = {name for item in ruleset.correlations for name in item.rules}
        generating = {name for item in ruleset.correlations if item.generate for name in item.rules}
        # Sigma's generate: false (the default) keeps referenced rules from alerting alone.
        self._silent = frozenset(referenced - generating)

    def match(self, event: Mapping[str, object]) -> list[Rule]:
        """Base rules matching one nested or flattened event, in pySigma's dispatch order.

        Raises ValueError when the event's nested and dotted keys collide.
        """
        return self._match(model.flatten(event))

    def run(
        self, events: Iterable[Mapping[str, object]], *, pysigma_refires: bool = False
    ) -> Iterator[dict[str, Any]]:
        """Alerts at or above ``min_level``: base-rule alerts as their events arrive, then
        correlation alerts in time order once the input ends.

        Events that are not mappings, whose keys collide when flattened, or that nest too
        deeply to walk are skipped; an event without a valid ``@timestamp`` alerts at the epoch
        and feeds no correlation.

        Matching is pySigma's, which fires a ``temporal_ordered`` correlation again on every
        later match of *any* of its rules while the ordered run is in the window. An alert is
        raised only for a match of the correlation's *last* rule, so ``matched_event`` is
        always the step that completes the sequence: a second credential read after an
        egress must not be reported as "accessed credentials then sent data out".
        ``pysigma_refires`` keeps every firing, for the differential test against pySigma.
        """
        collector = correlation.Collector(self.ruleset.correlations)
        for event in events:
            if not isinstance(event, Mapping):
                continue
            try:
                fields = model.flatten(event)
                matched = self._match(fields)
            except (ValueError, RecursionError):
                continue
            if not matched:
                continue
            moment = event_time(fields)
            summary = alerts.key_fields(fields)
            for rule in matched:
                if rule.name not in self._silent and self._alerts(rule.level):
                    yield alerts.rule_alert(rule, summary, timestamp=moment and moment[0])
                if moment is not None and collector.wants(rule.name):
                    collector.add(
                        rule.name,
                        timestamp=moment[0],
                        micros=moment[1],
                        fields=fields,
                        summary=summary,
                    )
        for hit in collector.finish():
            if not (pysigma_refires or _completes(hit)):
                continue
            if self._alerts(hit.correlation.level):
                yield alerts.correlation_alert(hit)

    def _match(self, fields: Mapping[str, object]) -> list[Rule]:
        try:
            category: str | None = model.logsource_category(fields)
        except ValueError:
            category = None  # routed only to rules without a category, as pySigma would
        view = detection.EventView(fields)
        return [rule for rule in self._routes[category] if rule.predicate(view)]

    def _alerts(self, level: str) -> bool:
        return LEVELS.index(level) >= self._min_rank


def event_time(fields: Mapping[str, object]) -> tuple[str, int] | None:
    """``@timestamp`` as (ECS text, microseconds since the epoch), or None when invalid."""
    value = fields.get(model.F_TIMESTAMP)
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        moment = datetime.fromisoformat(value.strip())
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return model.iso_ts(moment), (moment - _EPOCH) // _MICROSECOND
    except (ValueError, OverflowError):
        return None


def _collection_order(
    rules: list[Rule], correlations: list[Correlation], sequence: list[tuple[bool, str]]
) -> list[Rule]:
    """Base rules in pySigma's collection order, which decides same-event tie order.

    pySigma's SigmaCollection._referenced_first moves the rules a correlation uses up to
    just before it, in load order (sigma/collection.py); a rule pack whose correlations
    follow their rules keeps its load order.
    """
    by_name = {rule.name: rule for rule in rules}
    position = {rule.name: index for index, rule in enumerate(rules)}
    uses = {item.name: sorted(item.rules, key=position.__getitem__) for item in correlations}
    ordered: list[Rule] = []
    placed: set[str] = set()
    for is_correlation, name in sequence:
        for item in uses.get(name, ()) if is_correlation else (name,):
            if item not in placed:
                placed.add(item)
                ordered.append(by_name[item])
    return ordered


def _routes(rules: Sequence[Rule]) -> dict[str | None, tuple[Rule, ...]]:
    # pySigma keeps one rule list per logsource in first-seen order and visits every list whose
    # logsource contains the event's; keeping its order keeps same-event ties identical in
    # temporal_ordered correlations.
    by_category: dict[str | None, list[Rule]] = {}
    for rule in rules:
        by_category.setdefault(rule.logsource.category, []).append(rule)
    return {
        category: tuple(
            rule
            for key, group in by_category.items()
            if key is None or key == category
            for rule in group
        )
        for category in (*CATEGORIES, None)
    }


# --- Sources -------------------------------------------------------------------------------


def _packaged_sources() -> list[tuple[str, str]]:
    root = resources.files(RULES_PACKAGE).joinpath(RULES_DIR)
    if not root.is_dir():
        return []
    entries = sorted(
        (entry for entry in root.iterdir() if entry.is_file() and entry.name.endswith(".yml")),
        key=lambda entry: entry.name,
    )
    sources, errors = [], []
    for entry in entries:
        name = f"{RULES_PACKAGE}/{RULES_DIR}/{entry.name}"
        with entry.open("rb") as handle:
            try:
                sources.append((name, _decode(handle.read(MAX_RULE_FILE_BYTES + 1))))
            except _Invalid as exc:
                errors.append(f"{name}: {exc}")
    if errors:
        raise RuleError(errors)
    return sources


def _file_sources(paths: Iterable[Path]) -> list[tuple[str, str]]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(
                sorted(item for item in path.iterdir() if item.suffix == ".yml" and item.is_file())
            )
        else:
            files.append(path)
    sources, errors = [], []
    for path in files:
        with path.open("rb") as handle:
            try:
                sources.append((str(path), _decode(handle.read(MAX_RULE_FILE_BYTES + 1))))
            except _Invalid as exc:
                errors.append(f"{path}: {exc}")
    if errors:
        raise RuleError(errors)
    return sources


def _decode(data: bytes) -> str:
    if len(data) > MAX_RULE_FILE_BYTES:
        raise _Invalid(f"rule file is larger than {MAX_RULE_FILE_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _Invalid(f"rule file is not UTF-8: {exc}") from exc


# --- Metadata ------------------------------------------------------------------------------


def _metadata(document: object, where: str) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise _Invalid("a rule document must be a mapping")
    allowed = _CORRELATION_KEYS if "correlation" in document else _RULE_KEYS
    for key in document:
        if key == "action":
            raise _Invalid("collection actions (action: global/reset/repeat) are not supported")
        if not isinstance(key, str) or key not in allowed:
            raise _Invalid(f"unknown top-level key {key!r:.60}")
    _refuse_yaml11(document, top_level=True)
    if document.get("taxonomy", "sigma") != "sigma":
        raise _Invalid("taxonomy must be 'sigma' (field names are documented in logsource.md)")
    uuid = _required_str(document, "id")
    if not _UUID4.fullmatch(uuid):
        raise _Invalid("id must be a lower-case UUIDv4")
    name = _required_str(document, "name")
    if not _NAME.fullmatch(name):
        raise _Invalid("name must be lower-case letters, digits and underscores")
    title = _required_str(document, "title")
    if len(title) > 256:
        raise _Invalid("title is longer than 256 characters")
    level = _required_str(document, "level")
    if level not in LEVELS:
        raise _Invalid(f"level must be one of {', '.join(LEVELS)}")
    status = _optional_str(document, "status")
    if status is not None and status not in STATUSES:
        raise _Invalid(f"status must be one of {', '.join(STATUSES)}")
    for key in ("description", "license", "author"):
        _optional_str(document, key)
    for key in ("references", "falsepositives", "fields", "scope"):
        _optional_str_list(document, key)
    tags = _optional_str_list(document, "tags")
    for tag in tags:
        if "." not in tag.strip("."):
            raise _Invalid(f"tag {tag!r:.60} must be namespace.name")
    _check_related(document.get("related"))
    if "mandante" not in document:
        raise _Invalid("missing the mandante: block (rule_id, wazuh_id, mitigation)")
    return {
        "uuid": uuid,
        "name": name,
        "title": title,
        "level": level,
        "status": status,
        "description": document.get("description"),
        "date": _optional_date(document, "date"),
        "modified": _optional_date(document, "modified"),
        "tags": tuple(tags),
        "mandante": _mandante_block(document["mandante"]),
        "raw": document,
        "source": where,
    }


def _refuse_yaml11(node: object, *, top_level: bool = False) -> None:
    """Refuse plain yes/no/on/off and dates, which pySigma's YAML 1.1 loader reads as other types.

    Top-level ``date`` and ``modified`` are dates by definition and are checked as such.
    """
    if isinstance(node, yamlsafe.Yaml11Scalar):
        raise _Invalid(f"quote {str(node)!r:.60}: YAML 1.1 tools read it as a boolean or a date")
    if isinstance(node, dict):
        for key, value in node.items():
            _refuse_yaml11(key)
            if not (top_level and key in ("date", "modified")):
                _refuse_yaml11(value)
    elif isinstance(node, list):
        for item in node:
            _refuse_yaml11(item)


def _required_str(document: Mapping[str, Any], key: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _Invalid(f"{key} is required and must be a non-empty string")
    return value


def _optional_str(document: Mapping[str, Any], key: str) -> str | None:
    value = document.get(key)
    if value is not None and not isinstance(value, str):
        raise _Invalid(f"{key} must be a string")
    return value


def _optional_str_list(document: Mapping[str, Any], key: str) -> list[str]:
    value = document.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _Invalid(f"{key} must be a list of strings")
    return value


def _optional_date(document: Mapping[str, Any], key: str) -> str | None:
    value = document.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise _Invalid(f"{key} must be a YYYY-MM-DD date")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise _Invalid(f"{key} is not a valid date: {exc}") from exc
    return str(value)


def _check_related(related: object) -> None:
    if related is None:
        return
    if not isinstance(related, list):
        raise _Invalid("related must be a list")
    for item in related:
        if (
            not isinstance(item, dict)
            or set(item) != {"id", "type"}
            or not isinstance(item["id"], str)
            or item["type"] not in _RELATED_TYPES
        ):
            raise _Invalid(f"each related entry needs id and a type of {', '.join(_RELATED_TYPES)}")


def _mandante_block(block: object) -> dict[str, Any]:
    if not isinstance(block, dict):
        raise _Invalid("mandante: must be a mapping")
    unknown = set(block) - _MANDANTE_KEYS
    if unknown:
        raise _Invalid(f"unknown key(s) in mandante: {sorted(map(str, unknown))}")
    rule_id = block.get("rule_id")
    if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
        raise _Invalid("mandante.rule_id must look like MDT-001")
    wazuh_id = block.get("wazuh_id")
    if isinstance(wazuh_id, bool) or not isinstance(wazuh_id, int) or wazuh_id <= 0:
        raise _Invalid("mandante.wazuh_id must be a positive integer")
    mitigation = block.get("mitigation")
    if (
        not isinstance(mitigation, dict)
        or set(mitigation) != set(_MITIGATION_KEYS)
        or not all(isinstance(text, str) and text.strip() for text in mitigation.values())
    ):
        raise _Invalid("mandante.mitigation needs non-empty action, residual_gap and detect")
    attack = _entries(
        block.get("attack", []),
        "mandante.attack",
        {"id": _TECHNIQUE, "name": None, "tactic_id": _TACTIC, "tactic": None},
    )
    atlas = _entries(block.get("atlas", []), "mandante.atlas", {"id": _ATLAS, "name": None})
    return {
        "rule_id": rule_id,
        "wazuh_id": wazuh_id,
        "attack": attack,
        "atlas": atlas,
        "mitigation": {key: mitigation[key] for key in _MITIGATION_KEYS},
    }


def _entries(
    value: object, where: str, shape: Mapping[str, re.Pattern[str] | None]
) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise _Invalid(f"{where} must be a list")
    entries = []
    for item in value:
        if not isinstance(item, dict) or set(item) != set(shape):
            raise _Invalid(f"each {where} entry needs exactly {', '.join(shape)}")
        for key, pattern in shape.items():
            text = item[key]
            if not isinstance(text, str) or not text or (pattern and not pattern.fullmatch(text)):
                raise _Invalid(f"{where} {key} {text!r:.40} is not valid")
        entries.append({key: item[key] for key in shape})
    return entries


def _duplicates(items: Sequence[_Metadata]) -> list[str]:
    errors = []
    for label, key in (
        ("name", lambda item: item.name),
        ("id", lambda item: item.uuid),
        ("mandante.rule_id", lambda item: item.mandante["rule_id"]),
        ("mandante.wazuh_id", lambda item: item.mandante["wazuh_id"]),
    ):
        seen: dict[object, str] = {}
        for item in items:
            value = key(item)
            if value in seen:
                errors.append(f"{item.source}: {label} {value!r} is also used by {seen[value]}")
            else:
                seen[value] = item.source
    return errors


# --- Rule documents ------------------------------------------------------------------------


def _rule(document: dict[str, Any], meta: dict[str, Any]) -> Rule:
    logsource = _logsource(document.get("logsource"))
    block = document.get("detection")
    if not isinstance(block, dict):
        raise _Invalid("detection must be a mapping")
    return Rule(**meta, logsource=logsource, predicate=detection.compile_detection(block))


def _logsource(value: object) -> LogSource:
    if not isinstance(value, dict):
        raise _Invalid("logsource must be a mapping")
    unknown = set(value) - {"product", "category", "service", "definition"}
    if unknown:
        raise _Invalid(f"unknown logsource key(s) {sorted(map(str, unknown))}")
    if value.get("product") != model.LOGSOURCE_PRODUCT:
        raise _Invalid(f"logsource.product must be {model.LOGSOURCE_PRODUCT}")
    if "service" in value:
        raise _Invalid(f"{model.LOGSOURCE_PRODUCT} defines no logsource services")
    category = value.get("category")
    if category is not None and category not in CATEGORIES:
        raise _Invalid(f"logsource.category must be one of {', '.join(CATEGORIES)}")
    if not isinstance(value.get("definition", ""), str):
        raise _Invalid("logsource.definition must be a string")
    return LogSource(product=model.LOGSOURCE_PRODUCT, category=category)


def _correlation(
    document: dict[str, Any],
    meta: dict[str, Any],
    base: Mapping[str, Rule],
    failed: set[str],
) -> Correlation:
    block = document["correlation"]
    if not isinstance(block, dict):
        raise _Invalid("correlation must be a mapping")
    if "generate" in block and "generate" in document:
        raise _Invalid("write generate once, at the top level or inside correlation")
    if "aliases" in block:
        raise _Invalid("correlation aliases are not supported")
    unknown = set(block) - _CORRELATION_BLOCK_KEYS
    if unknown:
        raise _Invalid(f"unknown correlation key(s) {sorted(map(str, unknown))}")
    kind = block.get("type")
    if kind not in correlation.TYPES:
        raise _Invalid(f"correlation.type must be one of {', '.join(correlation.TYPES)}")
    rules = block.get("rules")
    if not isinstance(rules, list) or not rules or not all(isinstance(r, str) for r in rules):
        raise _Invalid("correlation.rules must be a list of rule names")
    if len(set(rules)) != len(rules):
        raise _Invalid("correlation.rules lists a rule twice")
    uuids = {rule.uuid for rule in base.values()}
    for name in rules:
        if name in failed:
            raise _Invalid(f"correlation.rules: {name} did not load (see its error)")
        if name in uuids:
            raise _Invalid(f"reference {name} by its name: pySigma routes matches by name")
        if name not in base:
            raise _Invalid(f"correlation.rules: no base rule is named {name!r:.60}")
    group_by = block.get("group-by")
    if (
        not isinstance(group_by, list)
        or not group_by
        or not all(isinstance(item, str) for item in group_by)
        or not all(detection.FIELD_NAME.fullmatch(item) for item in group_by)
        or len(set(group_by)) != len(group_by)
    ):
        raise _Invalid("correlation.group-by must be a list of distinct field names")
    timespan = _TIMESPAN.fullmatch(str(block.get("timespan", "")))
    if timespan is None:
        raise _Invalid("correlation.timespan must be a count and one of s, m, h, d (e.g. 10m)")
    # The v2.1 schema puts generate at the top level; pySigma 2.1.2 reads it inside correlation.
    generate = block.get("generate", document.get("generate", False))
    if not isinstance(generate, bool):
        raise _Invalid("generate must be true or false")
    return Correlation(
        **meta,
        type=kind,
        rules=tuple(rules),
        group_by=tuple(group_by),
        timespan=int(timespan.group(1)) * _UNIT_SECONDS[timespan.group(2)],
        condition=_correlation_condition(kind, block.get("condition"), len(rules)),
        generate=generate,
    )


def _correlation_condition(kind: str, value: object, rule_count: int) -> tuple[str, int] | None:
    if kind != "event_count":
        # pySigma 2.1.2 ignores the count of a temporal correlation and requires every rule;
        # accept only the condition that says exactly that.
        if value is None or value == {"gte": rule_count}:
            return None
        raise _Invalid(
            f"a {kind} correlation fires when every referenced rule matched; omit the"
            f" condition or write gte: {rule_count}"
        )
    if not isinstance(value, dict) or len(value) != 1:
        raise _Invalid("event_count needs a condition with one of gt, gte, lt, lte, eq, neq")
    ((op, count),) = value.items()
    if op not in correlation.OPERATORS:
        raise _Invalid(f"unknown correlation condition {op!r:.20}")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise _Invalid("the correlation condition count must be a non-negative integer")
    return op, count
