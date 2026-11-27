"""A rule's ``detection`` block compiled into one predicate over an event's dotted fields.

Named detections are maps (fields AND-linked), lists of maps (OR) or keyword strings (OR);
``condition`` combines them. Every value goes through :mod:`mandante.engine.values`, so the
result means what pySigma 2.1.2 means by the same block. Anything outside the supported subset
raises ValueError naming the detection and the key.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from mandante import model
from mandante.engine import condition, values

FIELD_NAME = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_@.-]{0,255}")

# Fields the event schema defines as arrays. pySigma compares a rule string with str(list), so
# only |contains with a value that cannot straddle the list's punctuation means "an element
# contains it" in both engines; any other string match on these fields is refused.
ARRAY_FIELDS = frozenset(
    {
        model.F_EVENT_CATEGORY,
        model.F_EVENT_TYPE,
        model.F_MANDANTE_SINK_CLASSES,
        model.F_MANDANTE_PROVENANCE_CLASSES,
        model.F_MANDANTE_PROVENANCE_HUMAN_DIRECTED,
        model.F_MANDANTE_CONTENT_MARKERS,
        *model.INDICATOR_FIELDS.values(),
    }
)
_ARRAY_UNSAFE = frozenset("'\"[],\\")
_ARRAY_MESSAGE = (
    "the field is an array: pySigma compares arrays as str(list), so only |contains with a"
    " plain value (no wildcards, quotes, commas, brackets or backslashes) is supported"
)

POSITIONS = ("contains", "startswith", "endswith")
COMPARES = ("gt", "gte", "lt", "lte")
REGEX_FLAGS = ("i", "m", "s")
MODIFIERS = frozenset(
    {*POSITIONS, *COMPARES, *REGEX_FLAGS, "all", "re", "exists", "cased", "windash", "neq"}
)
UNSUPPORTED_MODIFIERS = frozenset(
    {
        "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "cidr", "expand",
        "fieldref", "minute", "hour", "day", "week", "month", "year", "ignorecase",
        "multiline", "dotall",
    }
)  # fmt: skip

Predicate = Callable[["EventView"], bool]


class EventView:
    """An event as rules read it: dotted fields, and the keyword search text built on demand."""

    __slots__ = ("_lower", "_text", "fields")

    def __init__(self, fields: Mapping[str, object]) -> None:
        self.fields = fields
        self._text: str | None = None
        self._lower: str | None = None

    @property
    def text(self) -> str:
        if self._text is None:
            self._text = keyword_text(self.fields)
        return self._text

    @property
    def lower_text(self) -> str:
        if self._lower is None:
            self._lower = self.text.lower()
        return self._lower


def keyword_text(fields: Mapping[str, object]) -> str:
    """Canonical JSON of a flattened event (sorted keys, compact, non-ASCII kept): the text
    keyword detections search, and the ``raw`` the conformance test gives pySigma."""
    return json.dumps(
        fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def compile_detection(block: Mapping[str, Any]) -> Predicate:
    """Predicate for a whole ``detection`` block; raises ValueError."""
    conditions = block.get("condition")
    if isinstance(conditions, str):
        conditions = [conditions]
    if not isinstance(conditions, list) or not conditions:
        raise ValueError("detection.condition must be a string or a list of strings")
    names = [key for key in block if key != "condition"]
    predicates: dict[str, Predicate] = {}
    for name in names:
        if not isinstance(name, str) or not condition.IDENTIFIER.fullmatch(name):
            raise ValueError(f"detection name {name!r:.60} must be letters, digits, _ or -")
        if name in condition.RESERVED:
            raise ValueError(f"detection name {name!r} is a condition keyword")
        try:
            predicates[name] = _detection(block[name])
        except ValueError as exc:
            raise ValueError(f"detection {name}: {exc}") from exc
    trees = []
    for text in conditions:
        if not isinstance(text, str):
            raise ValueError("detection.condition must be a string or a list of strings")
        if "|" in text:
            raise ValueError("the pipe aggregation syntax is obsolete; use a correlation rule")
        try:
            trees.append(condition.parse(text, names))
        except ValueError as exc:
            raise ValueError(f"condition {text!r:.80}: {exc}") from exc
    unused = set(names) - set().union(*(condition.referenced(tree) for tree in trees))
    if unused:
        raise ValueError(f"detection(s) not used by the condition: {', '.join(sorted(unused))}")
    tree = trees[0] if len(trees) == 1 else condition.Or(tuple(trees))
    return condition.compile_node(tree, predicates)


def _detection(definition: object) -> Predicate:
    if isinstance(definition, dict):
        if not definition:
            raise ValueError("an empty map matches nothing")
        items = tuple(_field_item(key, value) for key, value in definition.items())
        return items[0] if len(items) == 1 else _AllOf(items)
    if isinstance(definition, str):
        return _keywords([definition])
    if isinstance(definition, list) and definition:
        if all(isinstance(item, dict) for item in definition):
            return _AnyOf(tuple(_detection(item) for item in definition))
        if all(isinstance(item, str) for item in definition):
            return _keywords(definition)
    raise ValueError("a detection must be a map, a list of maps, or keyword strings")


class _AllOf:
    __slots__ = ("_parts",)

    def __init__(self, parts: tuple[Callable[[Any], bool], ...]) -> None:
        self._parts = parts

    def __call__(self, item: Any) -> bool:
        for part in self._parts:  # a loop, not all(): this runs per rule per event
            if not part(item):
                return False
        return True


class _AnyOf:
    __slots__ = ("_parts",)

    def __init__(self, parts: tuple[Callable[[Any], bool], ...]) -> None:
        self._parts = parts

    def __call__(self, item: Any) -> bool:
        for part in self._parts:
            if part(item):
                return True
        return False


# --- Field items ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Modifiers:
    position: str | None = None
    windash: bool = False
    cased: bool = False
    all: bool = False
    negate: bool = False
    regex: bool = False
    flags: frozenset[str] = frozenset()
    compare: str | None = None
    exists: bool = False

    @property
    def shapes_strings(self) -> bool:
        return bool(self.position or self.windash or self.cased)


def _parse_modifiers(names: Sequence[str]) -> _Modifiers:
    """Validate a key's modifier chain against what both engines read the same way."""
    for index, name in enumerate(names):
        if name in UNSUPPORTED_MODIFIERS:
            raise ValueError(f"modifier {name!r} is not supported by mandante's engine")
        if name not in MODIFIERS:
            raise ValueError(f"unknown modifier {name!r:.40}")
        if name in names[:index]:
            raise ValueError(f"modifier {name!r} appears twice")
    present = set(names)
    positions = [name for name in names if name in POSITIONS]
    compares = [name for name in names if name in COMPARES]
    flags = present & set(REGEX_FLAGS)
    if len(positions) > 1:
        raise ValueError("use one of contains, startswith, endswith")
    if len(compares) > 1:
        raise ValueError("use one of gt, gte, lt, lte")
    if "re" in present:
        if names[0] != "re":
            raise ValueError("re must be the first modifier (pySigma applies it to plain values)")
        if present - {"re", "all", "neq", *REGEX_FLAGS}:
            raise ValueError("re combines only with i, m, s, all and neq")
    elif flags:
        raise ValueError("i, m and s are flags of the re modifier")
    if "exists" in present and len(names) > 1:
        raise ValueError("exists takes no other modifier; negate it in the condition")
    if compares and present - {compares[0], "all", "neq"}:
        raise ValueError(f"{compares[0]} combines only with all and neq")
    if {"cased", "windash"} <= present and names.index("cased") < names.index("windash"):
        raise ValueError("write windash before cased (pySigma drops case sensitivity otherwise)")
    return _Modifiers(
        position=positions[0] if positions else None,
        windash="windash" in present,
        cased="cased" in present,
        all="all" in present,
        negate="neq" in present,
        regex="re" in present,
        flags=frozenset(flags),
        compare=compares[0] if compares else None,
        exists="exists" in present,
    )


class _FieldItem:
    """``field|modifiers: value(s)``: values OR-linked, AND-linked under ``all``."""

    __slots__ = ("_all", "_field", "_negate", "_tests")

    def __init__(
        self, field_name: str, tests: tuple[values.Matcher, ...], *, all_: bool, negate: bool
    ) -> None:
        self._field = field_name
        self._tests = tests
        self._all = all_
        self._negate = negate

    def __call__(self, view: EventView) -> bool:
        value = view.fields.get(self._field, values.MISSING)
        for test in self._tests:
            if test(value) is not self._all:  # first miss under all, first hit otherwise
                return self._all is self._negate
        return self._all is not self._negate


def _field_item(key: object, value: object) -> _FieldItem:
    if not isinstance(key, str):
        raise ValueError(f"field key {key!r:.60} must be a string")
    field_name, *names = key.split("|")
    if not field_name:
        raise ValueError("modifiers on keyword detections are not supported")
    if not FIELD_NAME.fullmatch(field_name):
        raise ValueError(f"field name {field_name!r:.60} is not a dotted field name")
    try:
        modifiers = _parse_modifiers(names)
        items = value if isinstance(value, list) else [value]
        if not items:
            raise ValueError("an empty list (pySigma reads it as null); write null")
        if modifiers.all and len(items) < 2:
            raise ValueError("all needs a list of at least two values")
        if len(items) > 1 and any(item is None for item in items):
            raise ValueError("null cannot be one of several values")
        tests = tuple(_value(field_name, modifiers, item) for item in items)
    except ValueError as exc:
        raise ValueError(f"{key}: {exc}") from exc
    return _FieldItem(field_name, tests, all_=modifiers.all, negate=modifiers.negate)


def _value(field_name: str, modifiers: _Modifiers, value: object) -> values.Matcher:
    array = field_name in ARRAY_FIELDS
    if isinstance(value, dict | list):
        raise ValueError("values must be strings, numbers, booleans or null")
    if modifiers.exists:
        if not isinstance(value, bool):
            raise ValueError("exists takes true or false")
        return values.Exists(value)
    if value is None:
        if modifiers.shapes_strings or modifiers.regex or modifiers.compare:
            raise ValueError("null takes no value modifiers")
        return values.IsNull()
    if array and not isinstance(value, str):
        raise ValueError(_ARRAY_MESSAGE)
    number = _as_number(value)
    if modifiers.compare:
        if number is None:
            raise ValueError(f"{modifiers.compare} takes a number")
        return values.Compare(modifiers.compare, number)
    if modifiers.regex:
        if array or not isinstance(value, str):
            raise ValueError(_ARRAY_MESSAGE if array else "re takes a string")
        return values.Regex(value, flags=modifiers.flags)
    if not isinstance(value, str):
        if modifiers.shapes_strings:
            raise ValueError("contains, startswith, endswith, windash and cased take strings")
        if isinstance(value, bool):
            return values.IsBool(value)
        if number is None:
            raise ValueError("values must be strings, finite numbers, booleans or null")
        return values.NumberEquals(number)
    return _string_value(modifiers, value, array=array)


def _string_value(modifiers: _Modifiers, value: str, *, array: bool) -> values.Matcher:
    if not value and modifiers.position:
        raise ValueError(f"an empty value with {modifiers.position} matches every event")
    parts = values.parse_pattern(value)
    if array and (
        modifiers.position != "contains"
        or any(isinstance(part, values.Wildcard) for part in parts)
        or _ARRAY_UNSAFE & set(values.literal_text(parts))
    ):
        raise ValueError(_ARRAY_MESSAGE)
    parts = values.with_position(parts, modifiers.position)
    variants = values.expand_windash(parts) if modifiers.windash else [parts]
    matchers = tuple(values.string_matcher(variant, cased=modifiers.cased) for variant in variants)
    return matchers[0] if len(matchers) == 1 else _AnyOf(matchers)


def _as_number(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return value if math.isfinite(value) else None


# --- Keywords ------------------------------------------------------------------------------


def _keywords(items: Sequence[str]) -> Predicate:
    plain: list[str] = []
    patterns: list[values.Glob] = []
    for item in items:
        if not item:
            raise ValueError("an empty keyword matches every event")
        parts = values.parse_pattern(item)
        if any(ord(char) < 0x20 or char in '"\\' for char in values.literal_text(parts)):
            raise ValueError(
                f"keyword {item!r:.60}: JSON escapes quotes, backslashes and control characters"
                " in the searched text, so it would not match; use a field match"
            )
        if not any(isinstance(part, values.Wildcard) for part in parts):
            text = values.literal_text(parts)
            if "*" in text or "?" in text:
                raise ValueError("an escaped * or ? in a keyword needs a wildcard as well")
            plain.append(text.lower())  # pySigma: plain keywords are lower-cased substrings
            continue
        if isinstance(parts[-1], str) and parts[-1].endswith("$"):
            # pySigma strips its "$" anchor with rstrip("$"), which also eats an escaped "\$".
            raise ValueError(f"keyword {item!r:.60} may not end with a literal $")
        patterns.append(values.Glob(values.with_position(parts, "contains"), cased=False))
    return _Keywords(tuple(plain), tuple(patterns))


class _Keywords:
    """Keyword strings, OR-linked, searched in the event's canonical JSON text."""

    __slots__ = ("_patterns", "_plain")

    def __init__(self, plain: tuple[str, ...], patterns: tuple[values.Glob, ...]) -> None:
        self._plain = plain
        self._patterns = patterns

    def __call__(self, view: EventView) -> bool:
        if self._plain:
            lowered = view.lower_text
            if any(needle in lowered for needle in self._plain):
                return True
        return any(pattern(view.text) for pattern in self._patterns)
