"""Value matchers for Sigma detection items, built to give pySigma 2.1.2's answers.

A field value is read the way pySigma's compiler reads it: ``str(value)``, with a missing field
read as ``''``. Wildcards and ``|re`` follow RE2, pySigma's default regex engine, without
depending on it: wildcard values are matched segment by segment (linear time, no backtracking)
and ``|re`` patterns are limited to Sigma's regex subset, then rewritten where Python's ``re``
reads them differently. Values on which the engines could still disagree raise ValueError, so a
rule that loads means the same thing in both. docs/engine.md cites the pySigma source for each.
"""

from __future__ import annotations

import itertools
import operator
import re
import string
import warnings
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Final

from mandante.catalog import compile_guarded


class Wildcard(Enum):
    MANY = "*"
    ONE = "?"


Part = str | Wildcard
Matcher = Callable[[object], bool]


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"


MISSING: Final = _Missing()

# Python's IGNORECASE treats U+0130 and U+0131 as case variants of "i"; RE2 does not. These are
# the only single-character differences (checked over every code point, docs/engine.md). Rule
# text may contain neither them nor NUL (as a character or as the regex escape \x00), so event
# text can have them replaced by NUL before a case-insensitive regex runs: then only "." and
# negated classes match them, exactly as in RE2.
_TURKISH_I = "\u0130\u0131"
_TURKISH_I_TO_NUL = str.maketrans(dict.fromkeys(_TURKISH_I, "\x00"))

_WINDASH = re.compile(r"\B[-/]\b")
_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")
MAX_WINDASH = 3
MAX_REPEAT = 1000
_BRACES = re.compile(r"\{([0-9]{1,4})(?:(,)([0-9]{0,4}))?\}")
_LITERAL_ESCAPES = {"n": "\n", "r": "\r", "t": "\t"}
_COMPARE = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}


def as_text(value: object) -> str:
    """The text pySigma compares a rule string with: ``str(value)``, ``''`` when missing."""
    if value is MISSING:
        return ""
    return value if type(value) is str else str(value)


def _re2_fold_safe(text: str) -> str:
    if text.isascii() or not any(char in text for char in _TURKISH_I):
        return text
    return text.translate(_TURKISH_I_TO_NUL)


# --- Sigma strings -------------------------------------------------------------------------


def parse_pattern(value: str) -> tuple[Part, ...]:
    """Literal text and wildcards of a Sigma string, with the spec's backslash escapes applied.

    ``\\*``, ``\\?`` and ``\\\\`` are literal; a backslash before anything else stays a backslash.
    """
    parts: list[Part] = []
    literal: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            if char not in "*?\\":
                literal.append("\\")
            literal.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char in "*?":
            if literal:
                parts.append("".join(literal))
                literal = []
            parts.append(Wildcard(char))
        else:
            literal.append(char)
    if escaped:
        literal.append("\\")
    if literal:
        parts.append("".join(literal))
    return tuple(parts)


def with_position(parts: tuple[Part, ...], position: str | None) -> tuple[Part, ...]:
    """Apply ``contains``/``startswith``/``endswith`` by adding ``*`` where it is missing."""
    if position in ("contains", "endswith") and (not parts or parts[0] is not Wildcard.MANY):
        parts = (Wildcard.MANY, *parts)
    if position in ("contains", "startswith") and (not parts or parts[-1] is not Wildcard.MANY):
        parts = (*parts, Wildcard.MANY)
    return parts


def expand_windash(parts: tuple[Part, ...]) -> list[tuple[Part, ...]]:
    """Every variant with each option dash (``-x``, ``/x``) replaced by one of the five dashes."""
    template: list[Part | None] = []  # None marks a dash slot
    for part in parts:
        if isinstance(part, Wildcard):
            template.append(part)
            continue
        position = 0
        for match in _WINDASH.finditer(part):
            if match.start() > position:
                template.append(part[position : match.start()])
            template.append(None)
            position = match.end()
        if position < len(part):
            template.append(part[position:])
    slots = template.count(None)
    if slots > MAX_WINDASH:
        raise ValueError(f"windash expands at most {MAX_WINDASH} dashes in one value")
    variants = []
    for dashes in itertools.product(_DASHES, repeat=slots):
        fill = iter(dashes)
        variants.append(_merge(next(fill) if part is None else part for part in template))
    return variants


def _merge(parts: Iterable[Part]) -> tuple[Part, ...]:
    merged: list[Part] = []
    for part in parts:
        if isinstance(part, str) and merged and isinstance(merged[-1], str):
            merged[-1] += part
        else:
            merged.append(part)
    return tuple(merged)


def literal_text(parts: tuple[Part, ...]) -> str:
    """Concatenated literal parts (the whole value when it has no wildcards)."""
    return "".join(part for part in parts if isinstance(part, str))


# --- String matchers -----------------------------------------------------------------------


def string_matcher(parts: tuple[Part, ...], *, cased: bool) -> Matcher:
    """Matcher for one (expanded) string value: exact text, or a wildcard pattern."""
    if any(isinstance(part, Wildcard) for part in parts):
        return Glob(parts, cased=cased)
    text = literal_text(parts)
    if "*" in text or "?" in text:
        # pySigma 2.1.2 compares a wildcard-free value with its re-escaped form (str(SigmaString)
        # turns "*" into "\*"), so it would look for a backslash the event does not contain.
        raise ValueError("an escaped * or ? needs a wildcard or |contains in the same value")
    return Equals(text, cased=cased)


class Equals:
    """Whole-value comparison; case-insensitive through ``str.lower()``, as pySigma does."""

    __slots__ = ("_cased", "_text")

    def __init__(self, text: str, *, cased: bool) -> None:
        _check_rule_text(text, folded=False)
        self._cased = cased
        self._text = text if cased else text.lower()

    def __call__(self, value: object) -> bool:
        text = as_text(value)
        return (text if self._cased else text.lower()) == self._text


@dataclass(frozen=True, slots=True)
class _Segment:
    """Literal text and ``?`` between two ``*``; matches exactly ``length`` characters."""

    regex: re.Pattern[str]
    length: int
    # For str methods: the exact text, or lower-case ASCII text when case-insensitive. Empty
    # when only the regex can match it ("?" inside, or non-ASCII text matched without case).
    literal: str


class Glob:
    """Wildcard value with RE2 semantics: ``*`` and ``?`` never match a line break, and a
    value without a trailing ``*`` must end at the end of the text (RE2's ``$``), not before
    a final newline.

    Each run of literal text and ``?`` is found leftmost and in order, which decides a pattern
    of ``*``-separated pieces exactly, in time linear in the text for each piece.
    """

    __slots__ = ("_affix", "_cased", "_end", "_segments", "_start", "_str_ok")

    def __init__(self, parts: Sequence[Part], *, cased: bool) -> None:
        for part in parts:
            if isinstance(part, str):
                _check_rule_text(part, folded=not cased)
                if "\n" in part:
                    raise ValueError("a line break inside a wildcard value never matches")
        self._cased = cased
        self._start = parts[0] is not Wildcard.MANY
        self._end = parts[-1] is not Wildcard.MANY
        segments: list[_Segment] = []
        pieces: list[Part] = []
        for part in (*parts, Wildcard.MANY):
            if part is not Wildcard.MANY:
                pieces.append(part)
            elif pieces:
                segments.append(_segment(pieces, cased=cased))
                pieces = []
        self._segments = tuple(segments)
        self._str_ok = all(segment.literal for segment in segments)
        # contains/startswith/endswith of plain text, the common case: one str method call.
        self._affix: str | None = None
        if len(segments) == 1 and self._str_ok and not (self._start and self._end):
            self._affix = "prefix" if self._start else "suffix" if self._end else "contains"

    def __call__(self, value: object) -> bool:
        text = as_text(value)
        if self._cased:
            probe, use_str = text, self._str_ok
        elif self._str_ok and text.isascii():
            probe, use_str = text.lower(), True
        else:
            probe, use_str = _re2_fold_safe(text), False
        if use_str and self._affix is not None:
            literal = self._segments[0].literal
            if self._affix == "contains":
                return literal in probe
            if self._affix == "prefix":
                return probe.startswith(literal)
            return probe.endswith(literal)
        return self._match(probe, use_str=use_str)

    def _match(self, text: str, *, use_str: bool) -> bool:
        if not self._segments:
            return True
        if len(self._segments) == 1 or "\n" not in text:
            return self._match_line(text, use_str)
        # Pieces cannot match a line break and neither can the "*" between them, so a match of
        # two or more pieces lies within one line: the first line when the start is anchored,
        # the last when the end is, any line otherwise.
        if self._start and self._end:
            return False
        if self._start:
            return self._match_line(text[: text.index("\n")], use_str)
        if self._end:
            return self._match_line(text[text.rindex("\n") + 1 :], use_str)
        return any(self._match_line(line, use_str) for line in text.split("\n"))

    def _match_line(self, line: str, use_str: bool) -> bool:
        segments = self._segments
        first, last, position = 0, len(segments), 0
        if self._start:
            if self._end and last == 1:
                return _full(segments[0], line, use_str)
            position = _match_start(segments[0], line, use_str)
            if position < 0:
                return False
            first = 1
        if self._end:
            last -= 1
        for segment in segments[first:last]:
            position = _find(segment, line, position, use_str)
            if position < 0:
                return False
        return not self._end or _match_end(segments[-1], line, position, use_str)


def _segment(pieces: Sequence[Part], *, cased: bool) -> _Segment:
    pattern = "".join("." if piece is Wildcard.ONE else re.escape(piece) for piece in pieces)
    regex = re.compile(pattern, 0 if cased else re.IGNORECASE)
    length = sum(1 if piece is Wildcard.ONE else len(piece) for piece in pieces)
    literal = ""
    if Wildcard.ONE not in pieces:
        text = "".join(piece for piece in pieces if isinstance(piece, str))
        if cased:
            literal = text
        elif text.isascii():
            literal = text.lower()
    return _Segment(regex=regex, length=length, literal=literal)


def _find(segment: _Segment, line: str, position: int, use_str: bool) -> int:
    if use_str:
        index = line.find(segment.literal, position)
        return -1 if index < 0 else index + segment.length
    match = segment.regex.search(line, position)
    return -1 if match is None else match.end()


def _match_start(segment: _Segment, line: str, use_str: bool) -> int:
    if use_str:
        return segment.length if line.startswith(segment.literal) else -1
    match = segment.regex.match(line)
    return -1 if match is None else match.end()


def _match_end(segment: _Segment, line: str, position: int, use_str: bool) -> bool:
    start = len(line) - segment.length
    if start < position:
        return False
    if use_str:
        return line.endswith(segment.literal)
    return segment.regex.fullmatch(line, start) is not None


def _full(segment: _Segment, line: str, use_str: bool) -> bool:
    if use_str:
        return line == segment.literal
    return segment.regex.fullmatch(line) is not None


def _check_rule_text(text: str, *, folded: bool) -> None:
    """Refuse NUL, and U+0130/U+0131 in text compared through regex case folding."""
    if "\x00" in text:
        raise ValueError("NUL characters are not supported in rule values")
    if folded and any(char in text for char in _TURKISH_I):
        raise ValueError(
            "U+0130/U+0131 in a case-insensitive value: Python and RE2 fold them differently;"
            " use |cased"
        )


# --- Regular expressions -------------------------------------------------------------------


class Regex:
    """``|re`` value: RE2 meaning, evaluated with Python ``re`` after :func:`translate_regex`."""

    __slots__ = ("_fold", "_regex")

    def __init__(self, pattern: str, *, flags: frozenset[str]) -> None:
        translated = translate_regex(pattern, ignorecase="i" in flags, multiline="m" in flags)
        compile_guarded(translated)  # backtracking guard shared with the catalog
        python_flags = 0
        for flag, value in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)):
            if flag in flags:
                python_flags |= value
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            try:
                self._regex = re.compile(translated, python_flags)
            except (re.error, Warning) as exc:
                raise ValueError(f"invalid regex: {exc}") from exc
        self._fold = "i" in flags

    def __call__(self, value: object) -> bool:
        text = as_text(value)
        if self._fold:
            text = _re2_fold_safe(text)
        return self._regex.search(text) is not None


def translate_regex(pattern: str, *, ignorecase: bool, multiline: bool) -> str:
    """Python ``re`` source with the RE2 meaning of a pattern in Sigma's regex subset.

    The subset is the spec's ``. ^ $ * + ? {n,m} [..] [^..] | ()`` plus ``(?:``, lazy
    quantifiers and escaped punctuation, ``\\n``, ``\\r``, ``\\t`` and ``\\xHH``. Two rules
    keep Python's backtracking from exploding (docs/engine.md): at most one repetition may be
    unbounded, and a group that contains ``|`` (directly or in a nested group) may not be
    repeated more than once, because ``(a|a)+`` or ``(?:%[0-9a-f]{2}|[a-z%])+`` backtracks
    exponentially. Without ``m``, ``$`` becomes ``\\Z``: RE2's ``$`` does not match before a
    final newline.
    """
    out: list[str] = []
    unbounded = 0
    # One flag per open group (the pattern itself first): does it contain an alternation?
    alternations = [False]
    repeated_alternation = False  # the atom just closed is a group with an alternation
    index, end = 0, len(pattern)
    while index < end:
        char = pattern[index]
        closed_alternation, repeated_alternation = repeated_alternation, False
        if char == "\\":
            text, _, index = _escape(pattern, index)
            out.append(text)
        elif char == "[":
            text, index = _char_class(pattern, index, ignorecase=ignorecase)
            out.append(text)
        elif char == "(":
            if pattern.startswith("(?", index) and not pattern.startswith("(?:", index):
                raise ValueError("only ( and (?: groups are supported")
            group = "(?:" if pattern.startswith("(?:", index) else "("
            alternations.append(False)
            out.append(group)
            index += len(group)
        elif char == ")":
            if len(alternations) > 1:
                inner = alternations.pop()
                alternations[-1] = alternations[-1] or inner
                repeated_alternation = inner
            out.append(char)
            index += 1
        elif char == "|":
            alternations[-1] = True
            out.append(char)
            index += 1
        elif char in "*+?":
            unbounded += char != "?"
            if char != "?":
                _refuse_repeated_alternation(closed_alternation)
            out.append(char)
            index = _quantifier_suffix(pattern, index + 1, out)
        elif char == "{":
            braces = _BRACES.match(pattern, index)
            if braces is None:
                raise ValueError("'{' must start {n}, {n,} or {n,m}; write \\{ for the character")
            low, comma, high = braces.groups()
            if int(low) > MAX_REPEAT or (high and int(high) > MAX_REPEAT):
                raise ValueError(f"repetition counts above {MAX_REPEAT} are not supported")
            unbounded += bool(comma) and not high
            most = int(high) if high else (None if comma else int(low))
            if most is None or most > 1:
                _refuse_repeated_alternation(closed_alternation)
            out.append(braces.group())
            index = _quantifier_suffix(pattern, braces.end(), out)
        elif char == "$":
            out.append("$" if multiline else r"\Z")
            index += 1
        elif char in "]}":
            raise ValueError(f"unescaped {char!r}; write \\{char}")
        else:
            _check_rule_text(char, folded=ignorecase)
            out.append(char)
            index += 1
    if unbounded > 1:
        raise ValueError("at most one unbounded repetition (*, +, {n,}); bound the others")
    return "".join(out)


def _refuse_repeated_alternation(alternation: bool) -> None:
    if alternation:
        raise ValueError(
            "alternation inside a repeated group can backtrack exponentially; use a character"
            " class, or list the alternatives as separate |re values"
        )


def _quantifier_suffix(pattern: str, index: int, out: list[str]) -> int:
    if pattern.startswith("+", index):
        raise ValueError("possessive quantifiers are not supported")
    if pattern.startswith("?", index):
        out.append("?")
        return index + 1
    return index


def _escape(pattern: str, index: int) -> tuple[str, str, int]:
    """(source text, character it stands for, next index) of the escape at ``index``."""
    escaped = pattern[index + 1 : index + 2]
    if not escaped:
        raise ValueError("the pattern ends with a lone backslash")
    if escaped in string.punctuation:
        return "\\" + escaped, escaped, index + 2
    if escaped in _LITERAL_ESCAPES:
        return "\\" + escaped, _LITERAL_ESCAPES[escaped], index + 2
    digits = pattern[index + 2 : index + 4]
    if escaped == "x" and len(digits) == 2 and all(c in string.hexdigits for c in digits):
        if int(digits, 16) == 0:
            raise ValueError("\\x00 is not supported in rule values")
        return pattern[index : index + 4], chr(int(digits, 16)), index + 4
    raise ValueError(
        f"unsupported escape \\{escaped}: Sigma's regex subset has no class shorthands;"
        " write [0-9] or [a-zA-Z0-9_]"
    )


def _char_class(pattern: str, index: int, *, ignorecase: bool) -> tuple[str, int]:
    out = ["["]
    position = index + 1
    if pattern.startswith("^", position):
        out.append("^")
        position += 1
    members = 0
    while True:
        if position >= len(pattern):
            raise ValueError("unterminated character class")
        char = pattern[position]
        if char == "]":
            if not members:
                raise ValueError("empty character class; write \\] for a literal ]")
            out.append("]")
            return "".join(out), position + 1
        if pattern.startswith(("&&", "||", "--", "~~"), position):
            raise ValueError("character class set operations are not supported")
        low_text, low, position = _class_char(pattern, position, ignorecase=ignorecase)
        if pattern.startswith("-", position) and not pattern.startswith("-]", position):
            high_text, high, position = _class_char(pattern, position + 1, ignorecase=ignorecase)
            if ord(high) < ord(low):
                raise ValueError(f"reversed range {low_text}-{high_text}")
            if ignorecase and ord(low) <= 0x131 and ord(high) >= 0x130:
                raise ValueError("a case-insensitive range may not span U+0130/U+0131")
            out.append(f"{low_text}-{high_text}")
        else:
            out.append(low_text)
        members += 1


def _class_char(pattern: str, index: int, *, ignorecase: bool) -> tuple[str, str, int]:
    if index >= len(pattern):
        raise ValueError("unterminated character class")
    char = pattern[index]
    if char == "\\":
        return _escape(pattern, index)
    if char in "[]":
        raise ValueError(f"{char!r} inside a character class; write \\{char}")
    _check_rule_text(char, folded=ignorecase)
    return char, char, index + 1


# --- Non-string values ---------------------------------------------------------------------


class NumberEquals:
    """``field: 42``: Python ``==`` on the raw value, so ``"42"`` does not match but ``True``
    matches ``1`` (pySigma compiles it to ``data.get(field) == 42``)."""

    __slots__ = ("_number",)

    def __init__(self, number: int | float) -> None:
        self._number = number

    def __call__(self, value: object) -> bool:
        return value == self._number


class Compare:
    """``gt``/``gte``/``lt``/``lte``: a missing field counts as 0, as in pySigma; a value that is
    not a number never matches (pySigma raises TypeError there)."""

    __slots__ = ("_number", "_op")

    def __init__(self, op: str, number: int | float) -> None:
        self._op = _COMPARE[op]
        self._number = number

    def __call__(self, value: object) -> bool:
        if value is MISSING:
            value = 0
        return isinstance(value, int | float) and bool(self._op(value, self._number))


class IsBool:
    """``field: true``: identity with the JSON boolean, never a string or a number."""

    __slots__ = ("_value",)

    def __init__(self, value: bool) -> None:
        self._value = value

    def __call__(self, value: object) -> bool:
        return value is self._value


class IsNull:
    """``field: null``: the field is missing or holds null."""

    __slots__ = ()

    def __call__(self, value: object) -> bool:
        return value is MISSING or value is None


class Exists:
    """``field|exists``: the key is present, whatever its value (null included)."""

    __slots__ = ("_wanted",)

    def __init__(self, wanted: bool) -> None:
        self._wanted = wanted

    def __call__(self, value: object) -> bool:
        return (value is not MISSING) is self._wanted
