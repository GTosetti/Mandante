"""Detection data from ``catalog/*.toml``, merged into one frozen and validated Catalog.

Every regex in the catalog (each value of a table named ``patterns`` and each value of a key
ending in ``_regex``) must compile and pass ``compile_guarded``. Patterns take inline flags
such as ``(?i)``; they are compiled with no other flags.

The guard is a conservative heuristic against regexes whose backtracking can explode on hostile
input. It rejects:

- backreferences (``\\1``..``\\9``, ``(?P=name)``) and conditionals ``(?(1)..)``;
- lookahead and lookbehind (``(?=``, ``(?!``, ``(?<=``, ``(?<!``);
- nested variable repetition: a group repeated more than once that contains a variable-length
  repetition, whatever the bounds (``(a+)+``, ``(?:a?)*``, ``(\\d+){3}``,
  ``(?:[a-z]{1,9}\\.){1,4}``). Bounded nesting is still combinatorial when the inner pieces can
  overlap, and the guard does not try to prove that they cannot;
- verbose mode ``(?x)``, whose comments would hide structure from the scanner.

It does not detect overlapping alternatives in a repeated group (``(?:a|ab)+``), which can
backtrack exponentially, nor adjacent overlapping repetitions (``\\d+\\d+``) or an unbounded
run before a required suffix (``\\s+x``), which are polynomial. No catalog pattern repeats an
alternation; ``tests/test_redos.py`` times every catalog pattern on hostile input to keep it
so. (The Sigma engine's ``|re`` subset refuses repeated alternations outright, see
``engine.values.translate_regex``.) Keep quantifier bounds small. (Octal escapes such as
``\\123`` are rejected as backreferences; write ``\\x53`` instead.)
"""

from __future__ import annotations

import functools
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from importlib import resources
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any

CATALOG_PACKAGE = "mandante"
CATALOG_DIR = "catalog"

_REJECTED_GROUPS = (
    ("(?=", "lookahead"),
    ("(?!", "negative lookahead"),
    ("(?<=", "lookbehind"),
    ("(?<!", "negative lookbehind"),
    ("(?P=", "backreference"),
    ("(?(", "conditional group"),
)
_INLINE_FLAGS = re.compile(r"\(\?([aiLmsux-]*)([:)])")
_NAMED_GROUP = re.compile(r"\(\?P<\w+>")
_BRACE_QUANTIFIER = re.compile(r"\{(\d*)(,?)(\d*)\}")


class CatalogError(ValueError):
    """Malformed catalog data, raised at load time so bad data never reaches detection."""


@dataclass(frozen=True)
class Catalog:
    """Merged read-only catalog data, plus the compiled form of every ``patterns`` table."""

    data: Mapping[str, Any]
    compiled: Mapping[str, Mapping[str, re.Pattern[str]]] = field(repr=False)

    def section(self, name: str) -> Mapping[str, Any]:
        """Table at dotted path ``name``; KeyError when absent, so a typo fails loudly."""
        node: Any = self.data
        for part in name.split("."):
            if not isinstance(node, Mapping) or part not in node:
                raise KeyError(name)
            node = node[part]
        if not isinstance(node, Mapping):
            raise KeyError(name)
        return node

    def get(self, section: str, key: str, default: Any = None) -> Any:
        """Value of ``key`` in ``section``, or ``default`` when either is absent."""
        try:
            return self.section(section).get(key, default)
        except KeyError:
            return default

    def patterns(self, section: str) -> Mapping[str, re.Pattern[str]]:
        """Compiled named regexes of ``<section>.patterns``, e.g. ``patterns("secrets")``."""
        try:
            return self.compiled[section]
        except KeyError:
            raise KeyError(f"{section}.patterns") from None


@functools.cache
def load() -> Catalog:
    """The packaged catalog, parsed and validated once per process."""
    return load_dir(resources.files(CATALOG_PACKAGE).joinpath(CATALOG_DIR))


def load_dir(directory: Traversable) -> Catalog:
    """Catalog from every ``*.toml`` file in ``directory``, merged in file-name order."""
    files = sorted(
        (
            entry
            for entry in directory.iterdir()
            if entry.is_file() and entry.name.endswith(".toml")
        ),
        key=lambda entry: entry.name,
    )
    return build((entry.name, entry.read_text(encoding="utf-8")) for entry in files)


def build(documents: Iterable[tuple[str, str]]) -> Catalog:
    """Catalog from ``(file name, TOML text)`` pairs.

    Tables merge across files; a key defined in two files, or defined as both a value and a
    table, is a CatalogError naming both files.
    """
    merged: dict[str, Any] = {}
    origins: dict[str, str] = {}
    for name, text in documents:
        try:
            document = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise CatalogError(f"{name}: {exc}") from exc
        _merge(merged, document, source=name, origins=origins, prefix="")
    compiled: dict[str, Mapping[str, re.Pattern[str]]] = {}
    _validate(merged, prefix="", compiled=compiled)
    return Catalog(data=_freeze(merged), compiled=MappingProxyType(compiled))


def compile_guarded(pattern: str) -> re.Pattern[str]:
    """Compile ``pattern`` after the guard described in the module docstring.

    Raises ValueError for invalid syntax or a rejected construct.
    """
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    capturing = _scan(pattern)
    if capturing != compiled.groups:
        # The scanner misread the structure; refuse rather than vouch for what it did not see.
        raise ValueError("regex structure not understood by the guard")
    return compiled


def _scan(pattern: str) -> int:
    """Walk the pattern once, raising on rejected constructs; returns the capturing groups."""
    # One entry per open group: does it contain a variable-length repetition?
    open_groups = [False]
    # The atom a following quantifier applies to: None (nothing), False (no variable
    # repetition inside) or True (a group that contains one).
    atom: bool | None = None
    capturing = 0
    i, end = 0, len(pattern)
    while i < end:
        char = pattern[i]
        if char == "\\":
            escaped = pattern[i + 1 : i + 2]
            if escaped and escaped in "123456789":
                raise ValueError("backreference")
            atom, i = False, i + 2
        elif char == "[":
            atom, i = False, _skip_class(pattern, i)
        elif char == "(":
            i, opened, captures = _open_group(pattern, i)
            if opened:
                capturing += captures
                open_groups.append(False)
            atom = None
        elif char == ")":
            inner = open_groups.pop()
            open_groups[-1] = open_groups[-1] or inner
            atom, i = inner, i + 1
        elif char == "|":
            atom, i = None, i + 1
        elif (quantifier := _quantifier(pattern, i)) is not None:
            low, high, i = quantifier
            if atom and (high is None or high > 1):
                raise ValueError("nested variable repetition")
            if low != high:
                open_groups[-1] = True
            atom = None
        else:
            atom, i = False, i + 1
    return capturing


def _open_group(pattern: str, i: int) -> tuple[int, bool, int]:
    """Parse a group opener at ``i``: (next index, opens a group?, capturing count 0/1)."""
    if pattern.startswith("(?#", i):
        return pattern.index(")", i) + 1, False, 0
    for prefix, reason in _REJECTED_GROUPS:
        if pattern.startswith(prefix, i):
            raise ValueError(reason)
    if flags := _INLINE_FLAGS.match(pattern, i):
        if "x" in flags.group(1):
            raise ValueError("verbose mode")
        return flags.end(), flags.group(2) == ":", 0
    if named := _NAMED_GROUP.match(pattern, i):
        return named.end(), True, 1
    if pattern.startswith(("(?:", "(?>"), i):
        return i + 3, True, 0
    if pattern.startswith("(?", i):
        raise ValueError("unsupported group syntax")
    return i + 1, True, 1


def _skip_class(pattern: str, i: int) -> int:
    """Index just past the character class opening at ``i`` (``]`` first is a literal)."""
    j = i + 1
    if pattern.startswith("^", j):
        j += 1
    if pattern.startswith("]", j):
        j += 1
    while pattern[j] != "]":
        j += 2 if pattern[j] == "\\" else 1
    return j + 1


def _quantifier(pattern: str, i: int) -> tuple[int, int | None, int] | None:
    """(min, max or None for unbounded, next index) of a quantifier at ``i``, else None."""
    char = pattern[i]
    if char in "*+?":
        low, high, j = (1 if char == "+" else 0), (1 if char == "?" else None), i + 1
    else:
        brace = _BRACE_QUANTIFIER.match(pattern, i)
        if brace is None or not (brace.group(1) or brace.group(2)):
            return None  # Python reads "{" without a valid count as a literal.
        low = int(brace.group(1) or 0)
        if brace.group(2):
            high = int(brace.group(3)) if brace.group(3) else None
        else:
            high = low
        j = brace.end()
    if pattern.startswith(("?", "+"), j):  # lazy or possessive form
        j += 1
    return low, high, j


def _merge(
    into: dict[str, Any],
    document: Mapping[str, Any],
    *,
    source: str,
    origins: dict[str, str],
    prefix: str,
) -> None:
    for key, value in document.items():
        path = f"{prefix}{key}"
        if key not in into:
            origins[path] = source
            if not isinstance(value, dict):
                into[key] = value
                continue
            into[key] = {}
        elif not (isinstance(into[key], dict) and isinstance(value, dict)):
            raise CatalogError(f"{source}: {path!r} is already defined in {origins[path]}")
        _merge(into[key], value, source=source, origins=origins, prefix=f"{path}.")


def _validate(
    node: Mapping[str, Any], *, prefix: str, compiled: dict[str, Mapping[str, re.Pattern[str]]]
) -> None:
    for key, value in node.items():
        path = f"{prefix}{key}"
        if key == "patterns":
            if not isinstance(value, dict):
                raise CatalogError(f"{path}: must be a table of name = regex")
            compiled[prefix[:-1]] = MappingProxyType(
                {name: _checked(regex, f"{path}.{name}") for name, regex in value.items()}
            )
        elif key.endswith("_regex"):
            regexes = value if isinstance(value, list) else [value]
            for index, regex in enumerate(regexes):
                _checked(regex, f"{path}[{index}]" if isinstance(value, list) else path)
        elif isinstance(value, dict):
            _validate(value, prefix=f"{path}.", compiled=compiled)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    # Validated, but not addressable through Catalog.patterns().
                    _validate(item, prefix=f"{path}[].", compiled={})


def _checked(regex: object, where: str) -> re.Pattern[str]:
    if not isinstance(regex, str):
        raise CatalogError(f"{where}: a regex must be a string, got {type(regex).__name__}")
    try:
        compiled = compile_guarded(regex)
    except ValueError as exc:
        raise CatalogError(f"{where}: {exc}: {regex!r}") from exc
    if compiled.fullmatch(""):
        raise CatalogError(f"{where}: matches the empty string, so it would match anything")
    return compiled


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value
