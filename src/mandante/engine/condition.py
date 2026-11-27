"""Sigma ``condition`` expressions: parsed once into a tree, then into a predicate.

Precedence from loosest to tightest is ``or`` < ``and`` < ``not`` < ``1 of``/``all of`` < ``( )``,
as in the spec and in pySigma's grammar. Operators are lower-case only, like pySigma's keywords;
``any of`` and the pipe aggregation syntax are rejected.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TypeVar

T = TypeVar("T")
Predicate = Callable[[T], bool]

MAX_DEPTH = 64
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]+")
RESERVED = frozenset({"and", "or", "not", "of", "1", "all", "any", "them"})
# Only pyparsing's default whitespace (space, tab, CR, LF) separates tokens, as in pySigma; any
# other character, Unicode spaces included, is reported instead of skipped.
_TOKEN = re.compile(r"[ \t\r\n]*(?:(\()|(\))|([A-Za-z0-9_*-]+)|([^ \t\r\n]))")


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class Not:
    operand: Node


@dataclass(frozen=True)
class And:
    operands: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    operands: tuple[Node, ...]


Node = Ref | Not | And | Or


def parse(text: str, identifiers: Sequence[str]) -> Node:
    """Tree of ``text``, with ``1 of x*``/``all of them`` expanded over ``identifiers``.

    Raises ValueError for syntax errors, unknown identifiers and selectors that match nothing.
    """
    return _Parser(_tokens(text), identifiers).parse()


def compile_node(node: Node, predicates: Mapping[str, Predicate[T]]) -> Predicate[T]:
    """Predicate for ``node`` over the detection predicates, short-circuiting like Python."""
    if isinstance(node, Ref):
        return predicates[node.name]
    if isinstance(node, Not):
        inner = compile_node(node.operand, predicates)
        return lambda item: not inner(item)
    parts = tuple(compile_node(operand, predicates) for operand in node.operands)
    if len(parts) == 2:  # the common "selection and not filter" shape, without a generator
        first, second = parts
        if isinstance(node, And):
            return lambda item: first(item) and second(item)
        return lambda item: first(item) or second(item)
    if isinstance(node, And):
        return lambda item: all(part(item) for part in parts)
    return lambda item: any(part(item) for part in parts)


def referenced(node: Node) -> set[str]:
    """Detection identifiers ``node`` uses."""
    if isinstance(node, Ref):
        return {node.name}
    if isinstance(node, Not):
        return referenced(node.operand)
    return set().union(*(referenced(operand) for operand in node.operands))


def _tokens(text: str) -> list[str]:
    tokens: list[str] = []
    for match in _TOKEN.finditer(text):
        opening, closing, word, other = match.groups()
        if other is not None:
            raise ValueError(f"unexpected character {other!r} in condition")
        tokens.append(opening or closing or word)
    if not tokens:
        raise ValueError("empty condition")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], identifiers: Sequence[str]) -> None:
        self._tokens = tokens
        self._position = 0
        self._identifiers = tuple(identifiers)
        self._depth = 0

    def parse(self) -> Node:
        node = self._or()
        if self._position < len(self._tokens):
            raise ValueError(f"unexpected {self._tokens[self._position]!r} in condition")
        return node

    def _peek(self) -> str | None:
        return self._tokens[self._position] if self._position < len(self._tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise ValueError("condition ends unexpectedly")
        self._position += 1
        return token

    def _or(self) -> Node:
        operands = [self._and()]
        while self._peek() == "or":
            self._take()
            operands.append(self._and())
        return operands[0] if len(operands) == 1 else Or(tuple(operands))

    def _and(self) -> Node:
        operands = [self._not()]
        while self._peek() == "and":
            self._take()
            operands.append(self._not())
        return operands[0] if len(operands) == 1 else And(tuple(operands))

    def _not(self) -> Node:
        if self._peek() == "not":
            self._take()
            return Not(self._nested(self._not))
        return self._atom()

    def _atom(self) -> Node:
        word = self._take()
        if word == "(":
            node = self._nested(self._or)
            if self._peek() != ")":
                raise ValueError("expected ')' in condition")
            self._take()
            return node
        if word in ("1", "all", "any") and self._peek() == "of":
            if word == "any":
                raise ValueError("'any of' is not in the Sigma specification; write '1 of'")
            self._take()
            return self._selector(word, self._take())
        if word in RESERVED or word == ")" or not IDENTIFIER.fullmatch(word):
            raise ValueError(f"unexpected {word!r} in condition")
        if word not in self._identifiers:
            raise ValueError(f"condition references undefined detection {word!r}")
        return Ref(word)

    def _nested(self, parse: Callable[[], Node]) -> Node:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise ValueError(f"condition nests deeper than {MAX_DEPTH} levels")
        try:
            return parse()
        finally:
            self._depth -= 1

    def _selector(self, quantifier: str, pattern: str) -> Node:
        if pattern == "them":
            names = [name for name in self._identifiers if not name.startswith("_")]
        elif pattern in RESERVED or pattern in ("(", ")"):
            raise ValueError(f"expected a detection pattern after '{quantifier} of'")
        else:
            # pySigma: "*" matches any run of identifier characters, and an "_" prefix is only
            # matched by a pattern that itself starts with "_".
            regex = re.compile(".*".join(re.escape(piece) for piece in pattern.split("*")))
            names = [
                name
                for name in self._identifiers
                if regex.fullmatch(name) and (pattern.startswith("_") or not name.startswith("_"))
            ]
        if not names:
            raise ValueError(f"'{quantifier} of {pattern}' matches no detection")
        refs = tuple(Ref(name) for name in names)
        if len(refs) == 1:
            return refs[0]
        return Or(refs) if quantifier == "1" else And(refs)
