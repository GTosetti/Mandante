from __future__ import annotations

import itertools
import re
from collections.abc import Callable

import pytest

from mandante.engine import condition
from mandante.engine.condition import And, Not, Or, Ref

NAMES = ("a", "b", "c", "d", "sel_one", "sel_two", "other", "_filter")


def parse(text: str) -> condition.Node:
    return condition.parse(text, NAMES)


@pytest.mark.parametrize(
    ("text", "tree"),
    [
        ("a", Ref("a")),
        ("a or b and not c", Or((Ref("a"), And((Ref("b"), Not(Ref("c"))))))),
        ("not a and b", And((Not(Ref("a")), Ref("b")))),
        ("not (a and b)", Not(And((Ref("a"), Ref("b"))))),
        ("(a or b) and c", And((Or((Ref("a"), Ref("b"))), Ref("c")))),
        ("a and b and c", And((Ref("a"), Ref("b"), Ref("c")))),
        ("a or b or c and d", Or((Ref("a"), Ref("b"), And((Ref("c"), Ref("d")))))),
        ("not not a", Not(Not(Ref("a")))),
        ("not(a)", Not(Ref("a"))),
        ("1 of sel_*", Or((Ref("sel_one"), Ref("sel_two")))),
        ("all of sel_*", And((Ref("sel_one"), Ref("sel_two")))),
        ("not 1 of sel_* and a", And((Not(Or((Ref("sel_one"), Ref("sel_two")))), Ref("a")))),
        ("1 of oth*", Ref("other")),
        ("1 of _f*", Ref("_filter")),
        ("all of *e*", And((Ref("sel_one"), Ref("sel_two"), Ref("other")))),
    ],
)
def test_precedence_is_or_and_not_selector_parentheses(text: str, tree: condition.Node) -> None:
    assert parse(text) == tree


def test_them_covers_every_detection_without_an_underscore() -> None:
    tree = parse("1 of them")
    assert isinstance(tree, Or)
    assert {ref.name for ref in tree.operands if isinstance(ref, Ref)} == set(NAMES) - {"_filter"}
    assert condition.parse("all of them", ["only"]) == Ref("only")


def test_operator_lookalikes_are_identifiers() -> None:
    names = ["notes", "order", "andy"]
    assert condition.parse("notes and order or andy", names) == Or(
        (And((Ref("notes"), Ref("order"))), Ref("andy"))
    )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a AND b", "unexpected 'AND'"),
        ("any of sel_*", "'any of' is not in the Sigma specification"),
        ("a | count() > 5", "unexpected character '|'"),
        ("a and", "ends unexpectedly"),
        ("(a or b", "expected ')'"),
        ("a)", "unexpected ')'"),
        ("a b", "unexpected 'b'"),
        ("missing", "undefined detection 'missing'"),
        ("1 of none*", "matches no detection"),
        ("1 of", "ends unexpectedly"),
        ("1 of and", "expected a detection pattern"),
        ("sel_*", "unexpected 'sel_*'"),
        ("2 of sel_*", "undefined detection '2'"),
        ("", "empty condition"),
        ("   ", "empty condition"),
    ],
)
def test_malformed_conditions_are_rejected(text: str, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        parse(text)


# Whitespace pyparsing (and so pySigma) does not skip: a condition pasted from a web page with
# non-breaking spaces must fail to load in mandante as it does in pySigma and `sigma check`.
FOREIGN_WHITESPACE = ["\u00a0", "\u2003", "\u3000", "\u2028", "\u0085", "\v", "\f", "\x1c"]


@pytest.mark.parametrize("space", FOREIGN_WHITESPACE)
@pytest.mark.parametrize("template", ["a{s}and not b", "a and not b{s}", "{s}a and not b"])
def test_only_pyparsing_whitespace_separates_tokens(space: str, template: str) -> None:
    with pytest.raises(ValueError, match="unexpected character"):
        parse(template.format(s=space))


@pytest.mark.parametrize("space", [" ", "\t", "\r", "\n", "\r\n  "])
def test_ascii_whitespace_separates_tokens(space: str) -> None:
    assert parse(f"a{space}and{space}not b") == And((Ref("a"), Not(Ref("b"))))


def test_nesting_depth_is_bounded() -> None:
    deep = "(" * 65 + "a" + ")" * 65
    with pytest.raises(ValueError, match="deeper than 64"):
        parse(deep)
    assert parse("(" * 60 + "a" + ")" * 60) == Ref("a")
    with pytest.raises(ValueError, match="deeper than 64"):
        parse("not " * 65 + "a")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a or b and not c", lambda a, b, c: a or (b and not c)),
        ("(a or b) and not c", lambda a, b, c: (a or b) and not c),
        ("not a or not b and c", lambda a, b, c: (not a) or ((not b) and c)),
        ("a and b or c", lambda a, b, c: (a and b) or c),
        ("not (a or b or c)", lambda a, b, c: not (a or b or c)),
        ("a and b and c", lambda a, b, c: a and b and c),
    ],
)
def test_compiled_conditions_follow_boolean_logic(
    text: str, expected: Callable[[bool, bool, bool], bool]
) -> None:
    for a, b, c in itertools.product((False, True), repeat=3):
        truth = {"a": a, "b": b, "c": c}
        predicates = {name: _constant(value) for name, value in truth.items()}
        compiled = condition.compile_node(condition.parse(text, "abc"), predicates)
        assert compiled(None) is expected(a, b, c), (text, truth)


def _constant(value: bool) -> Callable[[object], bool]:
    return lambda item: value


def test_compiled_conditions_short_circuit() -> None:
    calls: list[str] = []

    def record(name: str, result: bool) -> Callable[[object], bool]:
        def predicate(item: object) -> bool:
            calls.append(name)
            return result

        return predicate

    predicates = {"a": record("a", False), "b": record("b", True), "c": record("c", True)}
    assert not condition.compile_node(condition.parse("a and b and c", "abc"), predicates)(None)
    assert calls == ["a"]


def test_referenced_lists_every_detection_used() -> None:
    assert condition.referenced(parse("a or not (b and 1 of sel_*)")) == {
        "a",
        "b",
        "sel_one",
        "sel_two",
    }
