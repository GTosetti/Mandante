from __future__ import annotations

import random
import re
import time

import pytest

from mandante.engine import values
from mandante.engine.values import MISSING, Wildcard

MANY, ONE = Wildcard.MANY, Wildcard.ONE


# --- Sigma strings -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "parts"),
    [
        ("plain", ("plain",)),
        ("a*b?c", ("a", MANY, "b", ONE, "c")),
        (r"a\*b\?c", ("a*b?c",)),
        (r"\\*", ("\\", MANY)),
        (r"\\\*", ("\\*",)),
        (r"\\\\", ("\\\\",)),
        (r"C:\Windows\System32", (r"C:\Windows\System32",)),
        ("tail\\", ("tail\\",)),
        ("", ()),
    ],
)
def test_parse_pattern_applies_the_spec_escapes(raw: str, parts: tuple) -> None:
    assert values.parse_pattern(raw) == parts


def test_position_modifiers_add_missing_wildcards_only() -> None:
    parts = values.parse_pattern("x")
    assert values.with_position(parts, "contains") == (MANY, "x", MANY)
    assert values.with_position(parts, "startswith") == ("x", MANY)
    assert values.with_position(parts, "endswith") == (MANY, "x")
    assert values.with_position(values.parse_pattern("*x*"), "contains") == (MANY, "x", MANY)
    assert values.with_position(parts, None) == parts


def test_windash_expands_option_dashes_into_five_variants() -> None:
    variants = values.expand_windash(values.parse_pattern(" -flag x-y"))
    assert len(variants) == 5  # the dash inside "x-y" follows a word character: not an option
    assert {variant[0][:2] for variant in variants} == {" -", " /", " \u2013", " \u2014", " \u2015"}
    assert len(values.expand_windash(values.parse_pattern(" -a -b"))) == 25
    assert values.expand_windash(values.parse_pattern("no dash")) == [("no dash",)]


def test_windash_refuses_more_than_three_dashes() -> None:
    with pytest.raises(ValueError, match="at most 3"):
        values.expand_windash(values.parse_pattern(" -a -b -c -d"))


# --- Field text ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "text"),
    [(MISSING, ""), (None, "None"), (42, "42"), (True, "True"), (["a", "b"], "['a', 'b']")],
)
def test_field_values_are_read_as_python_str(value: object, text: str) -> None:
    # pySigma's compiler compares rule strings with str(data.get(field, "")).
    assert values.as_text(value) == text


def test_equals_lowercases_both_sides_unless_cased() -> None:
    assert values.Equals("CURL", cased=False)("curl")
    assert not values.Equals("CURL", cased=True)("curl")
    assert values.Equals("", cased=False)(MISSING)
    assert values.Equals("none", cased=False)(None)
    assert not values.Equals("x", cased=False)(["x"])


def test_an_escaped_wildcard_needs_a_real_wildcard_beside_it() -> None:
    with pytest.raises(ValueError, match="escaped"):
        values.string_matcher(values.parse_pattern(r"a\*b"), cased=False)
    contains = values.string_matcher(
        values.with_position(values.parse_pattern(r"a\*b"), "contains"), cased=False
    )
    assert contains("xa*bx")
    assert not contains("xaab")


# --- Wildcards -----------------------------------------------------------------------------


def _glob(raw: str, *, cased: bool = False) -> values.Glob:
    return values.Glob(values.parse_pattern(raw), cased=cased)


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("ab*cd", "ab-cd", True),
        ("ab*cd", "ab\ncd", False),  # "*" never crosses a line break
        ("*cd", "abcd\n", False),  # RE2 "$" is the end of the text
        ("ab*", "ab\nzz", True),
        ("*cd", "zz\nxcd", True),
        ("a?c", "a\nc", False),
        ("a?c", "aXc", True),
        ("?", "", False),
        ("*", MISSING, True),
        ("*a*b*", "a\nb", False),
        ("*a*b*", "x\na b", True),
        ("a*b", "a\nab", False),
        ("*a*b", "a\nab", True),
        ("a*b*", "ab\nb", True),
        ("CURL *|*SH", "curl x | sh", True),
        ("p?thon*", "PYTHON3", True),
    ],
)
def test_glob_follows_re2_line_semantics(pattern: str, text: object, expected: bool) -> None:
    assert _glob(pattern)(text) is expected


def test_glob_case_folding_matches_re2() -> None:
    assert _glob("*k*")("\u212a")  # Kelvin sign folds to k in RE2
    assert _glob("*\u00e9cole*")("\u00c9COLE")
    assert not _glob("*pip*")("p\u0131p")  # dotless i is not i in RE2
    assert not _glob("*pip*")("P\u0130P")
    assert _glob("*pip*")("PIP")
    assert _glob("*\u0130*", cased=True)("P\u0130P")


def test_glob_refuses_text_the_engines_would_read_differently() -> None:
    with pytest.raises(ValueError, match="U\\+0130"):
        _glob("*\u0130*")
    with pytest.raises(ValueError, match="line break"):
        values.Glob(("a\nb", MANY), cased=False)
    with pytest.raises(ValueError, match="NUL"):
        values.Glob(("a\x00", MANY), cased=False)


def _pysigma_regex(parts: tuple, *, cased: bool) -> str:
    """The RE2 source pySigma 2.1.2 builds for a wildcard value (compiler.py)."""
    pattern = "".join(
        re.escape(part) if isinstance(part, str) else (".*" if part is MANY else ".")
        for part in parts
    )
    if parts[0] is not MANY:
        pattern = "^" + pattern
    if parts[-1] is not MANY:
        pattern += "$"
    return pattern if cased else "(?i)" + pattern


def test_glob_agrees_with_re2_on_random_cases() -> None:
    re2 = pytest.importorskip("re2")
    rng = random.Random(20261126)  # noqa: S311 - seeded test data, not secrets
    pattern_atoms = ["a", "b", "A", "k", "i", "\u00e9", "\u212a", "*", "?", r"\*", "-"]
    text_atoms = ["a", "b", "A", "B", "k", "K", "\u212a", "i", "I", "\u0130", "\u0131",
                  "\u00e9", "\u00c9", "\n", "*", "\x00", "-"]  # fmt: skip
    checked = 0
    while checked < 4000:
        raw = "".join(rng.choice(pattern_atoms) for _ in range(rng.randint(1, 6)))
        parts = values.parse_pattern(raw)
        if not any(isinstance(part, Wildcard) for part in parts):
            continue
        cased = rng.random() < 0.25
        text = "".join(rng.choice(text_atoms) for _ in range(rng.randint(0, 8)))
        expected = re2.compile(_pysigma_regex(parts, cased=cased)).search(text) is not None
        assert values.Glob(parts, cased=cased)(text) is expected, (raw, cased, text)
        checked += 1


def test_glob_is_linear_on_adversarial_input() -> None:
    text = "a" * (1 << 20)
    started = time.perf_counter()
    assert not _glob("*a*a*a*b*")(text)
    assert not _glob("*a*a*a*b*")("\u00e9" + text)  # non-ASCII: the regex path
    assert not _glob("a*a?a*b")(text)
    assert time.perf_counter() - started < 2.0


# --- Regular expressions -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "multiline", "translated"),
    [
        ("a$", False, r"a\Z"),
        ("a$", True, "a$"),
        (r"[$]\$", False, r"[$]\$"),
        (r"(?:a|b)\.x{2,}", False, r"(?:a|b)\.x{2,}"),
        (r"\x41[\]\-]+?", False, r"\x41[\]\-]+?"),
    ],
)
def test_translate_regex_keeps_re2_meaning(pattern: str, multiline: bool, translated: str) -> None:
    assert values.translate_regex(pattern, ignorecase=False, multiline=multiline) == translated


@pytest.mark.parametrize(
    ("pattern", "message"),
    [
        (r"\d+", "unsupported escape"),
        (r"\bword", "unsupported escape"),
        ("(?=x)", "only ( and (?:"),
        ("(?i)x", "only ( and (?:"),
        ("(?P<n>x)", "only ( and (?:"),
        ("a{,3}", "'{' must start"),
        ("a{1001}", "above 1000"),
        ("a*+", "possessive"),
        ("a.*b.*c", "at most one unbounded"),
        ("[[:alpha:]]", "inside a character class"),
        ("[]a]", "empty character class"),
        ("[a&&b]", "set operations"),
        ("[z-a]", "reversed range"),
        ("a]", "unescaped"),
        ("a}", "unescaped"),
        (r"\x00", "x00"),
        ("tail\\", "lone backslash"),
        ("[abc", "unterminated"),
    ],
)
def test_translate_regex_refuses_constructs_outside_the_subset(pattern: str, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        values.translate_regex(pattern, ignorecase=False, multiline=False)


def test_case_insensitive_regex_refuses_the_turkish_i() -> None:
    for pattern in ("\u0131", "[\u0130]", "[\u0100-\u017f]"):
        with pytest.raises(ValueError, match="U\\+0130"):
            values.translate_regex(pattern, ignorecase=True, multiline=False)
    assert values.translate_regex("[\u0100-\u017f]", ignorecase=False, multiline=False)


def test_regex_rejects_nested_repetition_through_the_catalog_guard() -> None:
    with pytest.raises(ValueError, match="nested"):
        values.Regex("(a+){2}", flags=frozenset())


@pytest.mark.parametrize(
    "pattern",
    [
        "(a|a)+x",
        "(a|a){1,64}x",
        "(a|a){2}x",
        "(?:a|aa)*x",
        "((a|a)b)+",
        "^(?:%[0-9a-fA-F]{2}|[a-zA-Z0-9%._-])+$",
    ],
)
def test_alternation_inside_a_repeated_group_is_refused(pattern: str) -> None:
    """(a|a)+ backtracks exponentially in Python re although it has one unbounded repetition."""
    with pytest.raises(ValueError, match="alternation inside a repeated group"):
        values.Regex(pattern, flags=frozenset())


@pytest.mark.parametrize("pattern", ["(a|b)?x", "(a|b){1}x", "(?:ab)+x", "(a|b)c+", "x|y+"])
def test_alternation_that_is_not_repeated_is_accepted(pattern: str) -> None:
    assert values.Regex(pattern, flags=frozenset())


@pytest.mark.parametrize(
    ("pattern", "unit"),
    [
        ("[a-zA-Z0-9%._-]+$", "%41"),
        ("(?:ab)+x", "ab"),
        ("^a{1,1000}b", "a"),
        ("(a|b)c+d", "ac"),
    ],
)
def test_accepted_regexes_stay_polynomial_on_hostile_input(pattern: str, unit: str) -> None:
    """Quadrupling a hostile field must cost far less than an exponential pattern would.

    An accepted pattern is at most quadratic here (one unbounded repetition): 4x the input
    costs about 16x. 64x is the ceiling, well under what any exponential blowup reaches.
    """
    matcher = values.Regex(pattern, flags=frozenset())

    def seconds(count: int) -> float:
        text = unit * count + " "
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            matcher(text)
            best = min(best, time.perf_counter() - started)
        return best

    small, large = seconds(500), seconds(2000)
    assert large < 1.0
    assert large < max(small, 0.0005) * 64


def test_regex_search_semantics() -> None:
    assert not values.Regex(r"\.sh$", flags=frozenset())("deploy.sh\n")
    assert values.Regex(r"\.sh$", flags=frozenset())("deploy.sh")
    assert values.Regex("^exit [0-9]$", flags=frozenset("m"))("run\nexit 3\n")
    assert values.Regex("begin.{0,9}end", flags=frozenset("s"))("begin\nend")
    assert not values.Regex("pip", flags=frozenset("i"))("p\u0131p")
    assert values.Regex("^p[^i]p", flags=frozenset("i"))("p\u0131p")
    assert values.Regex("^p[^i]p", flags=frozenset("i"))("p\x00p")
    assert values.Regex("42", flags=frozenset())(42)


def test_regex_agrees_with_re2_on_random_texts() -> None:
    re2 = pytest.importorskip("re2")
    patterns = ["a$", "^a", "a.b", "[a-c]+x", "[^i]", "^i", "k", "\u00e9", "(?:ab|ba)$",
                "a{2,}", "^$", r"\.", "a|b$", "^[A-Z]{2}", "i.k"]  # fmt: skip
    rng = random.Random(42)  # noqa: S311 - seeded test data, not secrets
    alphabet = ["a", "b", "x", "A", "i", "I", "\u0130", "\u0131", "k", "\u212a", ".", "\n",
                "\x00", "\u00e9", "\u00c9"]  # fmt: skip
    for pattern in patterns:
        for flags in ("", "i", "m", "s", "im", "is", "ms", "ims"):
            matcher = values.Regex(pattern, flags=frozenset(flags))
            compiled = re2.compile((f"(?{flags})" if flags else "") + pattern)
            for _ in range(60):
                text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))
                expected = compiled.search(text) is not None
                assert matcher(text) is expected, (pattern, flags, text)


# --- Numbers, booleans, null, exists -------------------------------------------------------


def test_number_equality_is_python_equality() -> None:
    match = values.NumberEquals(42)
    assert match(42) and match(42.0)
    assert not match("42")
    assert values.NumberEquals(1)(True)  # pySigma: data.get(field) == 1
    assert not match(MISSING)


def test_comparisons_read_a_missing_field_as_zero() -> None:
    assert values.Compare("lt", 10)(MISSING)
    assert not values.Compare("gt", 10)(MISSING)
    assert values.Compare("gte", 1)(True)
    assert not values.Compare("gt", 1)("9")  # pySigma raises TypeError here
    assert not values.Compare("gt", 1)(None)
    assert not values.Compare("gt", 1)(float("nan"))
    assert values.Compare("lte", 1.5)(1.5)


def test_booleans_null_and_exists() -> None:
    assert values.IsBool(True)(True)
    assert not values.IsBool(True)("true")
    assert not values.IsBool(True)(1)
    assert values.IsNull()(MISSING) and values.IsNull()(None)
    assert not values.IsNull()("")
    assert values.Exists(True)(None)
    assert values.Exists(False)(MISSING)
    assert not values.Exists(False)("")
