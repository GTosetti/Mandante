from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from mandante import catalog
from mandante.catalog import CatalogError, build, compile_guarded

SECRET_NAMES = {
    "aws_access_key_id",
    "github_token",
    "github_fine_grained_token",
    "anthropic_api_key",
    "openai_api_key",
    "openai_legacy_api_key",
    "slack_token",
    "google_api_key",
    "private_key",
    "jwt",
}


# --- packaged catalog ------------------------------------------------------------------------


def test_packaged_catalog_loads_once() -> None:
    assert catalog.load() is catalog.load()


def test_packaged_secret_and_canary_patterns() -> None:
    data = catalog.load()
    assert SECRET_NAMES <= set(data.patterns("secrets"))
    canaries = data.patterns("secrets.canary")
    assert {name: pattern.pattern for name, pattern in canaries.items()} == {
        "marker": "MANDANTE",
        "slug": "mandante-canary",
    }


def test_catalog_data_is_read_only() -> None:
    data = catalog.load()
    with pytest.raises(TypeError):
        data.section("secrets")["patterns"] = {}
    with pytest.raises(TypeError):
        data.patterns("secrets")["jwt"] = re.compile("x")


def test_get_section_and_patterns_lookups() -> None:
    data = catalog.load()
    assert data.get("secrets.canary.patterns", "marker") == "MANDANTE"
    assert data.get("secrets.patterns", "missing", 7) == 7
    assert data.get("no.such.section", "key", "default") == "default"
    with pytest.raises(KeyError):
        data.section("no_such_section")
    with pytest.raises(KeyError):
        data.section("secrets.patterns.jwt")  # a value, not a table
    with pytest.raises(KeyError, match="nothing.patterns"):
        data.patterns("nothing")


# --- building from files ---------------------------------------------------------------------


def test_tables_merge_across_files_and_lists_freeze_to_tuples() -> None:
    merged = build(
        [
            ("a.toml", "[sinks.network]\nclients = ['curl', 'wget']\n"),
            ("b.toml", "[sinks.paths]\ncredentials = ['~/.aws/credentials']\n"),
        ]
    )
    assert merged.get("sinks.network", "clients") == ("curl", "wget")
    assert merged.get("sinks.paths", "credentials") == ("~/.aws/credentials",)


def test_duplicate_key_across_files_names_both_files() -> None:
    with pytest.raises(CatalogError, match=r"b\.toml: 'sinks\.clients' .* a\.toml"):
        build([("a.toml", "[sinks]\nclients = []\n"), ("b.toml", "[sinks]\nclients = []\n")])


@pytest.mark.parametrize(
    ("first", "second"),
    [("[x]\ny = 1\n", "[x.y]\nz = 1\n"), ("[x.y]\nz = 1\n", "[x]\ny = 1\n")],
)
def test_value_and_table_with_the_same_name_conflict(first: str, second: str) -> None:
    with pytest.raises(CatalogError, match="already defined"):
        build([("a.toml", first), ("b.toml", second)])


def test_invalid_toml_names_the_file() -> None:
    with pytest.raises(CatalogError, match=r"^broken\.toml: "):
        build([("broken.toml", "[unclosed\n")])


def test_load_dir_reads_only_toml_files_in_name_order(tmp_path: Path) -> None:
    (tmp_path / "b.toml").write_text("[b]\nv = 2\n", encoding="utf-8")
    (tmp_path / "a.toml").write_text("[a]\nv = 1\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("[[[ not toml", encoding="utf-8")
    loaded = catalog.load_dir(tmp_path)
    assert list(loaded.data) == ["a", "b"]


# --- regex validation ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[x.patterns]\nbad = '(unclosed'\n", "invalid regex"),
        ("[x.patterns]\nbad = '(a+)+$'\n", "nested variable repetition"),
        ("[x.patterns]\nbad = 'a(?=b)'\n", "lookahead"),
        ("[x.patterns]\nempty = 'a*'\n", "matches the empty string"),
        ("[x.patterns]\nnumber = 5\n", "must be a string"),
        ("[x.patterns]\nnested = { y = 'a' }\n", "must be a string"),
        ("[x]\npatterns = ['a']\n", "must be a table"),
        ("[x]\nhost_regex = '(\\w+\\.)+com'\n", "nested variable repetition"),
        ("[x]\nhost_regex = ['ok', '(a)\\1']\n", r"host_regex\[1\].*backreference"),
        ("[[x.rules]]\nname_regex = '(?<=a)b'\n", "lookbehind"),
    ],
)
def test_unsafe_or_invalid_regexes_fail_the_load(text: str, message: str) -> None:
    with pytest.raises(CatalogError, match=message):
        build([("x.toml", text)])


def test_regexes_outside_patterns_and_regex_keys_are_plain_data() -> None:
    loaded = build([("x.toml", "[x]\nnote = '(a+)+'\n")])
    assert loaded.get("x", "note") == "(a+)+"


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+",
        r"(a*)*",
        r"(?:a?)+",
        r"((a+))+",
        r"(?:(?:ab)+)+",
        r"(?i:a+)+",
        r"(\d+){3}",
        r"(?:[a-z]{1,9}\.){1,4}",
        r"(?:a{2,})*",
        r"(a)\1",
        r"\123",
        r"(?P<x>a)(?P=x)",
        r"a(?=b)",
        r"a(?!b)",
        r"(?<=a)b",
        r"(?<!a)b",
        r"(a)?(?(1)b|c)",
        r"(?x) a+ # (",
    ],
)
def test_guard_rejects_backtracking_hazards(pattern: str) -> None:
    with pytest.raises(ValueError):
        compile_guarded(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        r"a+",
        r"\s{1,64}x",
        r"(?:ab)+",
        r"(?:\d{4})+",
        r"(?:a|b)+",
        r"(?:a+)?",
        r"(?P<n>ab)+",
        r"[(]+",
        r"[)(]{2}",
        r"[]a]+",
        r"[^]a]+",
        r"\(a+\)+",
        r"(?i)ignore (?:all )?previous instructions",
        r"(?i:ab)+",
        r"(?#comment with ( and +)a+",
        r"x{}",
        r"a{,3}b",
        r"\bAKIA[A-Z0-9]{16}\b",
    ],
)
def test_guard_accepts_ordinary_patterns(pattern: str) -> None:
    assert compile_guarded(pattern).pattern == pattern


def test_guard_reports_invalid_syntax_as_value_error() -> None:
    with pytest.raises(ValueError, match="invalid regex"):
        compile_guarded("[unclosed")


def test_guard_refuses_patterns_its_scanner_misreads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(catalog, "_scan", lambda pattern: 99)
    with pytest.raises(ValueError, match="not understood"):
        compile_guarded("(a)")


def test_patterns_inside_arrays_of_tables_are_validated_but_not_registered() -> None:
    loaded = build([("x.toml", "[[x.rules]]\npatterns = { ok = 'abc' }\n")])
    assert dict(loaded.compiled) == {}
    with pytest.raises(CatalogError, match="lookahead"):
        build([("x.toml", "[[x.rules]]\npatterns = { bad = 'a(?=b)' }\n")])


# Inputs shaped to make each secret pattern restart or backtrack as often as possible.
_ADVERSARIAL = (
    "A",
    " ",
    "a-",
    "-eyJ",
    "-eyJaaaaaaaa.eyJ--------!",
    "sk-",
    "sk-ant-",
    "ghp_",
    "xoxb-",
    "AIza-",
    "AKIA",
    "-----BEGIN ",
    # Joined at runtime so secret scanners do not read a key header in this file.
    "-----BEGIN RSA PRIVATE" + " KEY-----a\\n",
)


def test_secret_patterns_stay_linear_on_adversarial_input() -> None:
    size = 256 * 1024
    data = catalog.load()
    patterns = {**data.patterns("secrets"), **data.patterns("secrets.canary")}
    slowest = 0.0
    for unit in _ADVERSARIAL:
        text = unit * (size // len(unit))
        for pattern in patterns.values():
            started = time.perf_counter()
            pattern.sub("", text)
            slowest = max(slowest, time.perf_counter() - started)
    # About 6 ms on a laptop; the bound only has to catch superlinear behavior.
    assert slowest < 0.1
