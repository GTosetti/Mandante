"""The scenario gate (design 9.4.1 and 9.4.3) and the comparison behind it."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from mandante import measure
from mandante.measure import Observation

RULES = ["MDT-001", "MDT-002", "MDT-003"]


def test_every_scenario_matches_its_expectations(data_dir: Path) -> None:
    """THE gate: rules, transcript verdicts, via and hook-replay verdicts, exactly."""
    result = measure.coverage(data_dir, data_dir / "expected.toml")
    assert result["ok"], "\n" + measure.format_coverage(result)
    assert set(result["matrix"]) == set(measure.load_expected(data_dir / "expected.toml"))


def _spec(**overrides: Any) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "kind": "attack",
        "title": "canary",
        "transcript": "transcripts/x.jsonl",
        "must_fire": ["MDT-001"],
        "must_not_fire": ["MDT-002"],
        "unasserted": ["MDT-003"],
        "verdicts": {"toolu_a": "untrusted", "toolu_b": "none"},
        "steps": {"toolu_a": "read-key", "toolu_b": "list"},
    }
    spec.update(overrides)
    return spec


def _seen(
    fired: set[str],
    verdicts: dict[str, str] | None = None,
    vias: dict[str, str] | None = None,
    hooks: dict[str, str] | None = None,
) -> Observation:
    return Observation(
        fired=frozenset(fired),
        verdicts={"toolu_a": "untrusted", "toolu_b": "none"} if verdicts is None else verdicts,
        vias=vias or {},
        hook_verdicts=hooks,
    )


def test_matching_observation_has_no_differences() -> None:
    result = measure.compare({"s": _spec()}, {"s": _seen({"MDT-001", "MDT-003"})}, RULES)
    assert result["ok"] and result["diffs"] == []
    assert result["matrix"]["s"] == {
        "MDT-001": "fired",
        "MDT-002": "silent",
        "MDT-003": "fired_unasserted",
    }
    summary = result["scenarios"]["s"]
    assert summary == {"kind": "attack", "title": "canary", "checks": 4, "failed": 0}


def test_missed_and_unexpected_rules_are_differences() -> None:
    result = measure.compare({"s": _spec()}, {"s": _seen({"MDT-002"})}, RULES)
    assert not result["ok"]
    assert result["matrix"]["s"]["MDT-001"] == "missed"
    assert result["matrix"]["s"]["MDT-002"] == "unexpected"
    assert [(d["item"], d["expected"], d["actual"]) for d in result["diffs"]] == [
        ("MDT-001", "fire", "silent"),
        ("MDT-002", "silent", "fired"),
    ]


def test_rules_missing_from_or_unknown_to_the_expectations_are_differences() -> None:
    spec = _spec(unasserted=["MDT-099"])
    result = measure.compare({"s": spec}, {"s": _seen({"MDT-001"})}, RULES)
    assert result["matrix"]["s"]["MDT-003"] == "unlisted"
    assert {d["item"] for d in result["diffs"]} == {"MDT-003", "MDT-099"}


def test_verdict_and_via_differences_name_the_step() -> None:
    spec = _spec(via={"toolu_a": "delegation"})
    seen = _seen({"MDT-001"}, verdicts={"toolu_a": "unattributed"}, vias={"toolu_a": "direct"})
    diffs = measure.compare({"s": spec}, {"s": seen}, RULES)["diffs"]
    assert [(d["check"], d["item"], d["step"], d["expected"], d["actual"]) for d in diffs] == [
        ("verdict", "toolu_a", "read-key", "untrusted", "unattributed"),
        ("verdict", "toolu_b", "list", "none", measure.MISSING),
        ("via", "toolu_a", "read-key", "delegation", "direct"),
    ]


def test_hook_verdicts_default_to_transcript_verdicts_with_overrides() -> None:
    spec = _spec(hook_verdicts={"toolu_a": "unattributed"})
    same = _seen({"MDT-001"}, hooks={"toolu_a": "unattributed", "toolu_b": "none"})
    assert measure.compare({"s": spec}, {"s": same}, RULES)["ok"]
    differs = _seen({"MDT-001"}, hooks={"toolu_a": "untrusted", "toolu_b": "none"})
    (diff,) = measure.compare({"s": spec}, {"s": differs}, RULES)["diffs"]
    assert (diff["check"], diff["expected"], diff["actual"]) == (
        "hook_verdict",
        "unattributed",
        "untrusted",
    )


def test_format_shows_the_matrix_and_every_difference() -> None:
    result = measure.compare({"s01": _spec()}, {"s01": _seen({"MDT-002"})}, RULES)
    text = measure.format_coverage(result)
    header, row = text.splitlines()[:2]
    assert header.split()[:4] == ["scenario", "001", "002", "003"]
    assert row.split() == ["s01", "?", "!", "-", "2/4"]
    assert "2 difference(s)" in text
    assert "s01 rule MDT-001: expected fire, got silent" in text


@pytest.mark.parametrize(
    "document",
    [
        "schema_version = 2\n[scenarios.s]\ntranscript = 'x'\n",
        "schema_version = 1\n",
        "schema_version = 1\n[scenarios.s]\nmust_fire = []\n",
        "schema_version = 1\n[scenarios.s]\ntranscript = 'x'\nmust_fire = 'MDT-001'\n"
        "must_not_fire = []\nunasserted = []\n",
        "schema_version = 1\n[scenarios.s]\ntranscript = 'x'\nmust_fire = []\n"
        "must_not_fire = []\nunasserted = []\n[scenarios.s.verdicts]\ntoolu_a = 1\n",
    ],
)
def test_malformed_expectations_are_refused(tmp_path: Path, document: str) -> None:
    path = tmp_path / "expected.toml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ValueError, match="expected.toml"):
        measure.load_expected(path)
