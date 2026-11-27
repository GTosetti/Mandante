"""scripts/check_tags.py on tiny synthetic MITRE data, since the real files are not committed."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_tags.py"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_tags", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


check_tags = _load_script()


def _stix(kind: str, external_id: str, name: str, **extra: Any) -> dict[str, Any]:
    return {
        "type": kind,
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": external_id}],
        **extra,
    }


def _phase(shortname: str) -> list[dict[str, str]]:
    return [{"kill_chain_name": "mitre-attack", "phase_name": shortname}]


ATTACK = check_tags.parse_attack(
    {
        "objects": [
            {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": "20.1"},
            _stix("x-mitre-tactic", "TA0006", "Credential Access",
                  x_mitre_shortname="credential-access"),
            _stix("attack-pattern", "T1552", "Unsecured Credentials",
                  kill_chain_phases=_phase("credential-access")),
            _stix("attack-pattern", "T1552.001", "Credentials In Files",
                  kill_chain_phases=_phase("credential-access")),
            _stix("attack-pattern", "T1562", "Impair Defenses", revoked=True),
        ]
    }
)  # fmt: skip
ATLAS = check_tags.parse_atlas(
    {
        "collection": {"version": "2026.10"},
        "techniques": {
            "AML.T0051": {"name": "LLM Prompt Injection"},
            "AML.T0051.001": {"name": "Indirect"},
        },
    }
)


def _rule(**changes: Any) -> dict[str, Any]:
    attack = {
        "id": "T1552.001",
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic_id": "TA0006",
        "tactic": "Credential Access",
    }
    attack.update(changes.pop("attack", {}))
    rule = {
        "tags": ["attack.credential-access", "attack.t1552.001", "atlas.aml_t0051_001"],
        "mandante": {
            "attack": [attack],
            "atlas": [{"id": "AML.T0051.001", "name": "LLM Prompt Injection: Indirect"}],
        },
    }
    rule.update(changes)
    return rule


def test_sub_techniques_are_named_parent_colon_sub() -> None:
    assert ATTACK.techniques["T1552.001"].name == "Unsecured Credentials: Credentials In Files"
    assert ATTACK.techniques["T1552.001"].tactics == {"TA0006": "Credential Access"}
    assert ATLAS.techniques["AML.T0051.001"].name == "LLM Prompt Injection: Indirect"
    assert ATTACK.label.startswith("Enterprise ATT&CK 20.1")


def test_consistent_rule_has_no_problems() -> None:
    assert check_tags.check_rule(_rule(), ATTACK, ATLAS) == []


@pytest.mark.parametrize(
    ("rule", "problem"),
    [
        (_rule(attack={"name": "Credentials In Files"}), "name"),
        (_rule(attack={"tactic_id": "TA0005", "tactic": "Stealth"}), "tactic"),
        (_rule(attack={"id": "T1562", "name": "Impair Defenses"}), "revoked"),
        (_rule(attack={"id": "T9999"}), "not in"),
        (_rule(tags=["attack.t1552.001"]), "tags differ"),
    ],
    ids=["name", "tactic", "revoked", "unknown", "tags"],
)
def test_inconsistent_rule_is_reported(rule: dict[str, Any], problem: str) -> None:
    problems = check_tags.check_rule(rule, ATTACK, ATLAS)
    assert any(problem in p for p in problems), problems


def test_oversized_data_file_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "bundle.json"
    data.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="limit"):
        check_tags.read_bounded(data, limit=1)
