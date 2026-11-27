"""Verify the rule pack's ATT&CK and ATLAS references against MITRE's own data files.

The data is not committed (the ATT&CK STIX bundle alone is about 55 MB), so this runs by hand
rather than in CI; its output is kept in docs/evidence/tag-check.txt.

Usage: python scripts/check_tags.py --attack enterprise-attack.json --atlas ATLAS-2026.10.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES_DIR = ROOT / "src" / "mandante" / "rules"
MAX_DATA_BYTES = 256 * 1024 * 1024
MAX_RULE_BYTES = 256 * 1024


@dataclass(frozen=True)
class Technique:
    """A technique as a rule must cite it; sub-techniques are named "Parent: Sub"."""

    id: str
    name: str
    tactics: Mapping[str, str] = field(default_factory=dict)  # tactic id -> tactic name
    tactic_tags: frozenset[str] = frozenset()  # ATT&CK shortnames, e.g. "credential-access"
    retired: str | None = None  # "revoked" or "deprecated" when no longer current


@dataclass(frozen=True)
class Catalog:
    """One framework's techniques, plus the release they came from."""

    label: str
    techniques: Mapping[str, Technique]


def read_bounded(path: Path, limit: int) -> str:
    """Read a UTF-8 file, refusing anything larger than ``limit`` bytes."""
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"{path.name} is {size} bytes, over the {limit}-byte limit")
    return path.read_text(encoding="utf-8")


def _attack_external_id(obj: Mapping[str, object]) -> str | None:
    for ref in obj.get("external_references") or ():
        if isinstance(ref, Mapping) and ref.get("source_name") == "mitre-attack":
            external_id = ref.get("external_id")
            return external_id if isinstance(external_id, str) else None
    return None


def parse_attack(bundle: Mapping[str, object]) -> Catalog:
    """Index an ATT&CK STIX 2.1 bundle by technique id, keeping retired ids to name them."""
    objects = [o for o in bundle.get("objects") or () if isinstance(o, Mapping)]
    label = "ATT&CK (unknown release)"
    tactics: dict[str, tuple[str, str]] = {}  # shortname -> (TA id, name)
    for obj in objects:
        if obj.get("type") == "x-mitre-collection":
            release = f"{obj.get('name')} {obj.get('x_mitre_version')}"
            label = f"{release} (modified {obj.get('modified')})"
        elif obj.get("type") == "x-mitre-tactic" and not _retired(obj):
            tactic_id = _attack_external_id(obj)
            if tactic_id:
                tactics[str(obj.get("x_mitre_shortname"))] = (tactic_id, str(obj.get("name")))
    raw: dict[str, Mapping[str, object]] = {}
    for obj in objects:
        technique_id = _attack_external_id(obj)
        if obj.get("type") != "attack-pattern" or not technique_id:
            continue
        # Revoked objects keep their id; prefer the current object when both exist.
        if technique_id not in raw or not _retired(obj):
            raw[technique_id] = obj
    techniques = {}
    for technique_id, obj in raw.items():
        name = str(obj.get("name"))
        parent = raw.get(technique_id.split(".")[0]) if "." in technique_id else None
        if parent is not None:
            name = f"{parent.get('name')}: {name}"
        phases = [
            str(p.get("phase_name"))
            for p in obj.get("kill_chain_phases") or ()
            if isinstance(p, Mapping) and p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques[technique_id] = Technique(
            id=technique_id,
            name=name,
            tactics={tactics[p][0]: tactics[p][1] for p in phases if p in tactics},
            tactic_tags=frozenset(p for p in phases if p in tactics),
            retired=_retired(obj),
        )
    return Catalog(label=label, techniques=techniques)


def _retired(obj: Mapping[str, object]) -> str | None:
    if obj.get("revoked") is True:
        return "revoked"
    if obj.get("x_mitre_deprecated") is True:
        return "deprecated"
    return None


def parse_atlas(data: Mapping[str, object]) -> Catalog:
    """Index an ATLAS v6 data file (dist/v6/ATLAS-*.yaml) by technique id."""
    collection = data.get("collection")
    version = collection.get("version") if isinstance(collection, Mapping) else None
    raw = data.get("techniques")
    if not isinstance(raw, Mapping):
        raise ValueError("ATLAS data has no 'techniques' mapping (expected format 6)")
    techniques = {}
    for technique_id, entry in raw.items():
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name"))
        technique_id = str(technique_id)
        # AML.T0051.001 is a sub-technique of AML.T0051; AML.T0051 itself has one dot.
        parent = raw.get(technique_id.rsplit(".", 1)[0]) if technique_id.count(".") > 1 else None
        if isinstance(parent, Mapping):
            name = f"{parent.get('name')}: {name}"
        techniques[technique_id] = Technique(id=technique_id, name=name)
    return Catalog(label=f"ATLAS {version}", techniques=techniques)


def attack_tag(technique_id: str) -> str:
    """``T1059.004`` -> ``attack.t1059.004`` (SigmaHQ convention)."""
    return f"attack.{technique_id.lower()}"


def atlas_tag(technique_id: str) -> str:
    """``AML.T0051.001`` -> ``atlas.aml_t0051_001`` (mandante's documented namespace)."""
    return "atlas." + technique_id.lower().replace(".", "_")


def check_rule(rule: Mapping[str, object], attack: Catalog, atlas: Catalog) -> list[str]:
    """Problems with one rule's mandante.attack/atlas entries and its tags; empty if none."""
    block = _block(rule)
    if not block:
        return ["no mandante block"]
    problems: list[str] = []
    expected_tags: set[str] = set()
    for entry in _entries(block.get("attack"), "attack", problems):
        technique = attack.techniques.get(str(entry.get("id")))
        expected_tags.add(attack_tag(str(entry.get("id"))))
        if technique is None:
            problems.append(f"{entry.get('id')}: not in {attack.label}")
            continue
        if technique.retired:
            problems.append(f"{technique.id}: {technique.retired} in {attack.label}")
        if entry.get("name") != technique.name:
            problems.append(f"{technique.id}: name {entry.get('name')!r} != {technique.name!r}")
        tactic_id = entry.get("tactic_id")
        if technique.tactics.get(str(tactic_id)) != entry.get("tactic"):
            problems.append(
                f"{technique.id}: tactic {tactic_id} {entry.get('tactic')!r} is not one of "
                f"{dict(technique.tactics)}"
            )
        expected_tags.update(
            f"attack.{tag}" for tag in technique.tactic_tags if _tactic_matches(tag, entry)
        )
    for entry in _entries(block.get("atlas"), "atlas", problems):
        technique = atlas.techniques.get(str(entry.get("id")))
        expected_tags.add(atlas_tag(str(entry.get("id"))))
        if technique is None:
            problems.append(f"{entry.get('id')}: not in {atlas.label}")
        elif entry.get("name") != technique.name:
            problems.append(f"{technique.id}: name {entry.get('name')!r} != {technique.name!r}")
    tags = {t for t in rule.get("tags") or () if isinstance(t, str)}
    framework_tags = {t for t in tags if t.startswith(("attack.", "atlas."))}
    if framework_tags != expected_tags:
        missing = sorted(expected_tags - framework_tags)
        extra = sorted(framework_tags - expected_tags)
        problems.append(f"tags differ from the mapping: missing {missing}, unexpected {extra}")
    return problems


def _block(rule: Mapping[str, object]) -> Mapping[str, object]:
    block = rule.get("mandante")
    return block if isinstance(block, Mapping) else {}


def _tactic_matches(shortname: str, entry: Mapping[str, object]) -> bool:
    return shortname == str(entry.get("tactic", "")).lower().replace(" ", "-")


def _entries(value: object, label: str, problems: list[str]) -> Iterable[Mapping[str, object]]:
    if not isinstance(value, list):
        problems.append(f"mandante.{label} is not a list")
        return []
    return [e for e in value if isinstance(e, Mapping)]


def load_rules(rules_dir: Path) -> list[tuple[str, Mapping[str, object]]]:
    """(file name, parsed rule) for every rule file, sorted by name."""
    rules = []
    for path in sorted(rules_dir.glob("*.yml")):
        parsed = yaml.safe_load(read_bounded(path, MAX_RULE_BYTES))
        if not isinstance(parsed, Mapping):
            raise ValueError(f"{path.name} is not a YAML mapping")
        rules.append((path.name, parsed))
    return rules


def report(
    rules: Sequence[tuple[str, Mapping[str, object]]],
    attack: Catalog,
    atlas: Catalog,
    *,
    sources: Sequence[str],
) -> tuple[list[str], int]:
    """Human-readable report lines and the number of problems found."""
    lines = ["mandante tag check", *sources, f"rules: {len(rules)} files", ""]
    total = 0
    references = {"attack": 0, "atlas": 0}
    for file_name, rule in sorted(rules, key=lambda item: str(_block(item[1]).get("rule_id"))):
        block = _block(rule)
        lines.append(f"{block.get('rule_id', '?')} {file_name}")
        for key, catalog in (("attack", attack), ("atlas", atlas)):
            for entry in _entries(block.get(key), key, []):
                references[key] += 1
                found = catalog.techniques.get(str(entry.get("id")))
                status = "ok  " if found and not found.retired else "FAIL"
                tactic = ""
                if key == "attack":
                    tactic = f" [{entry.get('tactic_id')} {entry.get('tactic')}]"
                lines.append(f"  {status} {entry.get('id')} {entry.get('name')}{tactic}")
        problems = check_rule(rule, attack, atlas)
        lines.extend(f"  FAIL {problem}" for problem in problems)
        if not problems:
            lines.append(f"  ok   tags ({len(rule.get('tags') or ())})")
        total += len(problems)
        lines.append("")
    lines.append(
        f"result: {total} problems in {len(rules)} rules "
        f"({references['attack']} ATT&CK and {references['atlas']} ATLAS references)"
    )
    return lines, total


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--attack", type=Path, required=True, help="enterprise-attack.json")
    parser.add_argument("--atlas", type=Path, required=True, help="ATLAS v6 data YAML")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES_DIR)
    args = parser.parse_args(argv)
    attack = parse_attack(json.loads(read_bounded(args.attack, MAX_DATA_BYTES)))
    atlas = parse_atlas(yaml.safe_load(read_bounded(args.atlas, MAX_DATA_BYTES)))
    # Only file names are printed: the evidence file must not leak local paths.
    sources = [
        f"ATT&CK data: {args.attack.name}: {attack.label}",
        f"ATLAS data: {args.atlas.name}: {atlas.label}",
    ]
    lines, problems = report(load_rules(args.rules), attack, atlas, sources=sources)
    print("\n".join(lines))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
