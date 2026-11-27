"""Static checks of the Sigma rule pack and its Wazuh twin (design sections 9.1, 9.2, 11, 14).

Nothing here runs the mandante engine. The tests pin the binding catalog and metadata, keep
tags consistent with the technique mappings, check that every Wazuh rule asks for the same
field values as its Sigma rule, and check that Wazuh's one-rule-per-event answer follows the
documented precedence.
"""

from __future__ import annotations

import itertools
import json
import re
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml

from mandante import model

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "src" / "mandante" / "rules"
WAZUH_RULES = ROOT / "integrations" / "wazuh" / "mandante_rules.xml"
EVENT_SCHEMA = ROOT / "schema" / "event.schema.json"
RULES_DOC = ROOT / "docs" / "rules.md"
RULE_PATHS = sorted(RULES_DIR.glob("*.yml"))

# Design section 9.2 (binding): rule id -> (Wazuh id, name, level).
CATALOG: dict[str, tuple[int, str, str]] = {
    "MDT-001": (100401, "ai_agent_approvals_bypassed", "medium"),
    "MDT-002": (100402, "ai_agent_download_and_execute", "medium"),
    "MDT-003": (100403, "ai_agent_credential_material_access", "medium"),
    "MDT-004": (100404, "ai_agent_config_tampering", "high"),
    "MDT-005": (100405, "ai_agent_injection_markers_in_content", "low"),
    "MDT-006": (100406, "ai_agent_sensitive_action_from_untrusted_input", "high"),
    "MDT-007": (100407, "ai_agent_secret_in_egress", "high"),
    "MDT-008": (100408, "ai_agent_destructive_command", "high"),
    "MDT-009": (100409, "ai_agent_defense_evasion", "high"),
    "MDT-010": (100410, "ai_agent_persistence_outside_agent", "medium"),
    "MDT-011": (100411, "ai_agent_network_egress", "informational"),
    "MDT-012": (100412, "ai_agent_untrusted_content_seen", "informational"),
    "MDT-013": (100413, "ai_agent_sensitive_sink", "informational"),
    "MDT-101": (100421, "mr_ai_agent_credential_access_then_egress", "high"),
    "MDT-102": (100422, "mr_ai_agent_untrusted_content_then_sensitive_action", "low"),
}
CORRELATION_IDS = tuple(rid for rid, (_, name, _) in CATALOG.items() if name.startswith("mr_"))
BASE_IDS = tuple(rid for rid in CATALOG if rid not in CORRELATION_IDS)
WAZUH_LEVELS = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14}
WAZUH_BASE_ID = 100400
WAZUH_ID_RANGE = range(100400, 100450)
# The rule Wazuh reports when several Sigma rules match one event (integrations/wazuh/README.md).
PRECEDENCE = (
    "MDT-101", "MDT-006", "MDT-004", "MDT-007", "MDT-008", "MDT-009", "MDT-001", "MDT-002",
    "MDT-003", "MDT-010", "MDT-102", "MDT-005", "MDT-013", "MDT-011", "MDT-012",
)  # fmt: skip
HELPER_TAGS = {"detection.threat-hunting"}
TIMESPAN_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
# attacktag and d3_fendtag download MITRE data on first use (no network in tests);
# namespace_tag rejects the atlas.* namespace that docs/logsource.md documents.
SIGMA_VALIDATION = "validators:\n  - all\n  - -attacktag\n  - -d3_fendtag\n  - -namespace_tag\n"


# --- Loading -------------------------------------------------------------------------------


@cache
def load_rule(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


@cache
def rules_by_id() -> dict[str, dict[str, Any]]:
    return {load_rule(path)["mandante"]["rule_id"]: load_rule(path) for path in RULE_PATHS}


def logsource_actions(category: str) -> frozenset[str]:
    """event.action values the engine routes to a logsource category (model is the source)."""
    return frozenset(
        a for a in model.ACTIONS if model.logsource_category({model.F_EVENT_ACTION: a}) == category
    )


@cache
def schema_enum(field: str) -> frozenset[str]:
    """Allowed values of an event field in schema/event.schema.json (empty if unconstrained)."""
    node: dict[str, Any] = json.loads(EVENT_SCHEMA.read_text(encoding="utf-8"))
    for part in field.split("."):
        node = node.get("properties", {}).get(part, {})
    node = node.get("items", node)
    return frozenset(node.get("enum", ()))


@dataclass(frozen=True)
class Constraint:
    """One field condition, as both rule languages here can express it."""

    tokens: frozenset[str]  # lower-cased literals, any of which may match
    anchored: bool  # whole-value equality; otherwise substring, like Sigma "contains"

    def matches(self, values: tuple[str, ...]) -> bool:
        if self.anchored:
            return any(value.lower() in self.tokens for value in values)
        return any(token in value.lower() for value in values for token in self.tokens)

    def __and__(self, other: Constraint) -> Constraint:
        # Intersection is AND here because no value of the pack's vocabularies contains another.
        assert self.anchored == other.anchored, "mixed equality and substring on one field"
        return Constraint(self.tokens & other.tokens, self.anchored)


def _merge(into: dict[str, Constraint], field: str, constraint: Constraint) -> None:
    into[field] = into[field] & constraint if field in into else constraint


def _token(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    assert isinstance(value, str), f"unsupported detection value {value!r}"
    return value.lower()


@cache
def sigma_constraints(rule_id: str) -> dict[str, Constraint]:
    """Field conditions of a base rule, including the logsource's event.action routing."""
    rule = rules_by_id()[rule_id]
    detection = rule["detection"]
    names = detection["condition"].split(" and ")
    assert set(names) == set(detection) - {"condition"}, "condition must AND every selection"
    constraints: dict[str, Constraint] = {}
    for name in names:
        for key, value in detection[name].items():
            field, *modifiers = key.split("|")
            assert set(modifiers) <= {"contains"}, f"{key}: Wazuh twin models only contains"
            values = value if isinstance(value, list) else [value]
            _merge(constraints, field, Constraint(frozenset(map(_token, values)), not modifiers))
    actions = logsource_actions(rule["logsource"]["category"])
    _merge(constraints, model.F_EVENT_ACTION, Constraint(actions, anchored=True))
    return constraints


_PCRE2 = re.compile(
    r"\(\?i\)(?P<start>\^?)(?P<group>\(\?:)?(?P<body>[A-Za-z0-9_.|\\]+)(?(group)\))(?P<end>\$?)"
)


def parse_pcre2(pattern: str) -> Constraint:
    """A pattern of the only shape the Wazuh file may use: (?i), optional ^(?:...)$, literals."""
    match = _PCRE2.fullmatch(pattern)
    assert match, f"not a case-insensitive literal alternation: {pattern!r}"
    assert bool(match["start"]) == bool(match["end"]), f"half-anchored pattern: {pattern!r}"
    tokens = match["body"].split("|")
    for token in tokens:
        bare = token.replace("\\.", "")
        assert "\\" not in bare and "." not in bare, f"unescaped metacharacter in {token!r}"
    literals = frozenset(token.replace("\\.", ".").lower() for token in tokens)
    return Constraint(literals, anchored=bool(match["start"]))


@dataclass(frozen=True)
class WazuhRule:
    id: int
    level: int
    order: int  # position in the file; ties between siblings of equal level go by it
    parents: tuple[int, ...]
    fields: Mapping[str, Constraint]
    element: ET.Element

    @property
    def is_correlation(self) -> bool:
        return self.element.find("if_matched_sid") is not None or (
            self.element.find("if_matched_group") is not None
        )


@cache
def wazuh_root() -> ET.Element:
    # The repository's own rule file, not untrusted input.
    return ET.parse(WAZUH_RULES).getroot()  # noqa: S314


@cache
def wazuh_rules() -> dict[int, WazuhRule]:
    rules: dict[int, WazuhRule] = {}
    for order, element in enumerate(wazuh_root().findall("rule")):
        fields: dict[str, Constraint] = {}
        for field in element.findall("field"):
            assert field.get("type") == "pcre2", f"rule {element.get('id')}: use pcre2"
            assert field.get("name") not in fields, f"rule {element.get('id')}: repeated field"
            fields[str(field.get("name"))] = parse_pcre2(field.text or "")
        if_sid = element.findtext("if_sid", default="")
        rule = WazuhRule(
            id=int(element.get("id", "0")),
            level=int(element.get("level", "-1")),
            order=order,
            parents=tuple(int(p) for p in re.split(r"[,\s]+", if_sid.strip()) if p),
            fields=fields,
            element=element,
        )
        assert rule.id not in rules, f"duplicate Wazuh rule id {rule.id}"
        rules[rule.id] = rule
    return rules


def wazuh_constraints(wazuh_id: int) -> dict[str, Constraint]:
    """Field conditions a Wazuh rule inherits through its if_sid chain, base rule excluded."""
    constraints: dict[str, Constraint] = {}
    rule = wazuh_rules()[wazuh_id]
    while rule.id != WAZUH_BASE_ID:
        for field, constraint in rule.fields.items():
            _merge(constraints, field, constraint)
        (parent,) = rule.parents
        rule = wazuh_rules()[parent]
    return constraints


def rule_id_of(wazuh_id: int) -> str:
    return next(rid for rid, (wid, _, _) in CATALOG.items() if wid == wazuh_id)


def rule_id_named(name: str) -> str:
    return next(rid for rid, (_, rule_name, _) in CATALOG.items() if rule_name == name)


# --- Rule files ----------------------------------------------------------------------------


def test_rule_files_are_exactly_the_catalog() -> None:
    assert sorted(p.stem for p in RULE_PATHS) == sorted(name for _, name, _ in CATALOG.values())


@pytest.mark.parametrize("path", RULE_PATHS, ids=lambda p: p.stem)
def test_rule_is_one_yaml_mapping_without_duplicate_keys(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    documents = list(yaml.safe_load_all(text))
    assert len(documents) == 1 and isinstance(documents[0], dict)
    pending = [yaml.compose(text, Loader=yaml.SafeLoader)]
    while pending:
        node = pending.pop()
        if isinstance(node, yaml.MappingNode):
            keys = [key.value for key, _ in node.value]
            assert len(keys) == len(set(keys)), f"duplicate key in {path.name}: {keys}"
            pending.extend(value for _, value in node.value)
        elif isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)


@pytest.mark.parametrize("path", RULE_PATHS, ids=lambda p: p.stem)
def test_rule_metadata_follows_the_contract(path: Path) -> None:
    rule = load_rule(path)
    meta = rule["mandante"]
    assert rule["name"] == path.stem
    assert CATALOG[meta["rule_id"]] == (meta["wazuh_id"], rule["name"], rule["level"])
    assert 0 < len(rule["title"]) <= 256
    assert rule["status"] == "experimental"
    assert rule["author"] == "Guillermo Tosetti"
    assert isinstance(rule["date"], str) and date.fromisoformat(rule["date"])
    assert rule["description"].strip()
    assert rule["references"] and all(r.startswith("https://") for r in rule["references"])
    assert rule["falsepositives"] and all(fp.strip() for fp in rule["falsepositives"])
    assert set(meta["mitigation"]) == {"action", "residual_gap", "detect"}
    assert all(text.strip() for text in meta["mitigation"].values())
    prefix = "mr_ai_agent_" if "correlation" in rule else "ai_agent_"
    assert path.name.startswith(prefix) and 10 <= len(path.name) <= 70


def test_ids_and_titles_are_unique() -> None:
    rules = [load_rule(path) for path in RULE_PATHS]
    ids = [rule["id"] for rule in rules]
    assert all(uuid.UUID(i).version == 4 and str(uuid.UUID(i)) == i for i in ids)
    assert len(set(ids)) == len(ids)
    assert len({rule["title"] for rule in rules}) == len(rules)


@pytest.mark.parametrize("path", RULE_PATHS, ids=lambda p: p.stem)
def test_tags_follow_the_technique_mapping(path: Path) -> None:
    rule = load_rule(path)
    attack, atlas = rule["mandante"]["attack"], rule["mandante"]["atlas"]
    for entry in attack:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", entry["id"]) and entry["name"]
        assert re.fullmatch(r"TA\d{4}", entry["tactic_id"]) and entry["tactic"]
    for entry in atlas:
        assert re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", entry["id"]) and entry["name"]
    expected = (
        {f"attack.{e['id'].lower()}" for e in attack}
        | {"attack." + e["tactic"].lower().replace(" ", "-") for e in attack}
        | {"atlas." + e["id"].lower().replace(".", "_") for e in atlas}
    )
    if not attack and not atlas:
        assert rule["level"] == "informational", "only helper rules may lack a mapping"
        expected = HELPER_TAGS
    assert len(rule["tags"]) == len(set(rule["tags"]))
    assert set(rule["tags"]) == expected


@pytest.mark.parametrize("rule_id", BASE_IDS)
def test_base_rule_uses_known_fields_and_values(rule_id: str) -> None:
    logsource = rules_by_id()[rule_id]["logsource"]
    assert set(logsource) == {"product", "category"}
    assert logsource["product"] == model.LOGSOURCE_PRODUCT
    assert logsource_actions(logsource["category"]), f"unknown category {logsource['category']}"
    for field, constraint in sigma_constraints(rule_id).items():
        assert field in model.EVENT_FIELDS, f"{field} is not an event field (design section 5)"
        allowed = {v.lower() for v in schema_enum(field)}
        if field == model.F_MANDANTE_PERMISSION_MODE:
            allowed = {m.lower() for m in model.PERMISSION_MODES}
        if allowed:
            assert constraint.tokens <= allowed, f"{field}: {constraint.tokens - allowed}"


@pytest.mark.parametrize("field", [model.F_MANDANTE_SINK_CLASSES, model.F_MANDANTE_CONTENT_MARKERS])
def test_array_vocabulary_has_no_value_inside_another(field: str) -> None:
    """Sigma "contains" and Wazuh's unanchored match equal any-element equality only then."""
    values = schema_enum(field)
    assert values
    assert not [(a, b) for a, b in itertools.permutations(values, 2) if a in b]


@pytest.mark.parametrize("rule_id", CORRELATION_IDS)
def test_correlation_references_base_rules_by_name(rule_id: str) -> None:
    correlation = rules_by_id()[rule_id]["correlation"]
    base_names = {CATALOG[rid][1] for rid in BASE_IDS}
    assert correlation["type"] == "temporal_ordered"
    assert len(correlation["rules"]) == 2 and set(correlation["rules"]) <= base_names
    assert correlation["group-by"] == [model.F_GEN_AI_CONVERSATION_ID]
    assert re.fullmatch(r"\d+[smhd]", correlation["timespan"])
    assert correlation["generate"] is True, "base rules must also convert as standalone rules"


def test_rules_doc_lists_every_rule() -> None:
    text = RULES_DOC.read_text(encoding="utf-8")
    for rule_id, (wazuh_id, name, _) in CATALOG.items():
        assert rule_id in text and str(wazuh_id) in text and name in text


def _sigma_cli() -> Path | None:
    beside = Path(sys.executable).with_name("sigma.exe" if sys.platform == "win32" else "sigma")
    found = beside if beside.exists() else shutil.which("sigma")
    return Path(found) if found else None


def test_sigma_cli_check_passes(tmp_path: Path) -> None:
    cli = _sigma_cli()
    if cli is None:
        pytest.skip("sigma-cli is not installed")
    config = tmp_path / "validation.yml"
    config.write_text(SIGMA_VALIDATION, encoding="utf-8")
    argv = [str(cli), "check", "--fail-on-issues", "-c", str(config), str(RULES_DIR)]
    # Fixed argv built from repository paths; no shell.
    result = subprocess.run(  # noqa: S603
        argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --- Wazuh twin ----------------------------------------------------------------------------


def test_wazuh_file_layout() -> None:
    root, rules = wazuh_root(), wazuh_rules()
    assert root.tag == "group" and root.get("name") == "mandante,ai_agent,"
    assert set(rules) == {WAZUH_BASE_ID} | {wid for wid, _, _ in CATALOG.values()}
    assert all(rid in WAZUH_ID_RANGE for rid in rules)
    base = rules[WAZUH_BASE_ID]
    assert base.level == 0 and base.parents == ()
    assert base.element.findtext("decoded_as") == "json"
    assert base.fields["event.module"] == Constraint(frozenset({"mandante"}), anchored=True)
    for rule in rules.values():
        assert "no_full_log" in [o.text for o in rule.element.findall("options")]
        for parent in rule.parents:
            assert rules[parent].order < rule.order, f"{rule.id}: parent {parent} defined later"


def test_agent_snippet_is_well_formed_json_localfiles() -> None:
    text = (WAZUH_RULES.parent / "agent-ossec.conf.snippet").read_text(encoding="utf-8")
    # The repository's own snippet, wrapped the way ossec.conf contains it.
    root = ET.fromstring(f"<ossec_config>{text}</ossec_config>")  # noqa: S314
    localfiles = root.findall("localfile")
    assert len(localfiles) == 2
    for localfile in localfiles:
        assert localfile.findtext("log_format") == "json"
        location = localfile.findtext("location", "").replace("\\", "/")
        assert location.endswith("/.mandante/events.jsonl")


@pytest.mark.parametrize("rule_id", list(CATALOG))
def test_wazuh_rule_metadata_matches_sigma(rule_id: str) -> None:
    sigma, wazuh = rules_by_id()[rule_id], wazuh_rules()[CATALOG[rule_id][0]]
    assert wazuh.level == WAZUH_LEVELS[sigma["level"]]
    assert wazuh.element.findtext("description", "").startswith(f"mandante {rule_id}: ")
    mitre = [i.text for i in wazuh.element.findall("mitre/id")]
    assert mitre == [entry["id"] for entry in sigma["mandante"]["attack"]]
    assert len(wazuh.parents) == 1


@pytest.mark.parametrize("rule_id", BASE_IDS)
def test_wazuh_rule_asks_for_the_same_values(rule_id: str) -> None:
    assert not wazuh_rules()[CATALOG[rule_id][0]].is_correlation
    assert wazuh_constraints(CATALOG[rule_id][0]) == sigma_constraints(rule_id)


@pytest.mark.parametrize("rule_id", CORRELATION_IDS)
def test_wazuh_correlation_matches_sigma(rule_id: str) -> None:
    correlation = rules_by_id()[rule_id]["correlation"]
    first, second = (rule_id_named(name) for name in correlation["rules"])
    wazuh = wazuh_rules()[CATALOG[rule_id][0]]
    amount, unit = int(correlation["timespan"][:-1]), correlation["timespan"][-1]
    assert int(wazuh.element.get("timeframe", "0")) == amount * TIMESPAN_SECONDS[unit]
    assert [e.text for e in wazuh.element.findall("same_field")] == correlation["group-by"]
    assert wazuh.element.get("frequency") is None
    # The earlier event: the first rule, or a group of it and the rules Wazuh reports instead.
    seed_sid = wazuh.element.findtext("if_matched_sid")
    seed_group = wazuh.element.findtext("if_matched_group")
    first_wid = CATALOG[first][0]
    if seed_sid is not None:
        assert int(seed_sid) == first_wid
    else:
        carriers = {
            rule.id
            for rule in wazuh_rules().values()
            if seed_group in [g.text.strip(",") for g in rule.element.findall("group") if g.text]
        }
        assert carriers == {first_wid} | _descendants(first_wid)
    # The current event: the second rule's conditions, inherited or written out.
    assert wazuh_constraints(wazuh.id) == sigma_constraints(second)


def _descendants(wazuh_id: int) -> set[int]:
    children = {r.id for r in wazuh_rules().values() if wazuh_id in r.parents}
    return children.union(*(_descendants(child) for child in children))


# --- Wazuh's single answer per event -------------------------------------------------------

Event = dict[str, tuple[str, ...]]


def synthetic_events() -> Iterator[tuple[Event, frozenset[str]]]:
    """Every combination of the values the rules test, with or without correlation context."""
    contexts = [frozenset(c) for c in ((), ("MDT-101",), ("MDT-102",), ("MDT-101", "MDT-102"))]
    classes = sorted(sigma_constraints("MDT-013")[model.F_MANDANTE_SINK_CLASSES].tokens) + [
        "network_egress",
        "shell_exec",
    ]
    for size in range(len(classes) + 1):
        for combo in itertools.combinations(classes, size):
            for untrusted, excerpt in itertools.product(("true", "false"), ((), ("hooks",))):
                event = {
                    model.F_EVENT_ACTION: ("tool_call",),
                    model.F_MANDANTE_SINK_CLASSES: combo,
                    model.F_MANDANTE_PROVENANCE_UNTRUSTED: (untrusted,),
                    model.F_MANDANTE_FILE_CONTENT_EXCERPT: excerpt,
                }
                yield from ((event, context) for context in contexts)
    for action in sorted(logsource_actions(model.LOGSOURCE_CONTENT)):
        for content_class in sorted(schema_enum(model.F_MANDANTE_CONTENT_CLASS)):
            for markers in ((), ("role_override",)):
                event = {
                    model.F_EVENT_ACTION: (action,),
                    model.F_MANDANTE_CONTENT_CLASS: (content_class,),
                    model.F_MANDANTE_CONTENT_MARKERS: markers,
                }
                yield from ((event, context) for context in contexts)
    for action in sorted(logsource_actions(model.LOGSOURCE_SESSION)):
        for mode in model.PERMISSION_MODES:
            event = {model.F_EVENT_ACTION: (action,), model.F_MANDANTE_PERMISSION_MODE: (mode,)}
            yield event, frozenset()


def sigma_answer(event: Event, context: frozenset[str]) -> str | None:
    """Highest-precedence Sigma rule for the event; a correlation counts when its seed exists."""
    hits = {
        rid
        for rid in BASE_IDS
        if all(c.matches(event.get(f, ())) for f, c in sigma_constraints(rid).items())
    }
    for rid in CORRELATION_IDS:
        second = rule_id_named(rules_by_id()[rid]["correlation"]["rules"][1])
        if rid in context and second in hits:
            hits.add(rid)
    return min(hits, key=PRECEDENCE.index) if hits else None


def wazuh_answer(event: Event, context: frozenset[str]) -> str | None:
    """Wazuh's evaluation: first matching child by level then file order, deepest match wins."""

    def own_match(rule: WazuhRule) -> bool:
        fields_ok = all(c.matches(event.get(f, ())) for f, c in rule.fields.items())
        return fields_ok and (not rule.is_correlation or rule_id_of(rule.id) in context)

    def descend(parent: int) -> int | None:
        children = [r for r in wazuh_rules().values() if parent in r.parents]
        for child in sorted(children, key=lambda r: (-r.level, r.order)):
            if own_match(child):
                return descend(child.id) or child.id
        return None

    reported = descend(WAZUH_BASE_ID)
    return rule_id_of(reported) if reported else None


def test_precedence_is_ordered_by_level() -> None:
    assert sorted(PRECEDENCE) == sorted(CATALOG)
    levels = [WAZUH_LEVELS[CATALOG[rid][2]] for rid in PRECEDENCE]
    assert levels == sorted(levels, reverse=True)


def test_wazuh_reports_the_highest_precedence_sigma_match() -> None:
    mismatches = [
        (event, sorted(context), sigma, wazuh)
        for event, context in synthetic_events()
        if (sigma := sigma_answer(event, context)) != (wazuh := wazuh_answer(event, context))
    ]
    assert not mismatches[:5]
