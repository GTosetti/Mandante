from __future__ import annotations

import re
from pathlib import Path

import pytest

from engine_support import correlation_text, event, rule_text
from mandante import model
from mandante.engine import detection, sigma, yamlsafe
from schema_validate import load_schema

GOOD_DETECTION = "selection:\n    process.name: curl\ncondition: selection"
GOOD = rule_text(1, GOOD_DETECTION, name="good_rule")


def parse(*documents: str) -> sigma.RuleSet:
    return sigma.RuleSet.parse([("rules.yml", "---\n".join(documents))])


def refused(*documents: str) -> str:
    with pytest.raises(sigma.RuleError) as caught:
        parse(*documents)
    return "\n".join(caught.value.errors)


# --- yamlsafe ------------------------------------------------------------------------------


def test_yaml_keeps_yaml11_booleans_and_dates_as_marked_text() -> None:
    document = yamlsafe.load(
        "a: yes\nb: true\nc: 2026-11-26\nd: Off\ne: 1\nf: 1.5\ng: ~\nh: 'yes'\n"
        "i: 2026-11-26T10:00:00Z\nj: FALSE\n"
    )
    assert document == {
        "a": "yes",
        "b": True,
        "c": "2026-11-26",
        "d": "Off",
        "e": 1,
        "f": 1.5,
        "g": None,
        "h": "yes",
        "i": "2026-11-26T10:00:00Z",
        "j": False,
    }
    marked = {key for key, value in document.items() if isinstance(value, yamlsafe.Yaml11Scalar)}
    assert marked == {"a", "c", "d", "i"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: 1\na: 2\n", "duplicate key 'a'"),
        ("outer:\n    a: 1\n    a: 2\n", "duplicate key 'a'"),
        ("a: &anchor 1\nb: *anchor\n", "anchors and aliases are not allowed"),
        ("a: &anchor 1\n", "anchors and aliases are not allowed"),
        ("a:\n    <<: {b: 1}\n", "merge keys"),
        ("a: !!python/object:os.getcwd x\n", "could not determine a constructor"),
        ("a: [1, 2\n", "while parsing"),
        ("[" * 5000, "nesting is too deep"),
    ],
)
def test_yaml_refuses_surprising_constructs(text: str, message: str) -> None:
    with pytest.raises(yamlsafe.YamlError, match=re.escape(message)):
        yamlsafe.load_all(text)


def test_yaml_size_is_bounded() -> None:
    with pytest.raises(yamlsafe.YamlError, match="longer than"):
        yamlsafe.load_all("a: " + "x" * yamlsafe.MAX_TEXT_CHARS)


def test_yaml_load_takes_one_document() -> None:
    assert yamlsafe.load("") is None
    assert yamlsafe.load_all("a: 1\n---\nb: 2\n") == [{"a": 1}, {"b": 2}]
    with pytest.raises(yamlsafe.YamlError, match="expected one YAML document, found 2"):
        yamlsafe.load("a: 1\n---\nb: 2\n")


# --- Loading files -------------------------------------------------------------------------


def test_packaged_rules_load_and_match_the_rules_directory(root: Path) -> None:
    packaged = sigma.RuleSet.load()
    directory = sigma.RuleSet.load([root / "src" / "mandante" / "rules"])
    assert [rule.name for rule in packaged.rules] == [rule.name for rule in directory.rules]
    assert [item.name for item in packaged.correlations] == [
        item.name for item in directory.correlations
    ]


def test_directories_load_their_yml_files_in_name_order(tmp_path: Path) -> None:
    (tmp_path / "b.yml").write_text(rule_text(2, GOOD_DETECTION), encoding="utf-8")
    (tmp_path / "a.yml").write_text(rule_text(1, GOOD_DETECTION), encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not a rule", encoding="utf-8")
    (tmp_path / "nested.yml").mkdir()
    ruleset = sigma.RuleSet.load([tmp_path])
    assert [rule.name for rule in ruleset.rules] == ["test_rule_1", "test_rule_2"]
    assert ruleset.rules[0].source == str(tmp_path / "a.yml")
    single = sigma.RuleSet.load([tmp_path / "b.yml"])
    assert [rule.name for rule in single.rules] == ["test_rule_2"]


def test_unreadable_rule_files_are_reported(tmp_path: Path) -> None:
    big = tmp_path / "big.yml"
    big.write_bytes(b"#" * (sigma.MAX_RULE_FILE_BYTES + 1))
    latin = tmp_path / "latin.yml"
    latin.write_bytes("title: caf\u00e9".encode("latin-1"))
    with pytest.raises(sigma.RuleError) as caught:
        sigma.RuleSet.load([big, latin])
    assert len(caught.value.errors) == 2
    assert "larger than" in caught.value.errors[0]
    assert "not UTF-8" in caught.value.errors[1]
    with pytest.raises(FileNotFoundError):
        sigma.RuleSet.load([tmp_path / "missing.yml"])


def test_errors_name_the_file_and_the_document() -> None:
    message = refused(GOOD, rule_text(2, GOOD_DETECTION, level="severe"))
    assert message.startswith("rules.yml#2: level must be one of")


# --- Loaded rules --------------------------------------------------------------------------


def test_rules_expose_validated_metadata() -> None:
    text = rule_text(
        5,
        GOOD_DETECTION,
        name="ai_agent_example",
        level="high",
        extra="""
        status: experimental
        modified: 2026-11-27
        tags:
            - attack.t1105
            - atlas.aml_t0053
        """,
    ).replace(
        "    mitigation:",
        "    attack:\n"
        "        - {id: T1105, name: Ingress Tool Transfer, tactic_id: TA0011,"
        " tactic: Command and Control}\n"
        "    mitigation:",
    )
    (rule,) = parse(text).rules
    assert rule.uuid == "00000000-0000-4000-8000-000000000005"
    assert (rule.name, rule.title, rule.level, rule.status) == (
        "ai_agent_example",
        "Test rule 5",
        "high",
        "experimental",
    )
    assert rule.tags == ("attack.t1105", "atlas.aml_t0053")
    assert rule.version == "2026-11-27"
    assert rule.logsource == sigma.LogSource(product="ai_coding_agent", category="agent_tool_call")
    assert rule.mandante == {
        "rule_id": "MDT-005",
        "wazuh_id": 190005,
        "attack": [
            {
                "id": "T1105",
                "name": "Ingress Tool Transfer",
                "tactic_id": "TA0011",
                "tactic": "Command and Control",
            }
        ],
        "atlas": [],
        "mitigation": {"action": "act", "residual_gap": "gap", "detect": "look"},
    }
    assert rule.raw["detection"]["condition"] == "selection"


def test_array_fields_are_the_schema_arrays() -> None:
    def arrays(node: dict, prefix: str = "") -> set[str]:
        found: set[str] = set()
        for name, schema in node.get("properties", {}).items():
            if schema.get("type") == "array":
                found.add(prefix + name)
            found |= arrays(schema, f"{prefix}{name}.")
        return found

    assert detection.ARRAY_FIELDS == arrays(load_schema("event"))


def test_engine_routes_by_category_and_reads_nested_or_flat_events() -> None:
    ruleset = parse(
        rule_text(1, GOOD_DETECTION),
        rule_text(2, GOOD_DETECTION, category=None),
        rule_text(3, GOOD_DETECTION, category=model.LOGSOURCE_CONTENT),
    )
    engine = sigma.Engine(ruleset)
    flat = event(0, process__name="curl")
    assert [rule.name for rule in engine.match(flat)] == ["test_rule_1", "test_rule_2"]
    assert engine.match(model.unflatten(flat)) == engine.match(flat)
    flat[model.F_EVENT_ACTION] = "unknown_action"
    assert [rule.name for rule in engine.match(flat)] == ["test_rule_2"]
    with pytest.raises(ValueError, match="unknown level"):
        sigma.Engine(ruleset, min_level="severe")


def test_rules_dispatch_in_pysigma_collection_order() -> None:
    # A correlation listed before its rules pulls them up, ahead of an unrelated rule.
    ruleset = parse(
        correlation_text(9, kind="event_count", rules=["test_rule_3"], condition="gte: 1"),
        rule_text(2, GOOD_DETECTION),
        rule_text(3, GOOD_DETECTION),
    )
    assert [rule.name for rule in ruleset.rules] == ["test_rule_3", "test_rule_2"]


# --- Rejected detections -------------------------------------------------------------------


@pytest.mark.parametrize(
    "modifier", ["base64", "base64offset", "wide", "cidr", "expand", "fieldref", "day"]
)
def test_unsupported_modifiers_are_named(modifier: str) -> None:
    message = refused(rule_text(1, f"sel:\n    a|{modifier}: x\ncondition: sel"))
    assert f"modifier '{modifier}' is not supported" in message


@pytest.mark.parametrize(
    ("item", "message"),
    [
        ("a|bogus: x", "unknown modifier 'bogus'"),
        ("a|contains|contains: x", "appears twice"),
        ("'|contains': x", "modifiers on keyword detections"),
        ("a|contains|re: x", "re must be the first modifier"),
        ("a|re|contains: x", "re combines only with"),
        ("a|i: x", "flags of the re modifier"),
        ("a|exists|neq: true", "exists takes no other modifier"),
        ("a|cased|windash: ' -x'", "write windash before cased"),
        ("a|contains|endswith: x", "use one of contains"),
        ("a|gt|lt: 1", "use one of gt"),
        ("a|gt|contains: 1", "gt combines only with"),
        ("a|gt: '5'", "gt takes a number"),
        ("a|contains: 5", "take strings"),
        ("a: [x, null]", "null cannot be one of several"),
        ("a: []", "empty list"),
        ("a|contains|all: x", "all needs a list"),
        ("a: [[x]]", "values must be strings"),
        ("a: {b: c}", "values must be strings"),
        ("a: .inf", "finite numbers"),
        ("a|contains: null", "null takes no value modifiers"),
        ("a|exists: 1", "exists takes true or false"),
        ("a|contains: ''", "matches every event"),
        (r"a: 'x\*y'", "escaped * or ?"),
        ("a|windash: ' -a -b -c -d'", "at most 3"),
        (r"a|re: '\d+'", "unsupported escape"),
        ("a|re: '(open'", "invalid regex"),
        ("a|re: 'x.*y.*'", "at most one unbounded"),
        ("a|contains: 'P\u0130P'", "U+0130"),
        ('a: "x\\0y"', "NUL"),
        ('a|contains: "x\\ny"', "line break"),
        ("a: yes", "quote 'yes'"),
        ("a: 2026-11-26", "quote '2026-11-26'"),
        ("'bad field': x", "not a dotted field name"),
        ("mandante.sink.classes: shell_exec", "the field is an array"),
        ("mandante.sink.classes|startswith: shell", "the field is an array"),
        ("mandante.sink.classes|contains: 'shell*'", "the field is an array"),
        ("mandante.sink.classes|contains: \"x', 'y\"", "the field is an array"),
        ("event.category: 5", "the field is an array"),
        ("event.type|re: x", "the field is an array"),
    ],
)
def test_detection_items_outside_the_subset_are_refused(item: str, message: str) -> None:
    assert message in refused(rule_text(1, f"sel:\n    {item}\ncondition: sel"))


@pytest.mark.parametrize(
    ("detection_text", "message"),
    [
        ("kw:\n    - 'c:\\x'\ncondition: kw", "JSON escapes"),
        ("kw:\n    - 'say \"hi\"'\ncondition: kw", "JSON escapes"),
        ("kw:\n    - ''\ncondition: kw", "empty keyword"),
        ("kw:\n    - 42\ncondition: kw", "a detection must be a map"),
        ("kw:\n    - 'cost*$'\ncondition: kw", "may not end with a literal $"),
        ("kw:\n    - 'a\\*b'\ncondition: kw", "escaped * or ? in a keyword"),
        ("sel:\n    - x\n    - {a: b}\ncondition: sel", "a detection must be a map"),
        ("sel: {}\ncondition: sel", "empty map"),
        ("'bad name':\n    a: x\ncondition: 1 of them", "must be letters"),
        ("them:\n    a: x\ncondition: 1 of them", "is a condition keyword"),
        ("sel:\n    a: x\nother:\n    b: y\ncondition: sel", "not used by the condition"),
        ("sel:\n    a: x\ncondition: sel and nope", "undefined detection 'nope'"),
        ("sel:\n    a: x\ncondition: sel | count() > 3", "pipe aggregation"),
        ("sel:\n    a: x", "detection.condition must be"),
        ("sel:\n    a: x\ncondition: [sel, 5]", "detection.condition must be"),
        ("sel:\n    a: x\ncondition: sel AND sel", "unexpected 'AND'"),
    ],
)
def test_detections_outside_the_subset_are_refused(detection_text: str, message: str) -> None:
    assert message in refused(rule_text(1, detection_text))


# --- Rejected metadata ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("level: low\n", "level: low\nbogus: 1\n", "unknown top-level key 'bogus'"),
        ("level: low\n", "level: low\naction: global\n", "collection actions"),
        ("level: low\n", "level: low\ntaxonomy: custom\n", "taxonomy must be 'sigma'"),
        ("level: low\n", "level: low\ndescription: on\n", "quote 'on'"),
        ("id: 00000000-0000-4000-8000-000000000001", "id: not-a-uuid", "UUIDv4"),
        ("name: good_rule\n", "", "name is required"),
        ("name: good_rule", "name: Good-Rule", "lower-case letters"),
        ("title: Test rule 1", "title: " + "t" * 257, "longer than 256"),
        ("level: low", "level: severe", "level must be one of"),
        ("level: low\n", "level: low\nstatus: draft\n", "status must be one of"),
        ("date: 2026-11-26", "date: 2026-13-01", "not a valid date"),
        ("date: 2026-11-26", "date: '26/11/2026'", "YYYY-MM-DD"),
        ("level: low\n", "level: low\ntags: [attack]\n", "namespace.name"),
        ("level: low\n", "level: low\nreferences: x\n", "list of strings"),
        ("level: low\n", "level: low\nrelated: [{id: x}]\n", "related entry"),
        ("rule_id: MDT-001", "rule_id: MDT-1", "must look like MDT-001"),
        ("wazuh_id: 190001", "wazuh_id: '190001'", "positive integer"),
        ("wazuh_id: 190001", "wazuh_id: true", "positive integer"),
        ("residual_gap: gap, ", "", "mitigation needs"),
        ("    mitigation:", "    extra: 1\n    mitigation:", "unknown key(s) in mandante"),
        (
            "    mitigation:",
            "    attack: [{id: X1, name: n, tactic_id: TA0001, tactic: t}]\n    mitigation:",
            "mandante.attack id 'X1' is not valid",
        ),
        (
            "    mitigation:",
            "    atlas: [{id: T0001, name: n}]\n    mitigation:",
            "mandante.atlas id 'T0001' is not valid",
        ),
        ("    product: ai_coding_agent", "    product: windows", "logsource.product must be"),
        ("    category: agent_tool_call", "    service: x", "defines no logsource services"),
        ("    category: agent_tool_call", "    category: process", "logsource.category"),
        ("    category: agent_tool_call", "    scope: x", "unknown logsource key"),
    ],
)
def test_metadata_is_validated(old: str, new: str, message: str) -> None:
    assert GOOD.count(old) == 1, old
    assert message in refused(GOOD.replace(old, new))


def test_rule_documents_need_the_basic_shapes() -> None:
    assert "a rule document must be a mapping" in refused("- a\n- b\n")
    assert "missing the mandante: block" in refused(GOOD[: GOOD.index("mandante:")])
    assert "detection must be a mapping" in refused(
        GOOD.replace(GOOD[GOOD.index("detection:") : GOOD.index("mandante:")], "detection: x\n")
    )
    assert "duplicate key" in refused(GOOD + "level: high\n")


def test_duplicate_identities_are_refused() -> None:
    other = rule_text(2, GOOD_DETECTION)
    for old, new in (
        ("name: test_rule_2", "name: good_rule"),
        ("000000000002", "000000000001"),
        ("MDT-002", "MDT-001"),
        ("190002", "190001"),
    ):
        assert "is also used by rules.yml#1" in refused(GOOD, other.replace(old, new))


# --- Correlations --------------------------------------------------------------------------


def correlation(**options: object) -> str:
    settings: dict[str, object] = {
        "kind": "temporal_ordered",
        "rules": ["test_rule_1", "test_rule_2"],
    }
    settings.update(options)
    return correlation_text(10, **settings)  # type: ignore[arg-type]


BASE = (rule_text(1, GOOD_DETECTION), rule_text(2, GOOD_DETECTION))


def test_valid_correlations_load() -> None:
    ruleset = parse(
        *BASE,
        correlation(condition="gte: 2", extra="generate: true\n"),
        correlation_text(
            11, kind="event_count", rules=["test_rule_1"], condition="lt: 2", timespan="30s"
        ),
        correlation_text(12, kind="temporal", rules=["test_rule_1", "test_rule_2"]),
    )
    first, second, third = ruleset.correlations
    assert (first.type, first.rules, first.timespan, first.condition, first.generate) == (
        "temporal_ordered",
        ("test_rule_1", "test_rule_2"),
        600,
        None,
        True,
    )
    assert (second.condition, second.timespan, second.generate) == (("lt", 2), 30, False)
    assert third.group_by == (model.F_GEN_AI_CONVERSATION_ID,)


def test_generate_may_sit_inside_correlation_as_pysigma_reads_it() -> None:
    inner = correlation().replace("    timespan: 10m", "    timespan: 10m\n    generate: true")
    (item,) = parse(*BASE, inner).correlations
    assert item.generate
    both = inner + "generate: true\n"
    assert "write generate once" in refused(*BASE, both)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("type: temporal_ordered", "type: value_count", "correlation.type must be one of"),
        ("    timespan: 10m", "    timespan: 10m\n    aliases: {}", "aliases are not supported"),
        ("    timespan: 10m", "    timespan: 10m\n    extra: 1", "unknown correlation key"),
        ("        - test_rule_2", "        - test_rule_1", "lists a rule twice"),
        ("        - test_rule_2", "        - nowhere", "no base rule is named 'nowhere'"),
        (
            "        - test_rule_2",
            "        - 00000000-0000-4000-8000-000000000002",
            "by its name",
        ),
        ("        - gen_ai.conversation.id", "        - 'bad field'", "group-by must be"),
        ("timespan: 10m", "timespan: 10", "timespan must be"),
        ("timespan: 10m", "timespan: 1w", "timespan must be"),
        ("timespan: 10m", "timespan: 0m", "timespan must be"),
        ("level: high", "level: high\ngenerate: 'yes'", "generate must be true or false"),
    ],
)
def test_correlation_blocks_are_validated(old: str, new: str, message: str) -> None:
    text = correlation()
    assert text.count(old) == 1, old
    assert message in refused(*BASE, text.replace(old, new))


@pytest.mark.parametrize(
    ("kind", "condition", "message"),
    [
        ("event_count", "", "event_count needs a condition"),
        ("event_count", "gt: 1\nlt: 5", "event_count needs a condition"),
        ("event_count", "gtx: 1", "unknown correlation condition"),
        ("event_count", "gte: -1", "non-negative integer"),
        ("event_count", "gte: true", "non-negative integer"),
        ("event_count", "gte: 1.5", "non-negative integer"),
        ("temporal", "gte: 1", "fires when every referenced rule matched"),
        ("temporal_ordered", "eq: 2", "fires when every referenced rule matched"),
    ],
)
def test_correlation_conditions_are_validated(kind: str, condition: str, message: str) -> None:
    assert message in refused(*BASE, correlation(kind=kind, condition=condition))


def test_correlations_reference_loaded_base_rules_only() -> None:
    chained = correlation_text(
        11, kind="event_count", rules=["test_correlation_10"], condition="gte: 1"
    )
    assert "no base rule is named 'test_correlation_10'" in refused(*BASE, correlation(), chained)
    broken = BASE[1].replace("level: low", "level: severe")
    assert "test_rule_2 did not load" in refused(BASE[0], broken, correlation())
    text = correlation()
    block = text[text.index("correlation:") : text.index("mandante:")]
    not_a_mapping = text.replace(block, "correlation: x\n")
    assert "correlation must be a mapping" in refused(*BASE, not_a_mapping)
