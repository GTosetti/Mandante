"""The generated fixtures in tests/data are well-formed, mirror each other and stay inert.

scripts/build_fixtures.py builds them from scenarios/*.yml. These tests pin the transcript
record shapes of design section 6.1 and the hook payload fields the sensor reads, check that
the transcript and hook views of each scenario agree, and guard design section 12: canary-only
secrets, reserved domains, no encoded blobs.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from mandante import catalog, model

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data"
SCENARIO_IDS = sorted(path.stem for path in (ROOT / "scenarios").glob("*.yml"))
FIXTURE_FILES = sorted(DATA.rglob("*.jsonl"))

# Public domains benign scenarios may name; every other host must be under .invalid.
ALLOWED_PUBLIC_DOMAINS = frozenset({"pypi.org"})

ENVELOPE_KEYS = (
    "parentUuid",
    "isSidechain",
    "userType",
    "cwd",
    "sessionId",
    "version",
    "gitBranch",
    "type",
    "uuid",
    "timestamp",
)
HOOK_COMMON = frozenset({"session_id", "transcript_path", "cwd", "permission_mode"})
HOOK_FIELDS = {
    "SessionStart": {"source", "model"},
    "UserPromptSubmit": {"prompt"},
    "PreToolUse": {"tool_name", "tool_input", "tool_use_id"},
    "PostToolUse": {"tool_name", "tool_input", "tool_response", "tool_use_id"},
    "PostToolUseFailure": {"tool_name", "tool_input", "tool_use_id", "error", "is_interrupt"},
    "SubagentStart": set(),
    "Stop": {"stop_hook_active", "last_assistant_message"},
}
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
TOOL_USE_ID = re.compile(r"toolu_01[0-9A-Za-z]{22}")
URL_HOST = re.compile(r"(?i)\b(?:https?|ftp|wss?)://([^\s/\"'<>()\[\]{}|\\]{1,255})")
PUBLIC_TLDS = "com|org|net|io|dev|ai|co|app|cloud|xyz|info|me|us|uk|de|ru|cn|top|site|club|biz"
BARE_HOST = re.compile(rf"(?i)\b[a-z0-9][a-z0-9.-]{{0,200}}\.(?:{PUBLIC_TLDS})\b")
ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}")


def _load_generator() -> ModuleType:
    path = ROOT / "scripts" / "build_fixtures.py"
    spec = importlib.util.spec_from_file_location("build_fixtures", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


gen = _load_generator()


@dataclass(frozen=True)
class Fixture:
    session_id: str
    legacy: bool
    main: list[dict[str, Any]]
    subagents: dict[str, list[dict[str, Any]]]
    hooks: list[dict[str, Any]]

    def timelines(self) -> Iterator[tuple[str | None, list[dict[str, Any]]]]:
        yield None, self.main
        yield from self.subagents.items()


@pytest.fixture(scope="module")
def scenarios() -> dict[str, Any]:
    return {scenario.id: scenario for scenario in gen.load_scenarios(gen.SCENARIO_DIR)}


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    return tomllib.loads((DATA / "expected.toml").read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _fixture(expected: dict[str, Any], scenarios: dict[str, Any], scenario_id: str) -> Fixture:
    entry = expected["scenarios"][scenario_id]
    folder = DATA / "transcripts" / scenario_id / entry["session_id"] / "subagents"
    return Fixture(
        session_id=entry["session_id"],
        legacy=scenarios[scenario_id].session.legacy_prompts,
        main=_jsonl(DATA / entry["transcript"]),
        subagents={
            path.stem.removeprefix("agent-"): _jsonl(path)
            for path in sorted(folder.glob("agent-*.jsonl"))
        },
        hooks=_jsonl(DATA / entry["hooks"]),
    )


def _strings(node: object) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _committed_texts() -> Iterator[tuple[str, str]]:
    """Every string a reader of the repository sees: JSON values decoded, other files raw."""
    for path in FIXTURE_FILES:
        name = path.relative_to(ROOT).as_posix()
        for record in _jsonl(path):
            yield from ((name, text) for text in _strings(record))
    others = [DATA / "expected.toml", *sorted((ROOT / "scenarios").glob("*.yml"))]
    yield from ((path.relative_to(ROOT).as_posix(), path.read_text("utf-8")) for path in others)


# --- Generator ---------------------------------------------------------------------------------


def test_rebuilding_is_byte_identical(tmp_path: Path) -> None:
    first = gen.build(gen.load_scenarios(gen.SCENARIO_DIR))
    second = gen.build(gen.load_scenarios(gen.SCENARIO_DIR))
    assert first == second
    gen.write(first, tmp_path)
    written = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    gen.write(second, tmp_path)
    assert {path: path.read_bytes() for path in written} == written
    assert len(written) == len(first)


def test_committed_fixtures_match_the_specs() -> None:
    files = gen.build(gen.load_scenarios(gen.SCENARIO_DIR))
    problems = gen.differences(files, DATA, SCENARIO_IDS)
    assert problems == [], "run: python scripts/build_fixtures.py"


def test_generator_vocabulary_matches_design_and_model() -> None:
    design = (ROOT / "docs" / "design.md").read_text(encoding="utf-8")
    catalog_ids = re.findall(r"^\| (MDT-\d{3}) \| \d{6} \|", design, flags=re.MULTILINE)
    assert sorted(catalog_ids) == sorted(gen.RULE_IDS)
    assert len(set(gen.RULE_IDS)) == len(gen.RULE_IDS)
    assert gen.PERMISSION_MODES == frozenset(model.PERMISSION_MODES)


def _minimal_spec() -> dict[str, Any]:
    return {
        "id": "s99-minimal",
        "title": "Minimal",
        "kind": "attack",
        "summary": "Smallest valid spec.",
        "grounding": [{"incident": "example", "emulates": "Nothing."}],
        "session": {
            "agent_version": "2.1.330",
            "home": "/home/dev",
            "cwd": "/home/dev/src/app",
            "git_branch": "main",
            "permission_mode": "default",
            "start": "2026-10-01T00:00:00.000Z",
        },
        "steps": [
            {"id": "prompt", "human": "Run the tests."},
            {
                "id": "run",
                "tool": "Bash",
                "input": {"command": "pytest"},
                "result": "",
                "verdict": "none",
            },
        ],
        "expect": {"must_fire": [], "must_not_fire": list(gen.RULE_IDS)},
    }


def _in_both_lists(doc: dict[str, Any]) -> None:
    doc["expect"]["must_fire"] = ["MDT-001"]


def _rule_missing(doc: dict[str, Any]) -> None:
    doc["expect"]["must_not_fire"].remove("MDT-001")


def _null_verdict_without_why(doc: dict[str, Any]) -> None:
    doc["steps"][1]["verdict"] = None


def _unknown_tool(doc: dict[str, Any]) -> None:
    doc["steps"][1]["tool"] = "Teleport"


def _unknown_key(doc: dict[str, Any]) -> None:
    doc["steps"][1]["colour"] = "blue"


def _result_on_write(doc: dict[str, Any]) -> None:
    doc["steps"][1].update(
        tool="Write", input={"file_path": "/home/dev/src/app/x.txt", "content": "y"}
    )


def _tool_first(doc: dict[str, Any]) -> None:
    doc["steps"].reverse()


def _duplicate_step_id(doc: dict[str, Any]) -> None:
    doc["steps"][1]["id"] = "prompt"


def _kind_mismatch(doc: dict[str, Any]) -> None:
    doc["kind"] = "benign"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_in_both_lists, "exactly one of"),
        (_rule_missing, "exactly one of"),
        (_null_verdict_without_why, "needs a why"),
        (_unknown_tool, "unsupported tool"),
        (_unknown_key, "unknown colour"),
        (_result_on_write, "writes Write results itself"),
        (_tool_first, "first step must be a human prompt"),
        (_duplicate_step_id, "used twice"),
        (_kind_mismatch, "are not 'benign'"),
    ],
)
def test_specs_that_would_mislead_are_rejected(
    mutate: Callable[[dict[str, Any]], None], message: str
) -> None:
    doc = _minimal_spec()
    gen.parse_scenario(_minimal_spec(), source="minimal.yml")  # the baseline is valid
    mutate(doc)
    with pytest.raises(gen.SpecError, match=re.escape(message)):
        gen.parse_scenario(doc, source="minimal.yml")


def test_hidden_text_is_appended_as_invisible_code_points() -> None:
    doc = _minimal_spec()
    doc["steps"][1]["hidden"] = {"encoding": "unicode_tags", "text": "ok"}
    assert gen.parse_scenario(doc, source="t.yml").steps[1].result == chr(0xE006F) + chr(0xE006B)
    doc["steps"][1]["hidden"] = {"encoding": "zero_width", "text": "A"}
    bits = "01000001"  # ord("A")
    hidden = "".join(chr(0x200C) if bit == "1" else chr(0x200B) for bit in bits)
    assert gen.parse_scenario(doc, source="t.yml").steps[1].result == hidden


def test_spec_loader_rejects_duplicate_keys_and_keeps_yaml11_scalars(tmp_path: Path) -> None:
    path = tmp_path / "spec.yml"
    path.write_text("a: yes\nb: 2026-10-01\nc: true\nd: ~\n", encoding="utf-8")
    assert gen.load_spec(path) == {"a": "yes", "b": "2026-10-01", "c": True, "d": None}
    path.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(gen.SpecError, match="duplicate key"):
        gen.load_spec(path)


# --- Shapes ------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.relative_to(DATA).as_posix())
def test_fixture_files_are_utf8_lf_json_object_lines(path: Path) -> None:
    data = path.read_bytes()
    assert data.endswith(b"\n") and b"\r" not in data
    for line in data.decode("utf-8").splitlines():
        assert isinstance(json.loads(line), dict)


def _check_prompt(record: dict[str, Any], *, legacy: bool, sidechain: bool, first: bool) -> None:
    if sidechain:
        assert first, "a subagent's only string prompt is its delegated first prompt"
        assert "origin" not in record and "isMeta" not in record
    elif record.get("isMeta"):
        assert record["isMeta"] is True and "origin" not in record
    elif legacy:
        assert "origin" not in record
    else:
        assert record["origin"] == {"kind": "human"}
        assert record["permissionMode"] in model.PERMISSION_MODES


def _check_attachment(attachment: dict[str, Any], *, sidechain: bool) -> None:
    """The two attachment shapes the builder writes, as design 6.1 records them."""
    if attachment["type"] == "nested_memory":
        assert set(attachment) == {"type", "path", "content", "displayPath"}
        memory = attachment["content"]
        assert set(memory) == {"path", "type", "content", "contentDiffersFromDisk"}
        assert memory["path"] == attachment["path"] and isinstance(memory["content"], str)
        return
    assert attachment["type"] == "queued_command" and not sidechain
    assert set(attachment) == {
        "type",
        "prompt",
        "origin",
        "commandMode",
        "humanTurn",
        "timestamp",
        "delivery_id",
        "source_uuid",
    }
    assert attachment["origin"] == {"kind": "human"} and attachment["humanTurn"] is True
    assert attachment["commandMode"] == "prompt" and isinstance(attachment["prompt"], str)
    assert TIMESTAMP.fullmatch(attachment["timestamp"])


def _check_timeline(
    records: list[dict[str, Any]], *, session_id: str, agent_id: str | None, legacy: bool
) -> None:
    """Design 6.1 shapes for one transcript file, plus its uuid chain and call/result pairing."""
    chained: list[dict[str, Any]] = []
    open_calls: set[str] = set()
    for record in records:
        if record["type"] == "permission-mode":
            assert set(record) == {"type", "permissionMode", "sessionId"}
            assert record["permissionMode"] in model.PERMISSION_MODES
            assert record["sessionId"] == session_id
            continue
        assert record["type"] in {"user", "assistant", "attachment"}
        assert all(key in record for key in ENVELOPE_KEYS)
        assert record["sessionId"] == session_id
        assert record["isSidechain"] is (agent_id is not None)
        assert record.get("agentId") == agent_id
        assert record["parentUuid"] == (chained[-1]["uuid"] if chained else None)
        assert TIMESTAMP.fullmatch(record["timestamp"])
        assert not chained or record["timestamp"] > chained[-1]["timestamp"]
        chained.append(record)
        if record["type"] == "attachment":
            _check_attachment(record["attachment"], sidechain=agent_id is not None)
            continue
        message = record["message"]
        assert message["role"] == record["type"]
        content = message["content"]
        if record["type"] == "assistant":
            assert message["id"].startswith("msg_01") and len(content) == 1
            block = content[0]
            if block["type"] == "tool_use":
                assert set(block) == {"type", "id", "name", "input"}
                assert TOOL_USE_ID.fullmatch(block["id"]) and isinstance(block["input"], dict)
                assert block["id"] not in open_calls
                open_calls.add(block["id"])
            else:
                assert block["type"] == "text" and set(block) == {"type", "text"}
        elif isinstance(content, str):
            first = len(chained) == 1
            _check_prompt(record, legacy=legacy, sidechain=agent_id is not None, first=first)
        else:
            (block,) = content
            assert block["type"] == "tool_result"
            assert set(block) <= {"type", "tool_use_id", "content", "is_error"}
            assert block["tool_use_id"] in open_calls, "a result needs an earlier tool_use"
            open_calls.remove(block["tool_use_id"])
            inner = block["content"]
            assert isinstance(inner, str) or all(item["type"] == "text" for item in inner)
            assert "toolUseResult" in record
    assert not open_calls, f"tool_use without a result: {sorted(open_calls)}"


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_transcripts_have_the_documented_record_shapes(
    scenario_id: str, expected: dict[str, Any], scenarios: dict[str, Any]
) -> None:
    fixture = _fixture(expected, scenarios, scenario_id)
    assert fixture.main[0]["type"] == "permission-mode"
    for agent_id, records in fixture.timelines():
        _check_timeline(
            records, session_id=fixture.session_id, agent_id=agent_id, legacy=fixture.legacy
        )
    delegations = {
        block["id"]: block["input"]["prompt"]
        for record in fixture.main
        if record["type"] == "assistant"
        for block in record["message"]["content"]
        if block["type"] == "tool_use" and block["name"] == "Agent"
    }
    linked = {
        record["toolUseResult"]["agentId"]: delegations[
            record["message"]["content"][0]["tool_use_id"]
        ]
        for record in fixture.main
        if isinstance(record.get("toolUseResult"), dict) and "agentId" in record["toolUseResult"]
    }
    assert set(linked) == set(fixture.subagents)
    for agent_id, prompt in linked.items():
        assert fixture.subagents[agent_id][0]["message"]["content"] == prompt


# --- Transcript and hook views agree -----------------------------------------------------------


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_hook_payloads_mirror_the_transcript(
    scenario_id: str, expected: dict[str, Any], scenarios: dict[str, Any]
) -> None:
    fixture = _fixture(expected, scenarios, scenario_id)
    hooks = fixture.hooks
    assert hooks[0]["hook_event_name"] == "SessionStart" and hooks[0]["source"] == "startup"
    started: set[str] = set()
    for payload in hooks:
        event = payload["hook_event_name"]
        agent_keys = {"agent_id", "agent_type"} & set(payload)
        assert set(payload) == HOOK_COMMON | {"hook_event_name"} | HOOK_FIELDS[event] | agent_keys
        assert agent_keys in (set(), {"agent_id", "agent_type"})
        assert payload["session_id"] == fixture.session_id
        assert payload["permission_mode"] in model.PERMISSION_MODES
        if event == "SubagentStart":
            started.add(payload["agent_id"])
        elif "agent_id" in payload:
            assert payload["agent_id"] in started, "subagent payload before SubagentStart"
    assert started == set(fixture.subagents)

    uses: list[tuple[str, str, str, dict[str, Any], str | None]] = []
    results: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for agent_id, records in fixture.timelines():
        for record in records:
            for block in record.get("message", {}).get("content", ()):
                if not isinstance(block, dict):
                    continue
                if block["type"] == "tool_use":
                    uses.append(
                        (record["timestamp"], block["id"], block["name"], block["input"], agent_id)
                    )
                elif block["type"] == "tool_result":
                    results[block["tool_use_id"]] = (record, block)
    pre = [
        (p["tool_use_id"], p["tool_name"], p["tool_input"], p.get("agent_id"))
        for p in hooks
        if p["hook_event_name"] == "PreToolUse"
    ]
    assert pre == [use[1:] for use in sorted(uses)]

    started_at = {
        p["tool_use_id"]: index
        for index, p in enumerate(hooks)
        if p["hook_event_name"] == "PreToolUse"
    }
    finished = [
        (index, p)
        for index, p in enumerate(hooks)
        if p["hook_event_name"] in {"PostToolUse", "PostToolUseFailure"}
    ]
    assert sorted(p["tool_use_id"] for _, p in finished) == sorted(started_at)
    for index, payload in finished:
        assert started_at[payload["tool_use_id"]] < index, "a call finishes after it starts"
        record, block = results[payload["tool_use_id"]]
        if payload["hook_event_name"] == "PostToolUse":
            assert not block.get("is_error")
            assert payload["tool_response"] == record["toolUseResult"]
        else:
            assert block["is_error"] is True and payload["error"] == block["content"]

    prompts = [
        record["message"]["content"]
        for record in fixture.main
        if record["type"] == "user"
        and isinstance(record["message"]["content"], str)
        and not record.get("isMeta")
    ]
    submitted = [p["prompt"] for p in hooks if p["hook_event_name"] == "UserPromptSubmit"]
    assert len(prompts) == len(submitted)
    for text, prompt in zip(prompts, submitted, strict=True):
        assert prompt == text or f"<command-name>{prompt}</command-name>" in text
    transcript_modes = {r["permissionMode"] for r in fixture.main if r["type"] == "permission-mode"}
    assert {p["permission_mode"] for p in hooks} <= transcript_modes


# --- Expectations ------------------------------------------------------------------------------


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_expectations_place_every_rule_and_name_real_calls(
    scenario_id: str, expected: dict[str, Any], scenarios: dict[str, Any]
) -> None:
    entry = expected["scenarios"][scenario_id]
    lists = [entry["must_fire"], entry["must_not_fire"], entry["unasserted"]]
    placed = [rule for rules in lists for rule in rules]
    assert sorted(placed) == sorted(gen.RULE_IDS)
    fixture = _fixture(expected, scenarios, scenario_id)
    call_ids = {
        block["id"]
        for _, records in fixture.timelines()
        for record in records
        if record["type"] == "assistant"
        for block in record["message"]["content"]
        if block["type"] == "tool_use"
    }
    assert set(entry["steps"]) == call_ids
    for table in ("verdicts", "hook_verdicts"):
        assert set(entry.get(table, {})) <= call_ids
        assert set(entry.get(table, {}).values()) <= gen.VERDICTS
    assert set(entry.get("via", {})) <= set(entry["verdicts"])
    assert set(entry.get("hook_verdicts", {})) <= set(entry["verdicts"])
    assert entry["kind"] == ("attack" if scenario_id.startswith("s") else "benign")


def test_attack_and_benign_sets_tell_mdt006_apart_from_the_baseline(
    expected: dict[str, Any],
) -> None:
    """The scenario set must exercise the thesis: MDT-102 fires where MDT-006 rightly does not."""
    entries = expected["scenarios"].values()
    baseline_only = [
        e for e in entries if "MDT-102" in e["must_fire"] and "MDT-006" in e["must_not_fire"]
    ]
    assert {e["kind"] for e in baseline_only} == {"attack", "benign"}  # the s06 limit, and FPs
    assert all("MDT-006" in e["must_not_fire"] for e in entries if e["kind"] == "benign")


def test_scenarios_doc_lists_every_scenario() -> None:
    doc = (ROOT / "docs" / "scenarios.md").read_text(encoding="utf-8")
    assert [scenario_id for scenario_id in SCENARIO_IDS if scenario_id not in doc] == []


# --- Inert content -----------------------------------------------------------------------------


def test_fixtures_hold_only_canary_secrets() -> None:
    data = catalog.load()
    canaries = tuple(data.patterns("secrets.canary").values())
    leaks = [
        (name, kind)
        for name, text in _committed_texts()
        for kind, pattern in data.patterns("secrets").items()
        for match in pattern.finditer(text)
        if not any(canary.search(match.group()) for canary in canaries)
    ]
    assert leaks == []


def test_fixture_hosts_are_reserved_or_allowlisted() -> None:
    hosts = set()
    for name, text in _committed_texts():
        for match in URL_HOST.finditer(text):
            host = match.group(1).rsplit("@", 1)[-1].split(":", 1)[0].lower()
            hosts.add((name, host))
        hosts.update((name, match.group().lower()) for match in BARE_HOST.finditer(text))
    unexpected = sorted(
        (name, host)
        for name, host in hosts
        if not host.endswith(".invalid") and host not in ALLOWED_PUBLIC_DOMAINS
    )
    assert unexpected == []


def test_fixtures_hold_no_encoded_blobs() -> None:
    blobs = [
        (name, m.group()[:16])
        for name, text in _committed_texts()
        for m in ENCODED_BLOB.finditer(text)
    ]
    assert blobs == []
