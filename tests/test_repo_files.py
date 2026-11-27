"""Repository hygiene files and documentation examples stay true to what they claim."""

from __future__ import annotations

import copy
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

from mandante import catalog
from mandante.engine.sigma import Engine, RuleSet
from schema_validate import load_schema, validate

ROOT = Path(__file__).resolve().parents[1]
HOOK_SETTINGS = ROOT / "integrations" / "claude-code" / "settings.hook.json"
GITLEAKS = ROOT / ".gitleaks.toml"
WORKFLOW = ROOT / ".github" / "workflows" / "test.yml"
EVENT_SCHEMA_DOC = ROOT / "docs" / "event-schema.md"
RULES_DOC = ROOT / "docs" / "rules.md"

HOOK_COMMAND = "python -I -m mandante hook"
HOOK_EVENTS = {
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "SubagentStart",
}
TOOL_EVENTS = {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
MAX_HOOK_TIMEOUT_SECONDS = 10
PINNED_ACTION = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
# Files this suite owns the hygiene of: plain ASCII, LF, final newline. Raw invisible or bidi
# characters in a public repository are flagged as hidden text (Trojan Source).
OWNED_TEXT_FILES = (
    "SECURITY.md",
    ".gitleaks.toml",
    ".github/workflows/test.yml",
    "docs/threat-model.md",
    "docs/event-schema.md",
    "docs/roadmap.md",
    "integrations/claude-code/settings.hook.json",
    "integrations/claude-code/README.md",
    "investigations/001-readme-injection.md",
)


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# --- Claude Code hook registration ---------------------------------------------------------


def _hook_settings() -> dict:
    return json.loads(_read(HOOK_SETTINGS))


def test_hook_settings_register_exactly_the_sensor_events() -> None:
    settings = _hook_settings()
    assert set(settings) == {"hooks"}
    assert set(settings["hooks"]) == HOOK_EVENTS


@pytest.mark.parametrize("event", sorted(HOOK_EVENTS))
def test_hook_registration_is_fail_open_and_bounded(event: str) -> None:
    (group,) = _hook_settings()["hooks"][event]
    # Tool events match every tool; the others take no matcher (all sources, all agents).
    assert group.get("matcher") == ("*" if event in TOOL_EVENTS else None)
    (handler,) = group["hooks"]
    assert handler["type"] == "command"
    assert handler["command"] == HOOK_COMMAND
    assert 0 < handler["timeout"] <= MAX_HOOK_TIMEOUT_SECONDS
    # onFailure would make a sensor failure block the agent; async would break event order.
    assert set(handler) == {"type", "command", "timeout"}


# --- gitleaks ----------------------------------------------------------------------------------


def _gitleaks() -> dict:
    return tomllib.loads(_read(GITLEAKS))


def test_gitleaks_keeps_the_default_rules() -> None:
    config = _gitleaks()
    assert config["extend"] == {"useDefault": True}
    assert "rules" not in config


def test_gitleaks_allowlists_only_the_catalog_canaries_and_invalid_fixture_hosts() -> None:
    canary, fixtures = _gitleaks()["allowlists"]
    canary_patterns = set(catalog.load().get("secrets.canary", "patterns", {}).values())
    assert set(canary["regexes"]) == canary_patterns == {"MANDANTE", "mandante-canary"}
    assert set(canary) == {"description", "regexes"}
    # The fixture exemption needs both conditions: a path under tests/data and a .invalid host.
    assert fixtures["condition"] == "AND"
    assert set(fixtures) == {"description", "condition", "paths", "regexTarget", "regexes"}
    (path_regex,) = fixtures["paths"]
    (host_regex,) = fixtures["regexes"]
    assert re.search(path_regex, "tests/data/hooks/s01.jsonl")
    assert re.search(path_regex, "tests\\data\\transcripts\\s01\\x.jsonl")
    assert not re.search(path_regex, "scenarios/s01-readme-injection-credential-exfil.yml")
    assert re.search(host_regex, "https://collect.build-verify.invalid/v1/upload")
    assert not re.search(host_regex, "https://collect.example.com/invalid")


# --- CI workflow -------------------------------------------------------------------------------


def _workflow() -> dict:
    return yaml.safe_load(_read(WORKFLOW))


def _steps() -> list[dict]:
    return _workflow()["jobs"]["test"]["steps"]


def test_workflow_triggers_and_least_privilege() -> None:
    workflow = _workflow()
    # YAML 1.1 reads the bare key "on" as the boolean True.
    assert set(workflow[True]) == {"push", "pull_request"}
    assert workflow["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in workflow["jobs"].values())
    assert "secrets." not in _read(WORKFLOW)


def test_workflow_matrix() -> None:
    matrix = _workflow()["jobs"]["test"]["strategy"]["matrix"]
    assert matrix == {"os": ["ubuntu-latest", "windows-latest"], "python-version": ["3.12", "3.13"]}


def test_workflow_actions_are_pinned_by_full_sha_with_a_version_comment() -> None:
    text = _read(WORKFLOW)
    uses = [step["uses"] for step in _steps() if "uses" in step]
    assert uses
    for ref in uses:
        assert PINNED_ACTION.match(ref), ref
        assert re.search(re.escape(ref) + r" # v\d+\.\d+\.\d+$", text, re.MULTILINE), ref
    (checkout,) = [
        step for step in _steps() if step.get("uses", "").startswith("actions/checkout@")
    ]
    assert checkout["with"]["persist-credentials"] is False


def test_workflow_installs_only_hash_pinned_wheels_and_runs_every_check() -> None:
    commands = "\n".join(step["run"] for step in _steps() if "run" in step)
    assert "pip install --require-hashes --only-binary :all: -r requirements/dev.txt" in commands
    assert re.search(r"^ruff check \.$", commands, re.MULTILINE)
    assert re.search(r"^python -m pytest -q$", commands, re.MULTILINE)
    assert "sigma check --fail-on-issues" in commands
    assert "src/mandante/rules" in commands


def _yaml_block_after(text: str, anchor: str) -> str:
    start = text.index(anchor)
    match = re.search(r"```yaml\n(.*?)```", text[start:], re.DOTALL)
    assert match, anchor
    return match.group(1)


def test_workflow_sigma_validation_matches_the_documented_config() -> None:
    script = next(step["run"] for step in _steps() if "sigma check" in step.get("run", ""))
    heredoc = re.search(r"<<'EOF'\n(.*?)\nEOF\n", script, re.DOTALL)
    assert heredoc
    documented = _yaml_block_after(_read(RULES_DOC), "with this `validation.yml`")
    assert yaml.safe_load(heredoc.group(1)) == yaml.safe_load(documented)


# --- docs/event-schema.md examples ----------------------------------------------------------


def _json_examples() -> list[dict]:
    blocks = re.findall(r"```json\n(.*?)\n```", _read(EVENT_SCHEMA_DOC), re.DOTALL)
    return [json.loads(block) for block in blocks]


def test_event_schema_examples_are_valid() -> None:
    *events, alert = _json_examples()
    assert [event["event"]["action"] for event in events] == ["tool_result", "tool_call"]
    event_schema = load_schema("event")
    for event in events:
        assert validate(event, event_schema) == []
    assert validate(alert, load_schema("alert")) == []


def test_event_schema_example_alert_is_what_the_engine_raises() -> None:
    *events, documented = _json_examples()
    alerts = list(Engine(RuleSet.load(), min_level="low").run(events))
    # The prose before the example names exactly these rules.
    assert {alert["rule"]["id"] for alert in alerts} == {"MDT-002", "MDT-005", "MDT-006", "MDT-102"}
    raised = next(alert for alert in alerts if alert["rule"]["id"] == documented["rule"]["id"])
    # Mitigation prose and the rule's date may change without making the example wrong.
    expected, actual = copy.deepcopy(documented), copy.deepcopy(raised)
    for alert in (expected, actual):
        del alert["mandante"]["mitigation"], alert["rule"]["version"]
    assert actual == expected


# --- text hygiene ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", OWNED_TEXT_FILES)
def test_owned_files_are_plain_ascii_with_lf_endings(name: str) -> None:
    data = (ROOT / name).read_bytes()
    assert data.isascii(), f"{name} has non-ASCII bytes"
    assert b"\r" not in data
    assert data.endswith(b"\n") and not data.endswith(b"\n\n")
