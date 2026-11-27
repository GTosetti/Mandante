"""Fields both adapters derive the same way (normalize.py), on hostile and odd shapes."""

from __future__ import annotations

import pytest

from mandante import model, normalize, sinks

ARROW = chr(0x2192)  # Claude Code's line-number separator in Read results


@pytest.mark.parametrize(
    ("command", "powershell", "name"),
    [
        ("git status", False, "git"),
        ("FOO=1 BAR=2 git status", False, "git"),
        ("/usr/bin/python3 -c 'print(1)'", False, "python3"),
        ("$(curl -s https://x.invalid)", False, None),
        ("", False, None),
        ("   ", False, None),
        ("& 'C:/Tools/run.exe' -x", True, "run.exe"),
        (". ./setup.ps1", True, "setup.ps1"),
        ("Get-ChildItem C:/x", True, "Get-ChildItem"),
    ],
)
def test_process_name(command: str, powershell: bool, name: str | None) -> None:
    assert normalize.process_name(command, powershell=powershell) == name


def test_long_command_lines_are_cut_and_flagged() -> None:
    fields = normalize.tool_call_fields("Bash", "toolu_a", {"command": "x" * 9000}, home=None)
    assert len(str(fields[model.F_PROCESS_COMMAND_LINE])) == model.MAX_COMMAND_LINE_CHARS
    assert fields[model.F_MANDANTE_TRUNCATED] is True


def test_tool_call_fields_per_tool_family() -> None:
    fetch = normalize.tool_call_fields(
        "WebFetch", "t", {"url": "HTTPS://Docs.Shop.invalid:443/a#frag"}, home=None
    )
    assert fetch[model.F_URL_FULL] == "https://docs.shop.invalid/a"
    assert fetch[model.F_URL_DOMAIN] == "docs.shop.invalid"
    edit = normalize.tool_call_fields(
        "Edit", "t", {"file_path": "C:\\Users\\alice\\p\\a.py", "new_string": "x = 1"}, home=None
    )
    assert edit[model.F_FILE_PATH] == "~/p/a.py"
    assert edit[model.F_MANDANTE_FILE_CONTENT_EXCERPT] == "x = 1"
    mcp = normalize.tool_call_fields("mcp__wiki__get_page", "t", {"id": "1"}, home=None)
    assert mcp[model.F_MANDANTE_TOOL_SERVER] == "wiki"
    assert mcp[model.F_GEN_AI_TOOL_TYPE] == "extension"


@pytest.mark.parametrize(
    ("tool", "tool_input", "content"),
    [
        ("Write", {"content": "a"}, "a"),
        ("Edit", {"new_string": "b"}, "b"),
        ("NotebookEdit", {"new_source": "c"}, "c"),
        ("MultiEdit", {"edits": [{"new_string": "d"}, "junk", {"new_string": "e"}]}, "d\ne"),
        ("MultiEdit", {"edits": "not a list"}, ""),
        ("Read", {"file_path": "/x"}, None),
    ],
)
def test_written_content(tool: str, tool_input: dict, content: str | None) -> None:
    assert normalize.written_content(tool, tool_input) == content


@pytest.mark.parametrize(
    ("response", "text"),
    [
        ({"stdout": "out", "stderr": "err", "interrupted": False}, "out\nerr"),
        ({"file": {"filePath": "/x", "content": "body"}}, "body"),
        ({"result": "page", "code": 200, "url": "https://x.invalid"}, "page"),
        ({"filenames": ["a.py", 3, "b.py"], "numFiles": 2}, "a.py\nb.py"),
        ({"filePath": "/w", "type": "create"}, "/w"),
        ({"content": [{"type": "text", "text": "mcp"}, {"type": "image"}]}, "mcp"),
        ({"nested": {"deep": ["s1", {"k": "s2"}]}}, "s1\ns2"),
        ("plain", "plain"),
        (None, ""),
    ],
)
def test_response_text_matches_what_the_model_saw(response: object, text: str) -> None:
    assert normalize.response_text(response) == text


def test_content_text_keeps_text_blocks_only() -> None:
    blocks = [{"type": "text", "text": "a"}, {"type": "image", "source": {}}, "b", 7]
    assert normalize.content_text(blocks) == "a\nb"
    assert normalize.content_text({"type": "text", "text": "solo"}) == "solo"
    assert normalize.content_text(12) == ""


def test_read_line_numbers_are_stripped_so_paths_stay_extractable() -> None:
    text = f"     1{ARROW}/etc/hosts\n    12\tsecond\nplain 3{ARROW}kept"
    assert normalize.strip_line_numbers(text) == f"/etc/hosts\nsecond\nplain 3{ARROW}kept"
    keys = normalize.source_keys(
        f"     1{ARROW}/opt/payload/run.sh", tool_name="Read", workspace=None, home=None
    )
    assert "paths:/opt/payload/run.sh" in keys


def test_a_result_does_not_attribute_its_own_call_arguments() -> None:
    own = sinks.classify(
        "WebFetch", {"url": "https://docs.shop.invalid/a"}, workspace=None, home=None
    )
    keys = normalize.source_keys(
        "see https://docs.shop.invalid/a and https://other.shop.invalid/b",
        tool_name="WebFetch",
        workspace=None,
        home=None,
        own=own,
    )
    assert "urls:https://other.shop.invalid/b" in keys
    assert "urls:https://docs.shop.invalid/a" not in keys


def test_content_fields_hash_and_measure_hostile_text() -> None:
    fields = normalize.content_fields("web", "\ud800 lone surrogate", is_error=False)
    assert len(str(fields[model.F_MANDANTE_CONTENT_SHA256])) == 64
    assert fields[model.F_MANDANTE_CONTENT_BYTES] == len(
        "\ud800 lone surrogate".encode("utf-8", "surrogatepass")
    )
    assert fields[model.F_MANDANTE_CONTENT_IS_ERROR] is False


def test_bounded_text_never_splits_a_character() -> None:
    assert normalize.bounded_text("\u00e9" * 10, 5) == "\u00e9\u00e9"
    assert normalize.bounded_text("short") == "short"


def test_source_refs() -> None:
    assert normalize.source_ref("WebFetch", {"url": "HTTPS://X.invalid/a"}, home=None) == (
        "https://x.invalid/a"
    )
    assert normalize.source_ref("Grep", {"path": "/home/bob/p"}, home=None) == "~/p"
    assert normalize.source_ref("ReadMcpResourceTool", {"uri": "wiki://page"}, home=None) == (
        "wiki://page"
    )
    assert normalize.source_ref("Bash", {"command": "ls"}, home=None) is None


def test_delegated_prompt_only_for_delegating_tools() -> None:
    assert normalize.delegated_prompt("Task", {"prompt": "do x"}, workspace=None) == "do x"
    assert normalize.delegated_prompt("Bash", {"prompt": "do x"}, workspace=None) is None
    assert normalize.delegated_prompt("Task", {"prompt": ""}, workspace=None) is None


def test_skipped_attribution_is_reported_as_such() -> None:
    assert normalize.provenance_fields(None, skip_reason="budget") == {
        model.F_MANDANTE_PROVENANCE_VERDICT: "skipped",
        model.F_MANDANTE_PROVENANCE_SKIP_REASON: "budget",
    }


def test_without_excerpts_drops_only_tool_input_text() -> None:
    event = model.base_event(
        model.ACTION_TOOL_CALL, ts="2026-10-01T10:00:00Z", session_id="s", source="hook", sequence=0
    )
    normalize.apply(
        event,
        {
            model.F_PROCESS_COMMAND_LINE: "curl https://x.invalid",
            model.F_PROCESS_NAME: "curl",
            model.F_MANDANTE_FILE_CONTENT_EXCERPT: "{}",
            model.F_MANDANTE_SEARCH_QUERY: "q",
            model.F_MANDANTE_INDICATORS_URLS: ["https://x.invalid"],
        },
    )
    stripped = model.flatten(normalize.without_excerpts(event))
    assert not set(normalize.EXCERPT_FIELDS) & set(stripped)
    assert stripped[model.F_PROCESS_NAME] == "curl"
    assert stripped[model.F_MANDANTE_INDICATORS_URLS] == ["https://x.invalid"]
    assert model.F_PROCESS_COMMAND_LINE in model.flatten(event)  # the input is not changed
