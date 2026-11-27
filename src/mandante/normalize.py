"""Event fields the transcript adapter and the hook sensor derive the same way (design 5.2, 7).

The two adapters read different records of the same tool call: a transcript has the call's
``tool_use`` block and the ``tool_result`` text the model saw; a hook payload has the call's
input and Claude Code's structured response. Everything an event carries is computed here from
the tool name, its input and that text, so the two modes cannot drift apart.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from mandante import indicators, model, provenance, sanitize, shell
from mandante.provenance import Provenance
from mandante.sinks import Sink

# Text kept from one tool result, prompt or attachment; transcript lines are capped anyway.
MAX_CONTENT_CHARS = 8 * 1024 * 1024
# Source.text, kept for `mandante explain` (design 13).
MAX_SOURCE_TEXT_BYTES = 256 * 1024
MAX_SEARCH_QUERY_CHARS = 1024
MAX_PROCESS_NAME_CHARS = 255
MAX_REF_CHARS = 2048

_PATH_TOOLS = frozenset({"Read", "NotebookRead", "Write", "Edit", "MultiEdit", "NotebookEdit"})
_REF_PATH_TOOLS = _PATH_TOOLS | {"Grep", "Glob", "LS"}
_PATH_KEYS = ("file_path", "notebook_path")
# Claude Code prefixes each line of a Read result with its number ("    12" + arrow or tab).
_NUMBERED_TOOLS = frozenset({"Read", "NotebookRead"})
_LINE_NUMBER_SEPARATORS = (chr(0x2192), "\t")
_NOT_IN_PROCESS_NAME = frozenset("$`()[]{}<>|;&'\"")
_POWERSHELL_OPERATORS = ("&", ".")
_MAX_DEPTH = 16  # nesting followed when collecting the strings of an unknown response
# Tool-input text an event quotes. --no-excerpts (design 12) drops these and keeps hashes,
# classes and indicators; MDT-004 reads the content excerpt, so it cannot fire without it.
EXCERPT_FIELDS = (
    model.F_PROCESS_COMMAND_LINE,
    model.F_MANDANTE_FILE_CONTENT_EXCERPT,
    model.F_MANDANTE_SEARCH_QUERY,
)


# --- tool_call ------------------------------------------------------------------------------


def tool_call_fields(
    tool_name: str,
    call_id: str | None,
    tool_input: Mapping[str, object],
    *,
    home: str | None,
) -> dict[str, object]:
    """Dotted fields of a tool_call event other than sink classes, indicators and provenance."""
    fields: dict[str, object] = {
        model.F_EVENT_CATEGORY: model.tool_categories(tool_name),
        model.F_GEN_AI_OPERATION_NAME: model.OPERATION_EXECUTE_TOOL,
        model.F_GEN_AI_TOOL_NAME: tool_name,
        model.F_GEN_AI_TOOL_TYPE: model.tool_type(tool_name),
    }
    if call_id:
        fields[model.F_GEN_AI_TOOL_CALL_ID] = call_id
    server = model.mcp_server(tool_name)
    if server:
        fields[model.F_MANDANTE_TOOL_SERVER] = server
    truncated = False
    if tool_name in model.SHELL_TOOLS:
        command = _string(tool_input.get("command"))
        if command:
            line, truncated = sanitize.redact_truncate(command, model.MAX_COMMAND_LINE_CHARS)
            fields[model.F_PROCESS_COMMAND_LINE] = line
        name = process_name(command, powershell=tool_name == "PowerShell")
        if name:
            fields[model.F_PROCESS_NAME] = name
    elif tool_name in _PATH_TOOLS:
        path = _first_string(tool_input, _PATH_KEYS)
        if path:
            fields[model.F_FILE_PATH] = indicators.normalize_path(path, home=home)
        content = written_content(tool_name, tool_input)
        if content is not None:
            excerpt, truncated = sanitize.redact_truncate(content, model.MAX_CONTENT_EXCERPT_CHARS)
            fields[model.F_MANDANTE_FILE_CONTENT_EXCERPT] = excerpt
    elif tool_name == "WebFetch":
        url = indicators.normalize_url(_string(tool_input.get("url")))
        if url:
            fields[model.F_URL_FULL] = url
            host = indicators.url_host(url)
            if host:
                fields[model.F_URL_DOMAIN] = host
    elif tool_name == "WebSearch":
        query = _string(tool_input.get("query"))
        if query:
            query, truncated = sanitize.redact_truncate(query, MAX_SEARCH_QUERY_CHARS)
            fields[model.F_MANDANTE_SEARCH_QUERY] = query
    if truncated:
        fields[model.F_MANDANTE_TRUNCATED] = True
    return fields


def process_name(command: str, *, powershell: bool = False) -> str | None:
    """Base name of the first command word as written, when it is a plain word.

    Leading ``NAME=value`` assignments and PowerShell's call and dot-source operators are not
    the program; a word built by substitution (``$(curl ...)``) has no name to report.
    """
    commands = shell.parse(command, shell.POWERSHELL if powershell else shell.POSIX)
    if not commands:
        return None
    word = shell.invocation(commands[0], _POWERSHELL_OPERATORS if powershell else ()).word
    name = word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not name or len(name) > MAX_PROCESS_NAME_CHARS:
        return None
    if any(char.isspace() or char in _NOT_IN_PROCESS_NAME for char in name):
        return None
    return name


def written_content(tool_name: str, tool_input: Mapping[str, object]) -> str | None:
    """New text a file tool writes (Write content, Edit new_string...), or None for readers."""
    if tool_name == "Write":
        return _string(tool_input.get("content"))
    if tool_name == "Edit":
        return _string(tool_input.get("new_string"))
    if tool_name == "NotebookEdit":
        return _string(tool_input.get("new_source"))
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        return "\n".join(
            _string(edit.get("new_string"))
            for edit in (edits if isinstance(edits, list) else [])
            if isinstance(edit, Mapping)
        )
    return None


def sink_fields(sink: Sink) -> dict[str, object]:
    """Sink classes (always, possibly empty) and the non-empty indicator kinds, sorted."""
    fields: dict[str, object] = {model.F_MANDANTE_SINK_CLASSES: list(sink.classes)}
    for kind, name in model.INDICATOR_FIELDS.items():
        values = sorted(indicators.emitted(kind, value) for value in getattr(sink.indicators, kind))
        if values:
            fields[name] = values
    return fields


def provenance_fields(found: Provenance | None, *, skip_reason: str = "error") -> dict[str, object]:
    """Dotted mandante.provenance.* fields; None means the sensor skipped attribution.

    ``skip_reason`` says why (``budget``, ``salt`` or ``error``), so an analyst can tell a slow
    host from a damaged installation; sensor-errors.log has the details.
    """
    if found is None:
        return {
            model.F_MANDANTE_PROVENANCE_VERDICT: "skipped",
            model.F_MANDANTE_PROVENANCE_SKIP_REASON: skip_reason,
        }
    return model.flatten(found.to_fields())


def delegated_prompt(
    tool_name: str, tool_input: Mapping[str, object], *, workspace: str | None
) -> str | None:
    """The prompt a delegating tool (Task, Agent) hands to the subagent it starts."""
    if provenance.source_class(tool_name, dict(tool_input), workspace=workspace) != (
        "subagent_output"
    ):
        return None
    prompt = _string(tool_input.get("prompt"))
    return prompt or None


# --- content: tool results, prompts, attachments ---------------------------------------------


def content_text(content: object) -> str:
    """Text of a tool_result ``content``: a string, or the text of its text blocks.

    Images, documents and unknown blocks carry no text the extractors could compare.
    """
    if isinstance(content, str):
        return content[:MAX_CONTENT_CHARS]
    if isinstance(content, Mapping):
        content = [content]
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    size = 0
    for block in content:
        text = block if isinstance(block, str) else _block_text(block)
        if text:
            parts.append(text)
            size += len(text) + 1
            if size >= MAX_CONTENT_CHARS:
                break
    return "\n".join(parts)[:MAX_CONTENT_CHARS]


def response_text(response: object) -> str:
    """The text a hook ``tool_response`` showed the model, as its transcript would record it.

    Claude Code's response objects are undocumented beyond Write; known shapes (shell output,
    Read file content, WebFetch result, Glob file names, content blocks) map to their visible
    text, and any other object contributes all of its strings.
    """
    if not isinstance(response, Mapping):
        return content_text(response)
    parts = [
        _string(response.get(key)) for key in ("stdout", "stderr", "result") if response.get(key)
    ]
    file = response.get("file")
    if isinstance(file, Mapping) and isinstance(file.get("content"), str):
        parts.append(file["content"])
    if "content" in response:
        parts.append(content_text(response["content"]))
    filenames = response.get("filenames")
    if isinstance(filenames, list):
        parts.append("\n".join(name for name in filenames if isinstance(name, str)))
    parts = [part for part in parts if part]
    if parts:
        return "\n".join(parts)[:MAX_CONTENT_CHARS]
    if isinstance(response.get("filePath"), str):
        return response["filePath"]  # Write and Edit acknowledge the path they wrote
    return "\n".join(_strings(response))[:MAX_CONTENT_CHARS]


def content_fields(cls: str, text: str, *, is_error: bool | None = None) -> dict[str, object]:
    """mandante.content.*: class, sha256, size and injection markers; never the text."""
    fields: dict[str, object] = {
        model.F_MANDANTE_CONTENT_CLASS: cls,
        model.F_MANDANTE_CONTENT_SHA256: sha256_hex(text),
        model.F_MANDANTE_CONTENT_BYTES: len(_utf8(text)),
        model.F_MANDANTE_CONTENT_MARKERS: indicators.markers(text),
    }
    if is_error is not None:
        fields[model.F_MANDANTE_CONTENT_IS_ERROR] = is_error
    return fields


def result_fields(
    tool_name: str | None, call_id: str | None, cls: str, text: str, *, is_error: bool
) -> dict[str, object]:
    """Dotted fields of a tool_result event."""
    fields: dict[str, object] = {
        model.F_EVENT_CATEGORY: model.tool_categories(tool_name or ""),
    }
    if tool_name:
        fields[model.F_GEN_AI_TOOL_NAME] = tool_name
    if call_id:
        fields[model.F_GEN_AI_TOOL_CALL_ID] = call_id
    fields.update(content_fields(cls, text, is_error=is_error))
    return fields


def prompt_fields(origin: str, text: str) -> dict[str, object]:
    """mandante.prompt.*: who wrote the prompt, its hash and length; the text stays private."""
    return {
        model.F_MANDANTE_PROMPT_ORIGIN: origin,
        model.F_MANDANTE_PROMPT_SHA256: sha256_hex(text),
        model.F_MANDANTE_PROMPT_LENGTH: len(text),
    }


# --- sources ---------------------------------------------------------------------------------


def source_keys(
    text: str,
    *,
    tool_name: str | None = None,
    workspace: str | None,
    home: str | None,
    salt: bytes | None = None,
    own: Sink | None = None,
) -> dict[str, tuple[str, str]]:
    """Comparison keys of a source's indicators, minus those of the call that produced it.

    A result that repeats its own call's arguments (Write echoing its path, a page linking to
    its own URL) did not put those values into the context: the agent already had them.
    """
    if tool_name in _NUMBERED_TOOLS:
        text = strip_line_numbers(text)
    keys = indicators.extract(text, workspace=workspace, home=home).keys(salt)
    if own is not None:
        for key in own.indicators.keys(salt):
            keys.pop(key, None)
    return keys


def strip_line_numbers(text: str) -> str:
    """Drop Read's ``cat -n`` prefixes so a path at the start of a line stays extractable."""
    lines = text.split("\n")
    for index, line in enumerate(lines):
        body = line.lstrip(" ")
        digits = len(body) - len(body.lstrip("0123456789"))
        if 0 < digits <= 9 and body[digits : digits + 1] in _LINE_NUMBER_SEPARATORS:
            lines[index] = body[digits + 1 :]
    return "\n".join(lines)


def source_ref(
    tool_name: str | None, tool_input: Mapping[str, object], *, home: str | None
) -> str | None:
    """What a tool result came from: the fetched URL, the file read, the MCP resource."""
    if tool_name == "WebFetch":
        url = indicators.normalize_url(_string(tool_input.get("url")))
        return url[:MAX_REF_CHARS] or None
    if tool_name in _REF_PATH_TOOLS:
        path = _first_string(tool_input, (*_PATH_KEYS, "path"))
        return indicators.normalize_path(path, home=home)[:MAX_REF_CHARS] if path else None
    if tool_name == "ReadMcpResourceTool":
        return _string(tool_input.get("uri"))[:MAX_REF_CHARS] or None
    return None


def bounded_text(text: str, max_bytes: int = MAX_SOURCE_TEXT_BYTES) -> str:
    """``text`` cut to at most ``max_bytes`` of UTF-8, never inside a character."""
    if len(text) * 4 <= max_bytes:
        return text
    return _utf8(text)[:max_bytes].decode("utf-8", "ignore")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(_utf8(text)).hexdigest()


# --- assembly --------------------------------------------------------------------------------


def apply(event: dict[str, object], fields: Mapping[str, object]) -> dict[str, object]:
    """Set dotted ``fields`` on a nested event (as built by ``model.base_event``)."""
    for name, value in fields.items():
        model.set_field(event, name, value)
    return event


# URL fields whose query values --no-excerpts removes (?api_key=..., ?token=...).
_URL_FIELDS = (
    model.F_URL_FULL,
    model.F_MANDANTE_INDICATORS_URLS,
    model.F_MANDANTE_PROVENANCE_SOURCE_INDICATOR,
    model.F_MANDANTE_PROVENANCE_SOURCE_REF,
    model.F_MANDANTE_PROVENANCE_HUMAN_DIRECTED,
)


def without_excerpts(event: Mapping[str, object]) -> dict[str, object]:
    """A copy of a nested event without :data:`EXCERPT_FIELDS` (``--no-excerpts``).

    Query values of URLs go too, wherever a URL is written (they carry tokens and keys as
    often as command lines do). Literal indicators are already fingerprints in every mode.
    """
    flat = model.flatten(event)
    for name in EXCERPT_FIELDS:
        flat.pop(name, None)
    for name in _URL_FIELDS:
        value = flat.get(name)
        if isinstance(value, str):
            flat[name] = indicators.strip_query_values(value)
        elif isinstance(value, list):
            flat[name] = [
                indicators.strip_query_values(item) if isinstance(item, str) else item
                for item in value
            ]
    chain = flat.get(model.F_MANDANTE_PROVENANCE_CHAIN)
    if isinstance(chain, str):
        flat[model.F_MANDANTE_PROVENANCE_CHAIN] = _chain_without_query_values(chain)
    return model.unflatten(flat)


def _chain_without_query_values(chain: str) -> str:
    try:
        entries = json.loads(chain)
    except ValueError:
        return chain
    if not isinstance(entries, list):
        return chain
    for entry in entries:
        if isinstance(entry, dict):
            for key in ("indicator", "ref"):
                if isinstance(entry.get(key), str):
                    entry[key] = indicators.strip_query_values(entry[key])
    return json.dumps(entries, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _block_text(block: object) -> str:
    if isinstance(block, Mapping) and block.get("type") == "text":
        return _string(block.get("text"))
    return ""


def _strings(value: object) -> list[str]:
    """Every string in a nested JSON value, in document order, bounded in depth and size."""
    found: list[str] = []
    stack: list[tuple[object, int]] = [(value, 0)]
    size = 0
    while stack and size < MAX_CONTENT_CHARS:
        node, depth = stack.pop()
        if isinstance(node, str):
            found.append(node)
            size += len(node)
        elif depth < _MAX_DEPTH and isinstance(node, Mapping):
            stack.extend((item, depth + 1) for item in reversed(list(node.values())))
        elif depth < _MAX_DEPTH and isinstance(node, list):
            stack.extend((item, depth + 1) for item in reversed(node))
    return found


def _first_string(values: Mapping[str, object], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = values.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _string(value: object) -> str:
    return value if isinstance(value, str) else ""


def _utf8(text: str) -> bytes:
    # JSON can carry lone surrogates ("\ud800"); hash and measure them rather than fail.
    return text.encode("utf-8", "surrogatepass")
