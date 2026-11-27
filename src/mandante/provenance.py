"""Argument provenance (design 7): which input put a sink's indicators into its arguments.

For every specific indicator of a tool call, the sources that entered the agent's context
before the call are searched for the same normalized value. A human prompt wins (human
precedence); otherwise the earliest untrusted source is the attribution; a value found only in
a subagent's delegated prompt is followed into the parent session. docs/provenance.md explains
the algorithm with a worked example.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from mandante import indicators, model, sanitize
from mandante.indicators import is_ipv4, match_key, url_host
from mandante.sinks import Sink

SOURCE_CLASSES = (
    "human",
    "delegated",
    "system",
    "instructions",
    "workspace_file",
    "external_file",
    "web",
    "mcp",
    "command_output",
    "subagent_output",
    "hook_context",
)
UNTRUSTED = frozenset(
    {
        "instructions",
        "workspace_file",
        "external_file",
        "web",
        "mcp",
        "command_output",
        "subagent_output",
        "hook_context",
    }
)
VERDICTS = ("untrusted", "human", "mixed", "delegated", "unattributed", "none")
MAX_DELEGATION_DEPTH = 3
MAX_INDICATOR_CHARS = 256
# Matches kept per indicator as evidence. The outcome is decided over all of them; only the
# list carried into the chain is capped, keeping the matches that explain the outcome.
MAX_MATCHES_PER_INDICATOR = 10

_FILE_TOOLS = frozenset(
    {"Read", "NotebookRead", "Grep", "Glob", "LS", "Write", "Edit", "MultiEdit", "NotebookEdit"}
)
_SUBAGENT_TOOLS = frozenset({"Task", "Agent"})
_INSTRUCTION_TOOLS = frozenset({"Skill", "SlashCommand"})
_MCP_RESOURCE_TOOLS = frozenset({"ListMcpResourcesTool", "ReadMcpResourceTool"})
# Results that only echo the agent's own plan or the user's choice among options the agent
# wrote; neither trusted (they could repeat untrusted text) nor attacker content.
_NEUTRAL_TOOLS = frozenset(
    {"TodoWrite", "TodoRead", "AskUserQuestion", "ExitPlanMode", "EnterPlanMode", "ToolSearch"}
)
# Which per-indicator outcome explains each verdict.
_OUTCOME = {
    "untrusted": "untrusted",
    "mixed": "untrusted",
    "human": "human",
    "delegated": "delegated",
}
_SOURCE_FIELDS = {
    "class": model.F_MANDANTE_PROVENANCE_SOURCE_CLASS,
    "tool": model.F_MANDANTE_PROVENANCE_SOURCE_TOOL,
    "call_id": model.F_MANDANTE_PROVENANCE_SOURCE_CALL_ID,
    "ref": model.F_MANDANTE_PROVENANCE_SOURCE_REF,
    "sequence": model.F_MANDANTE_PROVENANCE_SOURCE_SEQUENCE,
    "match": model.F_MANDANTE_PROVENANCE_SOURCE_MATCH,
    "indicator": model.F_MANDANTE_PROVENANCE_SOURCE_INDICATOR,
}


@dataclass
class Source:
    """One piece of content that entered a timeline: a prompt, a tool result, a loaded file."""

    seq: int
    ts: str
    cls: str
    tool: str | None
    call_id: str | None
    ref: str | None  # URL, normalized path or "prompt"
    keys: dict[str, tuple[str, str]]  # Indicators.keys(salt); only membership is used
    text: str | None = None  # transcript mode only, <= 256 KiB, for explain


def source_class(tool_name: str, tool_input: dict, *, workspace: str | None) -> str:
    """Source class (design 7.1) of a tool's result. Unknown tools count as untrusted output."""
    if tool_name in model.SHELL_TOOLS:
        return "command_output"
    if tool_name in model.WEB_TOOLS:
        return "web"
    if tool_name.startswith(model.MCP_PREFIX) or tool_name in _MCP_RESOURCE_TOOLS:
        return "mcp"
    if tool_name in _SUBAGENT_TOOLS:
        return "subagent_output"
    if tool_name in _INSTRUCTION_TOOLS:
        return "instructions"
    if tool_name in _NEUTRAL_TOOLS:
        return "system"
    if tool_name in _FILE_TOOLS:
        args = tool_input if isinstance(tool_input, dict) else {}
        raw = next(
            (
                value
                for key in ("file_path", "notebook_path", "path")
                if isinstance(value := args.get(key), str) and value.strip()
            ),
            None,
        )
        return file_class(raw, workspace=workspace)
    return "command_output"


def file_class(path: str | None, *, workspace: str | None) -> str:
    """``workspace_file`` or ``external_file`` for text read from ``path`` (design 7.1).

    Shared by file tool results and by the transcript's file attachments (an @-mentioned file,
    a file edited outside the agent), so the same file gets the same class either way.
    """
    return "workspace_file" if _in_workspace(path, workspace) else "external_file"


def _in_workspace(raw: str | None, workspace: str | None) -> bool:
    """Relative paths, missing paths and an unknown workspace all count as the workspace."""
    if raw is None or workspace is None:
        return True
    path = indicators.normalize_path(raw)
    if not path.startswith(("/", "~")) and not (len(path) > 1 and path[1] == ":"):
        return True
    return indicators.is_inside(path, indicators.normalize_path(workspace))


@dataclass
class Provenance:
    """Verdict for one sink and the evidence behind it (emitted as mandante.provenance.*)."""

    verdict: str
    untrusted: bool
    classes: list[str]
    via: str
    primary: dict | None
    chain: list[dict]
    human_directed: list[str]

    def to_fields(self) -> dict:
        """Nested event fields ``{"mandante": {"provenance": {...}}}`` (design 7.5)."""
        flat: dict[str, object] = {
            model.F_MANDANTE_PROVENANCE_VERDICT: self.verdict,
            model.F_MANDANTE_PROVENANCE_UNTRUSTED: self.untrusted,
            model.F_MANDANTE_PROVENANCE_CLASSES: list(self.classes),
            model.F_MANDANTE_PROVENANCE_VIA: self.via,
            model.F_MANDANTE_PROVENANCE_CHAIN: json.dumps(
                self.chain[: model.MAX_PROVENANCE_CHAIN],
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ),
            model.F_MANDANTE_PROVENANCE_HUMAN_DIRECTED: self.human_directed[
                : model.MAX_HUMAN_DIRECTED
            ],
        }
        for key, value in (self.primary or {}).items():
            if key in _SOURCE_FIELDS and value is not None:
                flat[_SOURCE_FIELDS[key]] = value
        return model.unflatten(flat)


@dataclass(frozen=True)
class _Probe:
    """One sink indicator and the keys that find it in sources."""

    kind: str
    value: str
    key: str
    weak_key: str | None  # the URL's host, for a domain-level match

    @property
    def exact_match(self) -> str:
        return "domain" if self.kind == "domains" else "exact"


@dataclass(frozen=True)
class _Match:
    probe: _Probe
    source: Source
    match: str  # "exact" | "domain"
    via: str  # "direct" | "delegation"


@dataclass
class _Finding:
    probe: _Probe
    outcome: str  # human | untrusted | delegated | unattributed
    matches: list[_Match] = field(default_factory=list)


def attribute(
    sink: Sink,
    sources: list[Source],
    *,
    parent: list[Source] | None = None,
    salt: bytes | None = None,
    depth: int = 0,
) -> Provenance:
    """Provenance verdict of ``sink`` (design 7.2-7.4).

    ``sources`` are the sink's timeline sources that entered strictly before the sink; the
    caller filters by sequence. ``parent`` holds the sources of the parent session's timelines
    (main and subagents, any order) and is only searched for sources older than the delegated
    prompt that carried a value. ``depth`` counts delegation hops already followed; at
    MAX_DELEGATION_DEPTH a delegated value is not resolved further. ``salt`` must be the one
    the sources were keyed with.
    """
    findings = [
        _attribute_probe(probe, sources, parent or [], depth=depth) for probe in _probes(sink, salt)
    ]
    return _verdict(findings)


def _probes(sink: Sink, salt: bytes | None) -> list[_Probe]:
    """Specific indicators of the sink (design 6.5), in a stable order."""
    found = sink.indicators
    probes: list[_Probe] = []
    hosts: set[tuple[str, str]] = set()
    for url in sorted(found.urls):
        host = url_host(url)
        weak = None
        if host is not None:
            kind = "ips" if is_ipv4(host) else "domains"
            hosts.add((kind, host.removeprefix("www.")))
            if kind == "ips" or not indicators.is_ubiquitous_domain(host):
                weak = match_key(kind, host, salt)
        probes.append(_Probe("urls", url, match_key("urls", url, salt), weak))
    for domain in sorted(found.domains):
        name = domain.lower().removeprefix("www.")
        if ("domains", name) not in hosts and not indicators.is_ubiquitous_domain(name):
            probes.append(_Probe("domains", domain, match_key("domains", domain, salt), None))
    for ip in sorted(found.ips):
        if ("ips", ip) not in hosts:
            probes.append(_Probe("ips", ip, match_key("ips", ip, salt), None))
    kinds = ["paths", "literals"]
    if "package_install" in sink.classes:
        kinds.insert(1, "packages")
    for kind in kinds:
        for value in sorted(getattr(found, kind)):
            probes.append(_Probe(kind, value, match_key(kind, value, salt), None))
    return probes


def _attribute_probe(
    probe: _Probe, sources: Sequence[Source], parent: Sequence[Source], *, depth: int
) -> _Finding:
    matches = _matches(probe, sources, via="direct")
    outcome = _direct_outcome(matches)
    if outcome is not None:
        return _Finding(probe, outcome, _keep(matches, outcome))
    delegated = [match for match in matches if match.source.cls == "delegated"]
    if not delegated:
        return _Finding(probe, "unattributed", _keep(matches, "unattributed"))
    if depth >= MAX_DELEGATION_DEPTH or not parent:
        return _Finding(probe, "delegated", _keep(matches, "delegated"))
    # The parent list holds every timeline of the session, so one hop reaches the main
    # prompt and any sibling's tool results; a second hop would only search a subset of it.
    cutoff = delegated[0].source.ts
    earlier = [source for source in parent if _before(source.ts, cutoff)]
    inherited = _matches(probe, earlier, via="delegation")
    outcome = _direct_outcome(inherited) or "delegated"
    return _Finding(probe, outcome, _keep(matches, "delegated") + _keep(inherited, outcome))


def _direct_outcome(matches: Sequence[_Match]) -> str | None:
    """Steps 1 and 2 of design 7.2, deciding on exact evidence before domain-level evidence.

    A human source wins over an untrusted one, but only at the same strength: a prompt that
    named ``host/a`` does not direct ``host/b`` when a page spells ``host/b`` out exactly. On a
    shared host (a forge, a model hub, a wiki) anyone can publish under the path the human
    did not name. Domain-level evidence decides only when no exact match does.
    """
    exact = [match for match in matches if match.match == "exact"]
    for tier in (exact, matches):
        if any(match.source.cls == "human" for match in tier):
            return "human"
        if any(match.source.cls in UNTRUSTED for match in tier):
            return "untrusted"
    return None


def _matches(probe: _Probe, sources: Iterable[Source], *, via: str) -> list[_Match]:
    """Every source that holds the indicator, in sequence order (no cap: see ``_keep``)."""
    found: list[_Match] = []
    for source in sorted(sources, key=lambda item: item.seq):
        if probe.key in source.keys:
            found.append(_Match(probe, source, probe.exact_match, via))
        elif probe.weak_key is not None and probe.weak_key in source.keys:
            found.append(_Match(probe, source, "domain", via))
    return found


_WANTED = {
    "human": frozenset({"human"}),
    "untrusted": UNTRUSTED,
    "delegated": frozenset({"delegated"}),
}


def _keep(matches: Sequence[_Match], outcome: str) -> list[_Match]:
    """At most MAX_MATCHES_PER_INDICATOR matches, chosen to explain ``outcome``.

    Matches of the classes that decided the outcome come first, exact before domain-level,
    then the earliest; the kept ones are returned in sequence order. Capping before the
    outcome was decided would let ten routine outputs naming a host hide the prompt that
    named the URL.
    """
    wanted = _WANTED.get(outcome, frozenset())
    ranked = sorted(
        matches, key=lambda m: (m.source.cls not in wanted, m.match != "exact", m.source.seq)
    )
    return sorted(ranked[:MAX_MATCHES_PER_INDICATOR], key=lambda m: m.source.seq)


@functools.lru_cache(maxsize=65_536)
def _timestamp(value: str) -> str | None:
    try:
        return model.iso_ts(value)
    except (TypeError, ValueError):
        return None


def _before(ts: str, cutoff: str) -> bool:
    """Strictly earlier; unparseable timestamps never qualify, so nothing leaks in by accident."""
    first, second = _timestamp(ts), _timestamp(cutoff)
    return first is not None and second is not None and first < second


def _verdict(findings: list[_Finding]) -> Provenance:
    """Combine per-indicator outcomes (design 7.3).

    Human precedence is per indicator and already applied by ``_direct_outcome``. It is not
    extended to other indicators of the same kind: an injected command can always carry one
    value the human named (the page or repository the human asked the agent to open), and that
    value must not cover the attacker's URL or path next to it.
    """
    human_kinds = {f.probe.kind for f in findings if f.outcome == "human"}
    untrusted_kinds = {f.probe.kind for f in findings if f.outcome == "untrusted"}
    if not findings:
        verdict = "none"
    elif untrusted_kinds:
        verdict = "mixed" if human_kinds else "untrusted"
    elif human_kinds:
        verdict = "human"
    elif any(f.outcome == "delegated" for f in findings):
        verdict = "delegated"
    else:
        verdict = "unattributed"

    primary_match = _primary(findings, verdict, untrusted_kinds)
    matches = [match for finding in findings for match in finding.matches]
    ordered = sorted(matches, key=lambda m: (m.source.seq, m.probe.kind, m.probe.value))
    if primary_match is not None:
        ordered.remove(primary_match)
        ordered.insert(0, primary_match)
    classes = {match.source.cls for match in matches}
    outcome_of = {finding.probe: finding.outcome for finding in findings}
    return Provenance(
        verdict=verdict,
        untrusted=bool(untrusted_kinds),
        classes=[cls for cls in SOURCE_CLASSES if cls in classes],
        via=_via(primary_match, verdict),
        primary=_describe(primary_match) if primary_match else None,
        chain=[
            {
                **_describe(match),
                "kind": match.probe.kind,
                "attribution": outcome_of[match.probe],
                "via": match.via,
            }
            for match in ordered[: model.MAX_PROVENANCE_CHAIN]
        ],
        human_directed=sorted(_indicator(f.probe) for f in findings if f.outcome == "human")[
            : model.MAX_HUMAN_DIRECTED
        ],
    )


def _primary(findings: list[_Finding], verdict: str, untrusted_kinds: set[str]) -> _Match | None:
    """The match that explains the verdict: exact before domain-level, then the earliest."""
    if verdict in ("untrusted", "mixed"):
        wanted, classes = untrusted_kinds, UNTRUSTED
    elif verdict == "human":
        wanted, classes = {f.probe.kind for f in findings}, frozenset({"human"})
    elif verdict == "delegated":
        wanted, classes = {f.probe.kind for f in findings}, frozenset({"delegated"})
    else:
        return None
    candidates = [
        match
        for finding in findings
        if finding.probe.kind in wanted and finding.outcome == _OUTCOME[verdict]
        for match in finding.matches
        if match.source.cls in classes
    ]
    return min(
        candidates,
        key=lambda m: (m.match != "exact", m.source.seq, m.probe.kind, m.probe.value),
        default=None,
    )


def _via(primary: _Match | None, verdict: str) -> str:
    if verdict == "delegated":
        return "delegation"
    return primary.via if primary is not None else "direct"


def _describe(match: _Match) -> dict:
    source = match.source
    described = {
        "class": source.cls,
        "tool": source.tool,
        "call_id": source.call_id,
        "ref": _clean(source.ref) if source.ref is not None else None,
        "sequence": source.seq,
        "match": match.match,
        "indicator": _indicator(match.probe),
    }
    return {key: value for key, value in described.items() if value is not None}


def _indicator(probe: _Probe) -> str:
    """The indicator as events write it: literals fingerprinted (see indicators.fingerprint)."""
    return _clean(indicators.emitted(probe.kind, probe.value))


def _clean(value: str) -> str:
    return sanitize.sanitize_text(value, MAX_INDICATOR_CHARS)[0]
