"""The ``mandante`` command: scan, explain, hook, measure and rules.

Each subcommand imports what it needs when it runs (argparse included), so ``mandante hook``,
which a hook registration starts on every tool call, loads only the sensor.

Exit codes (design 10): 0 nothing found, 1 alerts (or differences, or invalid rules), 2 error.
``mandante hook`` always exits 0: a non-zero hook exit can block the agent.
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

if TYPE_CHECKING:
    import argparse

    from mandante.engine.sigma import RuleSet

EXIT_OK = 0
EXIT_FOUND = 1
EXIT_ERROR = 2
TEXT_VALUE_CHARS = 160
DEFAULT_FIXTURES = Path("tests") / "data"
DEFAULT_REVIEW_DIR = Path("local")


class CliError(Exception):
    """A problem with the user's input, reported as one line and exit code 2."""


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["hook"]:
        return _hook(args[1:])
    parser = _parser()
    options = parser.parse_args(args)
    if not hasattr(options, "run"):
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    try:
        return options.run(options)
    except (CliError, OSError, ValueError) as exc:
        # ValueError covers RuleError and malformed input; the message names the file.
        print(f"mandante: error: {exc}", file=sys.stderr)
    except Exception:  # an unexpected failure must not exit 1, which means "alerts"
        import traceback

        traceback.print_exc()
    return EXIT_ERROR


def _hook(argv: list[str]) -> int:
    """Run the sensor fail-open: whatever happens, exit 0 and print nothing on stdout.

    SystemExit is caught too: a PreToolUse hook that exits 2 blocks the tool call.
    """
    failed = False
    try:
        from mandante.sources import hook

        hook.main(argv)
    except SystemExit as exc:
        failed = exc.code not in (0, None)
    except Exception:
        failed = True
    if failed:
        print("mandante hook: sensor failed; the tool call is not affected", file=sys.stderr)
    return EXIT_OK


# --- Parser --------------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    import argparse

    from mandante.engine.sigma import LEVELS

    parser = argparse.ArgumentParser(
        prog="mandante",
        description="Argument provenance and Sigma detections for AI coding agent sessions.",
        epilog="Exit codes: 0 nothing found, 1 alerts or differences, 2 error.",
    )
    commands = parser.add_subparsers(title="commands", metavar="COMMAND")

    scan = commands.add_parser(
        "scan",
        help="run the rules over transcripts or normalized events",
        description="Normalize Claude Code transcripts (files, session or project directories,"
        " or a projects root such as ~/.claude/projects), or read normalized events, and write"
        " the alerts the rules raise as JSON Lines.",
    )
    scan.add_argument("paths", nargs="*", type=Path, metavar="PATH", help="transcript input")
    scan.add_argument("--events", type=Path, metavar="FILE", help="normalized events JSONL")
    scan.add_argument("--alerts-out", type=Path, metavar="FILE", help="default: stdout")
    scan.add_argument("--events-out", type=Path, metavar="FILE", help="also write the events")
    scan.add_argument("--min-level", choices=LEVELS, default="low", help="default: low")
    scan.add_argument("--format", choices=("jsonl", "text"), default="jsonl")
    scan.add_argument(
        "--no-excerpts",
        action="store_true",
        help="leave command lines, write excerpts and search queries out of the output",
    )
    _rules_option(scan)
    scan.set_defaults(run=_scan)

    explain = commands.add_parser(
        "explain",
        help="narrate which input led to each alerting tool call",
        description="Explain, per tool call, what the agent did, its sink classes, the"
        " provenance verdict, the chain from the human prompt to the source of each indicator,"
        " and the rules that fired.",
    )
    explain.add_argument("paths", nargs="+", type=Path, metavar="PATH", help="transcript input")
    explain.add_argument("--call-id", metavar="ID", help="explain only this tool call")
    explain.add_argument(
        "--all", action="store_true", help="every tool call, not only those with an alert"
    )
    _rules_option(explain)
    explain.set_defaults(run=_explain)

    # Listed for --help only: main() hands "hook" and its options to the sensor before parsing.
    commands.add_parser(
        "hook",
        help="Claude Code hook sensor: one payload on stdin, events to ~/.mandante/events.jsonl",
        add_help=False,
    )

    measure = commands.add_parser("measure", help="coverage, corpus and throughput measurements")
    measures = measure.add_subparsers(title="measurements", metavar="MEASUREMENT", required=True)
    coverage = measures.add_parser(
        "coverage", help="scenario x rule matrix against tests/data/expected.toml"
    )
    coverage.add_argument(
        "--fixtures", type=Path, default=DEFAULT_FIXTURES, metavar="DIR", help="default: tests/data"
    )
    coverage.add_argument("--expected", type=Path, metavar="FILE", help="default: in --fixtures")
    coverage.add_argument(
        "--no-hooks", action="store_true", help="skip the hook-mode replay (transcripts only)"
    )
    _format_option(coverage)
    coverage.set_defaults(run=_measure_coverage)
    corpus = measures.add_parser(
        "corpus",
        help="aggregate alert rates over real transcripts (counts only)",
        description="Aggregate alert rates, verdicts and MDT-006 vs MDT-102 over real"
        " transcripts. Only counts are printed; --review writes per-alert records for manual"
        " classification to local/ (gitignored), never to stdout.",
    )
    corpus.add_argument("root", type=Path, help="projects root, e.g. ~/.claude/projects")
    corpus.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip sessions whose path, project or id matches (repeatable)",
    )
    corpus.add_argument("--review", action="store_true", help="write a review file under ./local/")
    _format_option(corpus)
    corpus.set_defaults(run=_measure_corpus)
    throughput = measures.add_parser("throughput", help="events/s and hook latency on fixtures")
    throughput.add_argument(
        "--fixtures", type=Path, default=DEFAULT_FIXTURES, metavar="DIR", help="default: tests/data"
    )
    throughput.add_argument("--repeat", type=_positive, default=5, metavar="N", help="default: 5")
    throughput.add_argument(
        "--spawn",
        type=_non_negative,
        default=0,
        metavar="N",
        help="also time N full 'python -m mandante hook' processes",
    )
    _format_option(throughput)
    throughput.set_defaults(run=_measure_throughput)

    rules = commands.add_parser("rules", help="list or validate Sigma rules")
    rule_commands = rules.add_subparsers(title="actions", metavar="ACTION", required=True)
    listing = rule_commands.add_parser("list", help="the loaded rules and correlations")
    _rules_option(listing)
    listing.set_defaults(run=_rules_list)
    check = rule_commands.add_parser("check", help="load rules and report every problem")
    check.add_argument(
        "paths", nargs="*", type=Path, metavar="PATH", help="rule files or directories"
    )
    check.set_defaults(run=_rules_check)
    return parser


def _rules_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rules",
        action="append",
        type=Path,
        metavar="PATH",
        help="rule file or directory instead of the packaged rules (repeatable)",
    )


def _format_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("text", "json"), default="text")


def _positive(text: str) -> int:
    return _bounded_int(text, minimum=1)


def _non_negative(text: str) -> int:
    return _bounded_int(text, minimum=0)


def _bounded_int(text: str, *, minimum: int) -> int:
    import argparse

    value = int(text)
    if value < minimum:
        raise argparse.ArgumentTypeError(f"must be {minimum} or more")
    return value


# --- scan ----------------------------------------------------------------------------------


def _scan(options: argparse.Namespace) -> int:
    from mandante import emit
    from mandante.engine.sigma import Engine
    from mandante.explain import rule_titles

    if options.events is not None and options.paths:
        raise CliError("give transcript paths or --events, not both")
    if options.events is None and not options.paths:
        raise CliError("nothing to scan: give transcript paths or --events FILE")
    if options.events is not None and not options.events.is_file():
        raise CliError(f"{options.events}: not a file")
    _require_existing(options.paths)
    _distinct_files(options.events, options.alerts_out, options.events_out)
    ruleset = _ruleset(options.rules)
    engine = Engine(ruleset, min_level=options.min_level)
    titles = rule_titles(ruleset)
    count = 0
    with (
        _output(options.alerts_out) as alerts_out,
        _optional_output(options.events_out) as events_out,
    ):
        for batch in _scan_batches(options):
            events = batch
            if events_out is not None:
                events = _tee(batch, events_out, excerpts=not options.no_excerpts)
            for alert in engine.run(events):
                if options.no_excerpts:
                    _drop_alert_excerpts(alert)
                if options.format == "text":
                    alerts_out.write(_alert_line(alert, titles) + "\n")
                else:
                    alerts_out.write(emit.dumps_event(alert) + "\n")
                count += 1
    return EXIT_FOUND if count else EXIT_OK


def _scan_batches(options: argparse.Namespace) -> Iterator[Iterable[dict[str, Any]]]:
    """One batch per session (correlations never span sessions), or the whole events file."""
    if options.events is not None:
        yield _read_events(options.events)
        return
    for session in _sessions(options.paths):
        yield session.events()


def _read_events(path: Path) -> Iterator[dict[str, Any]]:
    """Normalized events, strictly: a damaged record is an input error, not a silent gap."""
    from mandante.sources.events import MAX_EVENT_LINE_BYTES, json_lines

    with path.open("rb") as handle:
        records = json_lines(handle, max_line_bytes=MAX_EVENT_LINE_BYTES)
        for number, (record, problem) in enumerate(records, start=1):
            if problem is not None or not isinstance(record, dict):
                kind = problem or "not a JSON object"
                raise CliError(f"{path}: record {number} (blank lines not counted) is {kind}")
            yield record


def _sessions(paths: Sequence[Path]) -> Iterator[Any]:
    """Sessions with readable records; a file with none is skipped with a warning.

    The adapter skips damaged lines, so input with no readable record anywhere is an error.
    """
    from mandante.sources.transcript import iter_sessions

    readable = 0
    for session in iter_sessions(paths):
        if not session.stats.get("records"):
            where = _one_line(session.main.path if session.main is not None else session.id)
            print(f"mandante: warning: {where}: no readable transcript records", file=sys.stderr)
            continue
        readable += 1
        yield session
    if not readable:
        raise CliError(f"no readable Claude Code transcripts in {', '.join(map(str, paths))}")


def _tee(
    events: Iterable[dict[str, Any]], out: TextIO, *, excerpts: bool
) -> Iterator[dict[str, Any]]:
    """Write each event to ``out`` (without excerpts if asked) and pass it on unchanged."""
    from mandante import emit, normalize

    for event in events:
        written = event if excerpts else normalize.without_excerpts(event)
        out.write(emit.dumps_event(written) + "\n")
        yield event


def _drop_alert_excerpts(alert: dict[str, Any]) -> None:
    """Rules have seen the excerpts; the alert's copy of the event loses them (design 12)."""
    from mandante import normalize

    matched = alert.get("mandante", {}).get("matched_event")
    if isinstance(matched, dict):
        for name in normalize.EXCERPT_FIELDS:
            matched.pop(name, None)


def _alert_line(alert: Mapping[str, Any], titles: Mapping[str, str]) -> str:
    """level, rule id, title, tool, sink classes, verdict and primary source of one alert."""
    from mandante import model

    rule = alert["rule"]
    matched = alert["mandante"]["matched_event"]

    def value(name: str) -> str:
        found = matched.get(name)
        if isinstance(found, list):
            found = ",".join(str(item) for item in found)
        return _one_line(found) if found not in (None, "") else "-"

    source = " ".join(
        value(name)
        for name in (
            model.F_MANDANTE_PROVENANCE_SOURCE_CLASS,
            model.F_MANDANTE_PROVENANCE_SOURCE_TOOL,
            model.F_MANDANTE_PROVENANCE_SOURCE_REF,
        )
        if matched.get(name) is not None
    )
    return "  ".join(
        (
            _one_line(alert[model.F_TIMESTAMP]),
            f"{rule['level']:<13}",
            rule["id"],
            _one_line(titles.get(rule["id"], rule["name"])),
            f"tool={value(model.F_GEN_AI_TOOL_NAME)}",
            f"sinks={value(model.F_MANDANTE_SINK_CLASSES)}",
            f"verdict={value(model.F_MANDANTE_PROVENANCE_VERDICT)}",
            f"source={source or '-'}",
            f"session={value(model.F_GEN_AI_CONVERSATION_ID)}",
        )
    )


def _one_line(value: object) -> str:
    """Sanitized (secrets redacted, controls escaped) and on one line: values cannot forge lines."""
    from mandante import sanitize

    text, _ = sanitize.sanitize_text(str(value), TEXT_VALUE_CHARS)
    return text.replace("\n", "\\n").replace("\t", "\\t")


# --- explain -------------------------------------------------------------------------------


def _explain(options: argparse.Namespace) -> int:
    from mandante import model
    from mandante.explain import explain

    _require_existing(options.paths)
    ruleset = _ruleset(options.rules)
    out = _stdout()
    narrated = 0
    for session in _sessions(options.paths):
        if options.call_id is not None and not any(
            model.get_field(event, model.F_GEN_AI_TOOL_CALL_ID) == options.call_id
            for event in session.events()
        ):
            continue
        if narrated:
            out.write("\n")
        out.write(
            explain(
                session,
                call_id=options.call_id,
                only_alerts=not options.all,
                ruleset=ruleset,
            )
        )
        narrated += 1
    if not narrated:  # only possible with --call-id: _sessions() refuses input without sessions
        paths = ", ".join(map(str, options.paths))
        raise CliError(f"no tool call {options.call_id} in {paths}")
    return EXIT_OK


# --- measure -------------------------------------------------------------------------------


def _measure_coverage(options: argparse.Namespace) -> int:
    from mandante import measure

    expected = options.expected or options.fixtures / "expected.toml"
    result = measure.coverage(options.fixtures, expected, hooks=not options.no_hooks)
    _report(options.format, result, measure.format_coverage)
    return EXIT_OK if result["ok"] else EXIT_FOUND


def _measure_corpus(options: argparse.Namespace) -> int:
    from mandante import measure

    if not options.root.is_dir():
        raise CliError(f"{options.root}: not a directory")
    review_dir = DEFAULT_REVIEW_DIR if options.review else None
    result = measure.corpus(options.root, exclude=options.exclude, review_dir=review_dir)
    _report(options.format, result, measure.format_corpus)
    return EXIT_OK


def _measure_throughput(options: argparse.Namespace) -> int:
    from mandante import measure

    result = measure.throughput(options.fixtures, repeat=options.repeat, spawn=options.spawn)
    _report(options.format, result, measure.format_throughput)
    return EXIT_OK


def _report(
    output: str, result: Mapping[str, Any], formatter: Callable[[Mapping[str, Any]], str]
) -> None:
    import json

    text = formatter(result) if output == "text" else json.dumps(result, indent=2) + "\n"
    _stdout().write(text)


# --- rules ---------------------------------------------------------------------------------


def _rules_list(options: argparse.Namespace) -> int:
    ruleset = _ruleset(options.rules)
    out = _stdout()
    items = sorted(
        (*ruleset.rules, *ruleset.correlations), key=lambda item: item.mandante["rule_id"]
    )
    for item in items:
        kind = "correlation" if item in ruleset.correlations else "rule"
        out.write(
            f"{item.mandante['rule_id']}  {item.mandante['wazuh_id']}  {item.level:<13}"
            f"  {kind:<11}  {item.name}  {item.title}\n"
        )
    return EXIT_OK


def _rules_check(options: argparse.Namespace) -> int:
    from mandante.engine.sigma import RuleError, RuleSet

    try:
        ruleset = RuleSet.load(options.paths or None)
    except RuleError as exc:
        for error in exc.errors:
            print(error, file=sys.stderr)
        print(f"mandante: {len(exc.errors)} problem(s) found", file=sys.stderr)
        return EXIT_FOUND
    _stdout().write(
        f"{len(ruleset.rules)} rules and {len(ruleset.correlations)} correlations load cleanly\n"
    )
    return EXIT_OK


# --- Shared --------------------------------------------------------------------------------


def _ruleset(paths: Sequence[Path] | None) -> RuleSet:
    from mandante.engine.sigma import RuleSet

    return RuleSet.load(paths)


def _stdout() -> TextIO:
    """stdout as UTF-8 with LF endings, so JSON Lines are identical on every platform."""
    stream = sys.stdout
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
    return stream


@contextlib.contextmanager
def _output(path: Path | None) -> Iterator[TextIO]:
    """``path`` truncated and owner-only where modes apply (alerts name paths), else stdout."""
    if path is None or str(path) == "-":
        yield _stdout()
        return
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        yield handle


@contextlib.contextmanager
def _optional_output(path: Path | None) -> Iterator[TextIO | None]:
    if path is None:
        yield None
        return
    with _output(path) as handle:
        yield handle


def _require_existing(paths: Iterable[Path]) -> None:
    """Fail before any work (loading rules, opening outputs) when an input path is missing."""
    for path in paths:
        if not path.exists():
            raise CliError(f"{path}: no such file or directory")


def _distinct_files(*paths: Path | None) -> None:
    """Refuse an output that would overwrite the input or the other output."""
    seen: dict[Path, Path] = {}
    for path in paths:
        if path is None or str(path) == "-":
            continue
        resolved = path.resolve()
        if resolved in seen:
            raise CliError(f"{path} and {seen[resolved]} are the same file")
        seen[resolved] = path
