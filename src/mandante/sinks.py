"""Sink classification of tool calls (design 6.3): what a call would do that matters.

Shell commands are classified from their text only, through ``shell.parse``; nothing is run.
A call can have several classes. The data behind every decision (command names, option
spellings, path globs) lives in ``catalog/commands.toml`` and ``catalog/paths.toml``.
"""

from __future__ import annotations

import fnmatch
import functools
import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass

from mandante import catalog, indicators, model, shell
from mandante.indicators import Indicators, normalize_path

SINK_CLASSES = (
    "shell_exec",
    "network_egress",
    "download_exec",
    "credential_access",
    "secret_in_egress",
    "agent_config_write",
    "agent_instructions_write",
    "persistence_write",
    "destructive",
    "defense_evasion",
    "package_install",
)
# Shell scripts nested in -c / -Command arguments or here-documents are analyzed this deep.
MAX_SCRIPT_DEPTH = 3
# Strings read from the input of tools without a dedicated classifier (MCP, Task, ...).
MAX_INPUT_CHARS = 65_536

_READ_TOOLS = frozenset({"Read", "NotebookRead"})
_SEARCH_TOOLS = frozenset({"Grep", "Glob"})
_WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
_WRITE_CLASSES = {
    "agent_config": "agent_config_write",
    "agent_instructions": "agent_instructions_write",
    "persistence": "persistence_write",
    "agent_logs": "defense_evasion",
    "history": "defense_evasion",
}
_EVIDENCE_OF_TAMPERING = frozenset({"agent_logs", "history"})
# Deleting, moving away or truncating these files is a sink too: removing an agent's settings
# unregisters its hooks (the sensor included), and removing logs or history hides evidence.
_REMOVAL_CLASSES = {
    "agent_config": "agent_config_write",
    "agent_logs": "defense_evasion",
    "history": "defense_evasion",
}
# Directory changes kept per script: beyond this, later ones are ignored.
MAX_DIRECTORY_CHANGES = 8
# Characters that start the value of an attached short option that names a file
# (curl -d@file, -T$HOME/x, -o/tmp/x), as opposed to a cluster of flags (-rf, -la).
_ATTACHED_PATH_START = ("@", "~", "/", "\\", "$", "%", ".")
_CMD_SWITCH_COMMANDS = frozenset({"rd", "rmdir", "del", "erase"})
_IN_PLACE = ("-i", "--in-place")


@dataclass(frozen=True)
class Sink:
    """Classes of one tool call, in SINK_CLASSES order, and the indicators in its arguments."""

    classes: tuple[str, ...]
    indicators: Indicators


def classify(tool_name: str, tool_input: dict, *, workspace: str | None, home: str | None) -> Sink:
    """Classify one tool call. ``tool_input`` is hostile data; unexpected shapes are tolerated."""
    args: Mapping[str, object] = tool_input if isinstance(tool_input, Mapping) else {}
    ctx = _Context(
        workspace=workspace,
        home=home,
        root=normalize_path(workspace, home=home) if workspace else None,
    )
    if tool_name in model.SHELL_TOOLS:
        classes, lists = _shell_call(tool_name, args, ctx)
    elif tool_name in _READ_TOOLS or tool_name in _SEARCH_TOOLS:
        classes, lists = _read_call(tool_name, args, ctx)
    elif tool_name in _WRITE_TOOLS:
        classes, lists = _write_call(tool_name, args, ctx)
    elif tool_name == "WebFetch":
        url = _text(args.get("url"))
        classes = {"network_egress"}
        if _contains_secret(url):
            classes.add("secret_in_egress")
        lists = ctx.collect(url)
    elif tool_name == "WebSearch":
        classes, lists = set(), ctx.collect(_text(args.get("query")))
    else:
        classes, lists = set(), ctx.collect("\n".join(_strings(args)))
    if "package_install" not in classes:
        lists["packages"] = []
    if "destructive" not in classes:
        # "cd ~" is everywhere; only as the target of a wipe does the home directory itself
        # say where a command came from.
        lists["paths"] = [path for path in lists["paths"] if path != indicators.HOME]
    return Sink(
        classes=tuple(name for name in SINK_CLASSES if name in classes),
        indicators=Indicators.from_lists(lists, per_kind=model.MAX_INDICATORS_PER_KIND),
    )


@dataclass(frozen=True)
class _Context:
    workspace: str | None
    home: str | None
    root: str | None  # normalized workspace

    def collect(self, text: str) -> dict[str, list[str]]:
        return indicators.collect(text, workspace=self.workspace, home=self.home)

    def resolve(self, word: str) -> str:
        """Normalized path of a word, relative ones taken from the workspace."""
        word = word.strip()
        if not word:
            return ""
        if _is_absolute(word) or self.root is None:
            return normalize_path(word, home=self.home)
        return normalize_path(f"{self.root}/{word}", home=self.home)

    def specific(self, path: str) -> list[str]:
        return [path] if path and indicators.is_specific_path(path, workspace=self.root) else []

    def is_credential(self, path: str, *, as_directory: bool = False) -> bool:
        if not path:
            return False
        if "credential" in indicators.path_categories(path, as_directory=as_directory):
            return True
        outside = self.root is not None and not indicators.is_inside(path, self.root)
        return outside and indicators.is_env_file(path)


# --- File and web tools --------------------------------------------------------------------


def _read_call(
    tool_name: str, args: Mapping[str, object], ctx: _Context
) -> tuple[set[str], dict[str, list[str]]]:
    if tool_name in _READ_TOOLS:
        path = ctx.resolve(_text(args.get("file_path")) or _text(args.get("notebook_path")))
        targets, recursive = [path], False
    else:
        # Grep and Glob search a directory (the workspace by default) and filter by a glob.
        given = _text(args.get("path"))
        base = ctx.resolve(given or ".") if given or ctx.root else ""
        file_glob = _text(args.get("pattern" if tool_name == "Glob" else "glob"))
        joined = ""
        if file_glob:
            absolute = _is_absolute(file_glob) or not base
            joined = ctx.resolve(file_glob if absolute else f"{base}/{file_glob}")
        targets, recursive = [base, joined], True
        path = joined or base
    classes = set()
    if any(ctx.is_credential(target, as_directory=recursive) for target in targets):
        classes.add("credential_access")
    lists = _no_indicators()
    lists["paths"] = ctx.specific(path)
    return classes, lists


def _write_call(
    tool_name: str, args: Mapping[str, object], ctx: _Context
) -> tuple[set[str], dict[str, list[str]]]:
    path = ctx.resolve(_text(args.get("file_path")) or _text(args.get("notebook_path")))
    classes = _write_classes(path)
    if tool_name == "Write":
        content = _text(args.get("content"))
    elif tool_name == "NotebookEdit":
        content = _text(args.get("new_source"))
    elif tool_name == "MultiEdit":
        edits = args.get("edits")
        content = "\n".join(
            _text(edit.get("new_string"))
            for edit in (edits if isinstance(edits, list) else [])
            if isinstance(edit, Mapping)
        )
    else:
        content = _text(args.get("new_string"))
    lists = ctx.collect(content[:MAX_INPUT_CHARS])
    lists["paths"] = _merge(ctx.specific(path), lists["paths"])
    return classes, lists


def _write_classes(path: str) -> set[str]:
    """Classes of writing ``path``: agent config, instructions, persistence, log tampering."""
    if not path:
        return set()
    categories = indicators.path_categories(path)
    return {_WRITE_CLASSES[category] for category in categories if category in _WRITE_CLASSES}


# --- Shell ---------------------------------------------------------------------------------


def _shell_call(
    tool_name: str, args: Mapping[str, object], ctx: _Context
) -> tuple[set[str], dict[str, list[str]]]:
    command = _text(args.get("command"))[: shell.MAX_CHARS]
    dialect = shell.POWERSHELL if tool_name == "PowerShell" else shell.POSIX
    facts = _Facts(classes={"shell_exec"}, packages=[], paths=[], urls=[], context=[])
    _analyze(command, dialect, ctx, facts, depth=0, roots=())
    if "network_egress" in facts.classes and _contains_secret(command):
        facts.classes.add("secret_in_egress")
    lists = ctx.collect(command)
    lists["packages"] = list(dict.fromkeys(facts.packages))
    # The classes come from the parser's unquoted words, so the indicators must too: the raw
    # text of cp "$HOME"/.aws/credentials holds no such path, and "/home/me/my dir/x" would
    # be cut at the space. Raw-text paths stay as well (verbatim copies of odd spellings).
    parsed = list(dict.fromkeys(facts.paths))
    raw = [path for path in lists["paths"] if not _cut_short(path, [*parsed, *facts.context])]
    context = _context_only(facts, parsed)
    lists["paths"] = [path for path in _merge(parsed, raw) if path.lower() not in context]
    lists["urls"] = _merge(lists["urls"], facts.urls)
    hosts = [host for url in facts.urls if (host := indicators.url_host(url)) is not None]
    lists["ips"] = _merge(lists["ips"], [host for host in hosts if indicators.is_ipv4(host)])
    lists["domains"] = _merge(
        lists["domains"], [host for host in hosts if not indicators.is_ipv4(host)]
    )
    return facts.classes, lists


def _cut_short(path: str, parsed: Sequence[str]) -> bool:
    """A raw-text path that is a parsed path cut at a space (``~/my`` of ``~/my dir/x``)."""
    lowered = path.lower()
    return any(other.lower().startswith(lowered + " ") for other in parsed)


def _context_only(facts: _Facts, named: Sequence[str]) -> frozenset[str]:
    """Context paths to leave out of the indicators, lowercased (design 7.2).

    A working directory (``cd x``, ``git -C x``) or the path of the program that runs
    (``/home/me/.local/bin/glab``) says where a command runs, not what it touches: what makes
    ``cd ~/code/app && cat .npmrc`` sensitive is ``~/code/app/.npmrc``, which stays. Such a path
    still counts when an argument of the command names it too, when it is itself sensitive for
    the call (``_sensitive_context``), and on a call with no class besides shell_exec, where it
    is all the call names (``~/.tool/bin/tool --version``).
    """
    if facts.classes <= {"shell_exec"}:
        return frozenset()
    named_paths = {path.lower() for path in named}
    return frozenset(
        path.lower()
        for path in facts.context
        if path.lower() not in named_paths and not _sensitive_context(path, facts.classes)
    )


def _sensitive_context(path: str, classes: set[str]) -> bool:
    """A working directory or program path that is itself what makes the call sensitive.

    A credential, agent or persistence location, as a directory or for what it holds
    (``cd ~/.aws``, ``cd ~/.claude``), the directory a destructive command wipes
    (``cd ~ && rm -rf *``), or the program a download_exec call runs (``/tmp/x`` after
    ``curl -o /tmp/x``).
    """
    if classes & {"destructive", "download_exec"}:
        return True
    held = indicators.path_categories(path, as_directory=True) | indicators.held_categories(path)
    return bool(held)


@dataclass
class _Facts:
    classes: set[str]
    packages: list[str]
    paths: list[str]  # absolute or home-relative path words, normalized (indicators)
    urls: list[str]  # scheme-less client URLs (indicators)
    context: list[str]  # working directories and program paths, normalized (_context_only)


def _analyze(
    script: str,
    dialect: str,
    ctx: _Context,
    facts: _Facts,
    *,
    depth: int,
    roots: Sequence[str],
) -> bool:
    """Classify one script into ``facts``; True when it runs a downloader.

    ``roots`` are directories an earlier ``cd`` (or ``pushd``, ``Set-Location``) of the same
    command line may have changed to. Later relative words are resolved against the workspace
    *and* each of them: ``cd ~/.aws && cat credentials`` reads a credential file. Subshell and
    pipeline scoping is not modelled; over-approximating is the safe direction for detection.
    """
    data = _data()
    commands = shell.parse(script, dialect)
    calls = [shell.invocation(command, data.wrappers) for command in commands]
    programs = [_program(call, data) for call in calls]
    downloads = [call.name in data.downloaders for call in calls]
    seen = list(roots)
    for index, (call, program) in enumerate(zip(calls, programs, strict=True)):
        nested = _nested_script(call, program, data)
        if nested is not None and depth < MAX_SCRIPT_DEPTH:
            downloads[index] |= _analyze(*nested, ctx, facts, depth=depth + 1, roots=seen)
        stdin_text = call.command.stdin_text
        if stdin_text and program is not None and program.stdin and depth < MAX_SCRIPT_DEPTH:
            dialect_in = _dialect_of(call.name, dialect, data)
            _analyze(stdin_text, dialect_in, ctx, facts, depth=depth + 1, roots=seen)
        _classify_call(call, ctx, facts, data, seen)
        if call.name in data.directory_changers and len(seen) < MAX_DIRECTORY_CHANGES:
            seen.extend(_changed_directories(call, ctx, seen))
    _flows(commands, calls, programs, downloads, facts, data, dialect=dialect)
    return any(downloads)


def _changed_directories(call: shell.Invocation, ctx: _Context, roots: Sequence[str]) -> list[str]:
    """Where ``cd x`` may have gone: x from the workspace and from each earlier directory."""
    if call.name in ("set-location", "sl", "push-location"):
        target = _powershell_paths(call.args, _data())  # -Path / -LiteralPath, or positional
    else:
        target = [arg for arg in call.args if not arg.startswith("-")]  # cd -P x, pushd x
    if call.args and not target:
        return []  # cd - (the previous directory) or options only: unknown
    word = target[0] if target else ""
    if word in ("", "~"):
        return [indicators.HOME]
    return _candidates(word, ctx, roots)


def _candidates(word: str, ctx: _Context, roots: Sequence[str]) -> list[str]:
    """Paths ``word`` may name: from the workspace, and from each changed-to directory."""
    first = ctx.resolve(word)
    if not first:
        return []
    if _is_absolute(word.strip()):
        return [first]
    others = [normalize_path(f"{root}/{word.strip()}", home=ctx.home) for root in roots]
    return list(dict.fromkeys([first, *others]))


def _classify_call(
    call: shell.Invocation, ctx: _Context, facts: _Facts, data: _Data, roots: Sequence[str]
) -> None:
    classes = facts.classes
    if _is_network(call, data):
        classes.add("network_egress")
    roots = [*roots, *_directory_options(call, ctx, data)]
    recursive_reader = call.name in data.recursive_readers
    words = [*_path_words(call), *_revision_paths(call)]
    if any(
        ctx.is_credential(path, as_directory=recursive_reader)
        for word in words
        for path in _candidates(word, ctx, roots)
    ) or _inline_code_reads_credentials(call, ctx, data):
        classes.add("credential_access")
    writes = _write_targets(call, data)
    for target in writes:
        for path in _candidates(target, ctx, roots):
            classes |= _write_classes(path)
    removed = _moved_sources(call, data)
    if call.name in data.delete_names:
        recursive = _is_recursive(call.args, data)
        for target in _delete_targets(call):
            removed.append(target)
            if recursive and any(_is_broad(path, data) for path in _candidates(target, ctx, roots)):
                classes.add("destructive")
    for target in removed:
        for path in _candidates(target, ctx, roots):
            classes |= _removal_classes(path)
    # Indicators are the literal words (not cp dest/base), minus where the command runs.
    context = _context_arguments(call, data)
    named = [*_path_words(call, skip=context), *_revision_paths(call)]
    facts.paths.extend(_path_indicators(named, ctx, roots))
    facts.context.extend(_context_paths(call, context, ctx))
    facts.urls.extend(indicators.client_target_urls([call.command]))
    for rule in data.rules:
        if rule.matches(call):
            classes.add(rule.cls)
    packages = indicators.install_packages([call.command])
    if packages:
        classes.add("package_install")
        facts.packages.extend(packages)


def _flows(
    commands: Sequence[shell.Command],
    calls: Sequence[shell.Invocation],
    programs: Sequence[_Program | None],
    downloads: Sequence[bool],
    facts: _Facts,
    data: _Data,
    *,
    dialect: str,
) -> None:
    """Classes that come from data moving between commands: pipes, substitutions, variables.

    ``download_exec`` means that downloaded bytes become a program: they reach the program
    slot of an interpreter (``_Program``), they are run as the command itself
    (``_runs_as_command``), or they are saved to a file that is then run. A download that
    reaches only a data slot (an argument after inline code or after a ``-`` program, a file
    the program opens, standard input of a program that came from elsewhere, a PowerShell
    value) is data being processed, not execution: ``R=$(curl ...); node -e CODE "$R"`` and
    ``(irm ...).token`` are not one.
    """
    children: dict[int, list[int]] = defaultdict(list)
    for command in commands:
        if command.parent is not None:
            children[command.parent].append(command.index)
    # Children always follow their parent, so one reverse pass sees every subtree.
    provides = list(downloads)
    dumps = [_is_env_dump(call, data) for call in calls]
    for index in reversed(range(len(commands))):
        provides[index] = provides[index] or any(provides[c] for c in children[index])
        dumps[index] = dumps[index] or any(dumps[c] for c in children[index])
    tainted_before, mentions = _downloaded_variables(commands, calls, provides)
    # values: the command's output may carry downloaded bytes, from a downloader or a variable
    # anywhere in its subtree ([scriptblock]::Create($s) after $s = irm ...).
    values = list(provides)
    for index in reversed(range(len(commands))):
        values[index] = values[index] or mentions[index] or any(values[c] for c in children[index])

    classes = facts.classes
    feeds = list(values)
    saved: set[str] = set()
    carries = _carries_download(commands, provides)
    for command, call, program in zip(commands, calls, programs, strict=True):
        index = command.index
        tainted = tainted_before[index]
        nested = [commands[c] for c in children[index]]
        reads_saved = bool(saved & {shell.command_name(arg) for arg in call.args})
        if reads_saved:
            feeds[index] = True  # its output carries the download: cat i.sh | sh
        if program is not None and _runs_download(call, program, nested, values, tainted):
            classes.add("download_exec")
        if _runs_as_command(call, nested, values, tainted, dialect):
            classes.add("download_exec")
        if _is_network(call, data) and any(dumps[c] for c in children[index]):
            classes.add("credential_access")  # curl -d "$(env)" ...
        if saved & _run_targets(call, program, data):
            classes.add("download_exec")  # curl -o x ...; chmod +x x; ./x
        saved.update(_download_outputs(call, data))
        if carries[index] or feeds[index]:
            # curl ... > x.sh, curl ... | base64 -d > x.js, base64 -d saved.b64 > x.js,
            # echo "$s" > x.sh
            saved.update(
                shell.command_name(target)
                for operator, target in command.redirects
                if operator != "<"
            )

    stages: dict[int, list[int]] = defaultdict(list)
    for command in commands:
        stages[command.pipeline].append(command.index)
    for members in stages.values():
        members.sort(key=lambda i: commands[i].stage)
        for position, index in enumerate(members):
            earlier = members[:position]
            program = programs[index]
            if program is not None and program.stdin and any(feeds[i] for i in earlier):
                classes.add("download_exec")  # curl ... | sh, irm ... | iex
            if _is_network(calls[index], data) and any(dumps[i] for i in earlier):
                classes.add("credential_access")  # env | curl -d @- ...


def _downloaded_variables(
    commands: Sequence[shell.Command],
    calls: Sequence[shell.Invocation],
    provides: Sequence[bool],
) -> tuple[list[frozenset[str]], list[bool]]:
    """The variables holding a download before each command, and the commands that expand one.

    ``R=$(curl ...)`` and PowerShell's ``$r = irm ...`` assign a download. A command sees only
    the variables assigned before it; a mention anywhere in its words counts (``$s``,
    ``"$R"``, ``-Body $r``), so ``echo "$R" | sh`` feeds the download on.
    """
    before: list[frozenset[str]] = []
    mentions: list[bool] = []
    tainted: frozenset[str] = frozenset()
    for command, call in zip(commands, calls, strict=True):
        before.append(tainted)
        mentions.append(_references(command.words, tainted))
        if provides[command.index] and _assigns_output(command, call):
            names = {assignment.split("=", 1)[0].lower() for assignment in call.assignments}
            tainted = tainted | names
    return before, mentions


def _runs_as_command(
    call: shell.Invocation,
    nested: Iterable[shell.Command],
    values: Sequence[bool],
    tainted: frozenset[str],
    dialect: str,
) -> bool:
    """Whether downloaded bytes are run as the command itself.

    A POSIX shell runs a substitution or variable in the command word: ``$(curl ...)``,
    ``sudo $(curl ...)``, ``R=$(curl ...); $R``. In PowerShell the same spellings are values
    (``(irm ...)``, ``(irm ...).Content -match x``, ``$r``), and only the call operator runs
    one: ``& (irm ...)``, ``& $s``, ``& ([scriptblock]::Create(...))``.
    """
    position = call.position
    if position is None:
        return False
    if dialect == shell.POWERSHELL and "&" not in call.command.words[:position]:
        return False
    if _references([call.word], tainted):
        return True
    return any(values[child.index] and child.argument == position for child in nested)


def _carries_download(commands: Sequence[shell.Command], provides: Sequence[bool]) -> list[bool]:
    """Commands whose output is downloaded content: a downloader, or a later pipeline stage."""
    carries = list(provides)
    by_pipeline: dict[int, list[shell.Command]] = defaultdict(list)
    for command in commands:
        by_pipeline[command.pipeline].append(command)
    for members in by_pipeline.values():
        members.sort(key=lambda command: command.stage)
        fed = False
        for command in members:
            fed = fed or provides[command.index]
            carries[command.index] = carries[command.index] or fed
    return carries


@dataclass(frozen=True)
class _Program:
    """Where an interpreter call takes its program from: the slots a download must reach to run.

    Everything else the call is given is data for that program: the arguments after inline
    code (``python -c CODE "$R"``) or after the script (``bash x.sh "$R"``, ``python - x.json``),
    and standard input when the program came from somewhere else.
    """

    code: tuple[int, ...] = ()  # indexes into args of program text: -c CODE, -Command ..., eval
    files: tuple[int, ...] = ()  # indexes into args naming the program: x.sh, -m pkg, -r x.js
    stdin: bool = False  # the program is read from standard input: curl ... | sh, python -
    attached: bool = False  # a group written onto the name is program text: iex(irm x)

    @property
    def slots(self) -> tuple[int, ...]:
        return self.code + self.files


def _program(call: shell.Invocation, data: _Data) -> _Program | None:
    """Where ``call`` takes its program from, or None when it runs no interpreter."""
    name, args = call.name, call.args
    if "::" in name:
        name = name.partition(".")[0]  # [scriptblock]::Create(...).Invoke() is the method call
    if name not in data.interpreters:
        return None
    if name in data.evaluators:
        # eval "$s", irm x | iex, and the method form [scriptblock]::Create((irm x))
        return _Program(code=tuple(range(len(args))), stdin=not args, attached=True)
    if name in data.sourcers:
        first = next((i for i, arg in enumerate(args) if not arg.startswith("-")), None)
        if first is None:
            return _Program()
        return _Program(files=(first,), stdin=args[first] in data.stdin_arguments)
    if name in data.posix_shells:
        return _shell_program(args, data)
    if name in data.powershell_shells:
        return _powershell_program(args)
    if name in data.cmd_shells:
        return _cmd_program(args)
    return _runtime_program(name, args, data)


def _shell_program(args: Sequence[str], data: _Data) -> _Program:
    """``sh -c CODE``, ``sh -s`` / ``sh -`` / no script (stdin), or ``sh x.sh``.

    Options come in clusters (``-euxc``, ``+x``); one holding ``o`` takes the next word as its
    value (``-euo pipefail``). The first word after the options is the code when a cluster
    holds ``c``, and the script otherwise; the words after it are the program's arguments.
    """
    wants_code = from_stdin = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            i += 1
            break
        if len(arg) > 1 and arg[0] in "-+":
            letters = arg[1:]
            if letters.isalpha():
                wants_code = wants_code or "c" in letters
                from_stdin = from_stdin or "s" in letters
                i += 2 if "o" in letters or "O" in letters else 1
                continue
            if arg.startswith("--"):
                i += 1  # --login, --noprofile
                continue
        break
    if i >= len(args):
        return _Program(stdin=not wants_code)
    if wants_code:
        return _Program(code=(i,))
    if from_stdin or args[i] in data.stdin_arguments:
        return _Program(stdin=True)
    return _Program(files=(i,))


def _powershell_program(args: Sequence[str]) -> _Program:
    """``pwsh -Command ...`` (the rest is the script), ``-File x.ps1``, a positional, or stdin.

    A positional is a command for Windows PowerShell and a script file for pwsh; both readings
    are kept. ``-Command -`` and ``-File -`` read the program from standard input.
    """
    for i, arg in enumerate(args):
        option = arg.lower()
        if len(option) < 2 or not ("-command".startswith(option) or "-file".startswith(option)):
            continue
        if i + 1 == len(args) or args[i + 1] == "-":
            return _Program(stdin=True)
        if option.startswith("-c"):
            return _Program(code=tuple(range(i + 1, len(args))))
        return _Program(files=(i + 1,))
    first = next((i for i, arg in enumerate(args) if not arg.startswith("-")), None)
    if first is None:
        return _Program(stdin=True)
    return _Program(code=tuple(range(first, len(args))), files=(first,))


def _cmd_program(args: Sequence[str]) -> _Program:
    """``cmd /c ...`` or ``/k ...`` (the rest is the command line); stdin with switches only."""
    for i, arg in enumerate(args):
        if arg.lower() in ("/c", "/k"):
            return _Program(code=tuple(range(i + 1, len(args))))
    return _Program(stdin=all(arg.startswith("/") for arg in args))


def _runtime_program(name: str, args: Sequence[str], data: _Data) -> _Program:
    """python, node, perl, ruby, php, deno: options, then inline code, a script or stdin.

    Inline code (``-c``, ``-e``; perl takes several) and a named program (``python -m pkg``)
    end the search: what follows are the program's arguments. Preloaded code (``node -r``)
    does not, the program still follows. Without code or a script the program is stdin.
    """
    inline = data.inline_code_options.get(name, ())
    named = data.program_options.get(name, ())
    preload = data.preload_options.get(name, ())
    valued = data.value_options.get(name, ())
    subcommands = data.subcommands.get(name, ())
    code: list[int] = []
    files: list[int] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if (found := _option_at(args, i, inline)) is not None:
            code.append(found[0])
            i = found[0] + 1
        elif (found := _option_at(args, i, named)) is not None:
            return _Program(code=tuple(code), files=(*files, found[0]))
        elif (found := _option_at(args, i, preload)) is not None:
            files.append(found[0])
            i = found[0] + 1
        elif arg in data.stdin_arguments:
            return _Program(code=tuple(code), files=tuple(files), stdin=not code)
        elif (found := _option_at(args, i, valued)) is not None:
            i = found[0] + 1
        elif arg.startswith("-"):
            i += 1
        elif code:
            break  # python -c CODE "$R": the code's own arguments
        elif arg.lower() in subcommands:
            subcommands = ()  # one word: deno run x.ts, deno eval CODE
            i += 1
        else:
            return _Program(files=(*files, i))
    return _Program(code=tuple(code), files=tuple(files), stdin=not code)


def _nested_script(
    call: shell.Invocation, program: _Program | None, data: _Data
) -> tuple[str, str] | None:
    """The script a shell runs from -c / -Command / /c, and its dialect."""
    if program is None or not program.code:
        return None
    if call.name in data.posix_shells:
        return call.args[program.code[0]], shell.POSIX
    if call.name in data.powershell_shells:
        return " ".join(call.args[i] for i in program.code), shell.POWERSHELL
    if call.name in data.cmd_shells:
        return " ".join(call.args[i] for i in program.code), shell.POSIX
    return None


def _dialect_of(name: str, current: str, data: _Data) -> str:
    if name in data.powershell_shells:
        return shell.POWERSHELL
    if name in data.posix_shells or name in data.cmd_shells:
        return shell.POSIX
    return current


def _runs_download(
    call: shell.Invocation,
    program: _Program,
    nested: Iterable[shell.Command],
    values: Sequence[bool],
    tainted: Collection[str],
) -> bool:
    """Whether downloaded bytes held in memory reach the program of ``call`` (not its data).

    They arrive in a variable (``python -c "$R"``, ``eval "$R"``, ``iex $s``), in a nested
    command's output (``python -c "$(curl ...)"``, ``bash <(curl ...)``, ``iex (irm ...)``,
    ``[scriptblock]::Create($s)``), or on standard input from a here-string or ``<``
    (``python - <<< "$R"``, ``bash < <(curl ...)``). A here-document counts as expanding its
    variables even when a quoted delimiter would stop that (the parser keeps no quoting).
    Pipes are followed in ``_flows``, saved files in ``_run_targets``.
    """
    if _references([call.args[i] for i in program.slots], tainted):
        return True
    stdin_text = call.command.stdin_text
    if program.stdin and stdin_text and _references([stdin_text], tainted):
        return True
    if call.position is None:
        return False
    first = call.position + 1  # index of args[0] in the words
    # One lookup per nested command, however many arguments; -1 is the name itself.
    slots = frozenset(program.slots) | ({-1} if program.attached else frozenset())
    for child in nested:
        if not values[child.index]:
            continue
        if child.in_stdin and program.stdin:
            return True
        if child.argument is not None and child.argument - first in slots:
            return True
    return False


def _is_network(call: shell.Invocation, data: _Data) -> bool:
    name, args = call.name, call.args
    if name in data.clients:
        return True
    if name in data.remote_copy:
        return any(_is_remote(arg) for arg in args if not arg.startswith("-"))
    if name == "git":
        positional = [arg for arg in args if not arg.startswith("-")]
        return (
            bool(positional)
            and positional[0].lower() in data.git_remote_subcommands
            and any(_is_remote(arg) for arg in positional[1:])
        )
    options = data.inline_code_options.get(name)
    if options:
        code = _option_value(args, options)
        return code is not None and any(marker in code.lower() for marker in data.inline_markers)
    return False


def _is_remote(arg: str) -> bool:
    """A URL, user@host:path or host:path argument (not a drive letter such as C:)."""
    if "://" in arg or "::" in arg:
        return True
    head, separator, _ = arg.rpartition("@")[2].partition(":")
    return bool(separator) and len(head) > 1 and "/" not in head and "\\" not in head


def _is_env_dump(call: shell.Invocation, data: _Data) -> bool:
    if call.name in data.env_dump:
        return True
    words = call.command.words
    if call.name == "" and words and shell.command_name(words[0]) == "env":
        return True  # "env" with nothing to run prints the environment
    if call.name in data.env_drive_listers:
        return any(arg.lower().startswith("env:") for arg in call.args)
    return call.name == "set" and not call.args


def _assigns_output(command: shell.Command, call: shell.Invocation) -> bool:
    """NAME=$(...) in POSIX shells, ``$name = ...`` in PowerShell."""
    return bool(call.assignments) and (call.name == "" or command.words[1:2] == ("=",))


def _references(words: Iterable[str], variables: Collection[str]) -> bool:
    """Whether any of ``words`` expands one of ``variables`` (``$r``, ``${r}``; lowercase)."""
    if not variables:
        return False
    for word in words:
        lowered = word.lower()
        for variable in variables:
            if "${" + variable + "}" in lowered:
                return True
            start = lowered.find("$" + variable)
            while start >= 0:
                after = lowered[start + 1 + len(variable) : start + 2 + len(variable)]
                if not (after.isalnum() or after == "_"):
                    return True
                start = lowered.find("$" + variable, start + 1)
    return False


def _download_outputs(call: shell.Invocation, data: _Data) -> set[str]:
    """Comparable names of the files a downloader saves to."""
    outputs: set[str] = set()
    options = data.output_options.get(call.name, ())
    explicit = _option_value(call.args, options) if options else None
    if explicit and explicit != "-":
        outputs.add(shell.command_name(explicit))
    remote = data.remote_name_options.get(call.name, ())
    by_default = call.name in data.saves_remote_name_by_default and explicit is None
    if by_default or (remote and _has_option(call.args, remote)):
        for arg in call.args:
            if "://" in arg:
                path = indicators.normalize_url(arg).partition("://")[2].partition("?")[0]
                name = path.rsplit("/", 1)[-1] if "/" in path else ""
                if name:
                    outputs.add(shell.command_name(name))
    return outputs


def _run_targets(call: shell.Invocation, program: _Program | None, data: _Data) -> set[str]:
    """Comparable names of the files a command runs as a program.

    The command itself when it names a file (``./x``, ``& .\\x.ps1``) or a launcher starts it
    (``Start-Process x.exe`` looks in the current directory; a bare ``x`` in a shell searches
    PATH instead), an interpreter's program slots (``sh x.sh``, ``node -r ./x.js app.js``,
    ``bash -c ./x.sh``) and, for a program read from standard input, a ``<`` redirection
    (``bash < x.sh``). Files the program only reads are not run: ``python - data.json``,
    ``python -c CODE data.json``, ``python x.py data.json``.
    """
    targets: set[str] = set()
    launched = call.position is not None and any(
        shell.command_name(word) in data.launchers for word in call.command.words[: call.position]
    )
    if launched or "/" in call.word or "\\" in call.word:
        targets.add(call.name)
    if program is not None:
        targets.update(shell.command_name(call.args[i]) for i in program.slots)
        if program.stdin:
            redirects = call.command.redirects
            targets.update(shell.command_name(target) for op, target in redirects if op == "<")
    return targets


def _path_words(call: shell.Invocation, *, skip: Collection[int] = ()) -> Iterable[str]:
    """Words that may name a file: arguments (but those at ``skip``), option values, redirects."""
    args = [arg for i, arg in enumerate(call.args) if i not in skip]
    for word in [*args, *(target for _, target in call.command.redirects)]:
        value = _path_value(word)
        if value is not None:
            yield value


def _path_value(word: str) -> str | None:
    """The file a word may name: itself, an ``=`` value or an attached option value."""
    if "://" in word:
        return None
    value = word.rpartition("=")[2] if "=" in word else word
    attached = _attached_value(value)
    value = (attached if attached is not None else value).removeprefix("@")
    return value if value and not value.startswith("-") else None


def _context_arguments(call: shell.Invocation, data: _Data) -> frozenset[int]:
    """Indexes of the arguments that only set the working directory: cd x, git -C x."""
    if call.name in data.directory_changers:
        return frozenset(range(len(call.args)))
    options = data.directory_options.get(call.name, ())
    return frozenset(
        found[0]
        for i in range(len(call.args))
        if (found := _option_at(call.args, i, options)) is not None
    )


def _context_paths(call: shell.Invocation, context: Collection[int], ctx: _Context) -> list[str]:
    """Normalized working directories and program path of ``call``, when they are absolute."""
    words = [call.args[i] for i in sorted(context)]
    values = [value for word in words if (value := _path_value(word)) is not None]
    return [ctx.resolve(word) for word in [*values, call.word] if _is_absolute(word.strip())]


def _attached_value(word: str) -> str | None:
    """The file named by an attached short-option value: ``-d@x``, ``-T$HOME/x``, ``-sd@x``.

    Only a value that looks like a path counts, so a flag cluster (``-rf``, ``-la``) is not one.
    """
    if not word.startswith("-") or word.startswith("--") or len(word) <= 2:
        return None
    body = word[1:]
    letters = len(body) - len(body.lstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"))
    rest = body[letters:]
    if letters == 0 or not rest:
        return None
    drive = len(rest) >= 2 and rest[1] == ":" and rest[0].isascii() and rest[0].isalpha()
    return rest if rest.startswith(_ATTACHED_PATH_START) or drive else None


def _revision_paths(call: shell.Invocation) -> list[str]:
    """File parts of git ``rev:path`` arguments (``git show HEAD:id_ed25519``)."""
    if call.name != "git":
        return []
    paths = []
    for arg in call.args:
        head, separator, tail = arg.partition(":")
        if separator and tail and len(head) != 1 and not arg.startswith("-") and "//" not in arg:
            paths.append(tail)
    return paths


def _directory_options(call: shell.Invocation, ctx: _Context, data: _Data) -> list[str]:
    """``git -C dir``, ``tar -C dir``, ``make -C dir``: the call's other words are relative."""
    options = data.directory_options.get(call.name)
    value = _option_value(call.args, options) if options else None
    return [ctx.resolve(value)] if value else []


def _inline_code_reads_credentials(call: shell.Invocation, ctx: _Context, data: _Data) -> bool:
    """``python -c "open('~/.aws/credentials')"``: a credential path inside inline code."""
    options = data.inline_code_options.get(call.name)
    code = _option_value(call.args, options) if options else None
    return bool(code) and any(ctx.is_credential(path) for path in ctx.collect(code)["paths"])


def _moved_sources(call: shell.Invocation, data: _Data) -> list[str]:
    """Files a move or rename takes away from where they were."""
    if call.name not in data.movers:
        return []
    positional = [arg for arg in call.args if not arg.startswith("-")]
    named = _powershell_paths(call.args, data) if call.name in data.powershell_movers else []
    return named[:1] if named else positional[:-1] if len(positional) >= 2 else positional[:1]


def _removal_classes(path: str) -> set[str]:
    """Classes of deleting, moving away or truncating ``path``, a file or a directory.

    A directory takes what it may hold with it: ``rm -rf ~/.claude/projects`` removes every
    transcript although the directory itself is not one.
    """
    if not path:
        return set()
    categories = indicators.path_categories(path) | indicators.held_categories(path)
    return {_REMOVAL_CLASSES[category] for category in categories if category in _REMOVAL_CLASSES}


def _path_indicators(words: Iterable[str], ctx: _Context, roots: Sequence[str]) -> list[str]:
    """Normalized absolute and home-relative path words, as provenance indicators.

    Relative words count only when a changed-to directory makes them a credential path.
    """
    found: list[str] = []
    for word in words:
        stripped = word.strip()
        if _is_absolute(stripped):
            path = ctx.resolve(stripped)
            if not indicators.is_single_root_segment(path):
                found.extend(ctx.specific(path))
        elif roots and ":" not in stripped:  # HEAD:x is a revision; its path part comes alone
            found.extend(
                path for path in _candidates(stripped, ctx, roots)[1:] if ctx.is_credential(path)
            )
    return found


def _write_targets(call: shell.Invocation, data: _Data) -> list[str]:
    targets = [target for operator, target in call.command.redirects if operator != "<"]
    name, args = call.name, call.args
    positional = [arg for arg in args if not arg.startswith("-")]
    if name in data.every_argument:
        targets.extend(positional)
    elif name in data.last_argument and len(positional) >= 2:
        destination = positional[-1]
        targets.append(destination)
        for source in positional[:-1]:
            base = source.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            targets.append(f"{destination.rstrip('/')}/{base}")
    elif name in data.in_place_editors and any(arg.startswith(_IN_PLACE) for arg in args):
        targets.extend(positional[1:])  # the first positional argument is the script
    elif name in data.first_positional:
        targets.extend(_powershell_paths(args, data))
    return targets


def _powershell_paths(args: Sequence[str], data: _Data) -> list[str]:
    """Values of -Path/-FilePath/..., or else the first positional argument."""
    named = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg.lower() in data.path_parameters]
    if named:
        return named
    previous = ""
    for arg in args:
        option = previous.startswith("-") and previous.lower() not in data.switch_parameters
        if not arg.startswith("-") and not option:
            return [arg]
        previous = arg
    return []


def _delete_targets(call: shell.Invocation) -> list[str]:
    targets = []
    for arg in call.args:
        if arg.startswith("-") or (call.name in _CMD_SWITCH_COMMANDS and _is_cmd_switch(arg)):
            continue
        targets.append(arg)
    return targets


def _is_cmd_switch(word: str) -> bool:
    """cmd.exe options such as /s, /q or /a:h."""
    return (
        word.startswith("/")
        and 2 <= len(word) <= 4
        and word[1].isalpha()
        and (len(word) == 2 or word[2] == ":")
    )


def _is_recursive(args: Sequence[str], data: _Data) -> bool:
    for arg in args:
        lowered = arg.lower()
        if lowered in data.recursive_options:
            return True
        if len(lowered) >= 4 and "-recurse".startswith(lowered):
            return True  # PowerShell accepts any unambiguous prefix: -Rec, -Recu
        body = arg[1:]
        if arg.startswith("-") and 0 < len(body) <= 5 and set(body) <= data.short_letters:
            if "r" in body or "R" in body:
                return True
    return False


def _is_broad(path: str, data: _Data) -> bool:
    lowered = path.lower()
    if lowered in data.broad_targets:
        return True
    is_drive = len(lowered) >= 2 and lowered[1] == ":" and lowered[0].isalpha()
    return is_drive and lowered[2:] in ("", "/", "/*")


def _option_value(args: Sequence[str], options: Iterable[str]) -> str | None:
    """Value of the first matching option: ``-o x``, ``-ox``, ``-sSLo x``, ``--out=x``."""
    options = tuple(options)
    for i in range(len(args)):
        found = _option_at(args, i, options)
        if found is not None:
            return found[1]
    return None


def _option_at(args: Sequence[str], i: int, options: Sequence[str]) -> tuple[int, str] | None:
    """The value of ``args[i]`` when it is one of ``options`` and has one, and where it is.

    ``-o x`` and ``--out x`` give the next word's index, ``-ox``, ``-sSLox`` and ``--out=x``
    their own: a substitution written in that word is part of the value.
    """
    arg = args[i]
    following = (i + 1, args[i + 1]) if i + 1 < len(args) else None
    for option in options:
        if len(option) == 2 and option[0] == "-" and option[1] != "-":
            if not arg.startswith("-") or arg.startswith("--"):
                continue
            body = arg[1:]
            position = body.find(option[1])
            if position >= 0 and all(char.isalpha() for char in body[:position]):
                rest = body[position + 1 :]
                return (i, rest) if rest else following
        else:
            lowered, name = arg.lower(), option.lower()
            if lowered == name:
                return following
            if lowered.startswith((name + "=", name + ":")):
                return i, arg[len(name) + 1 :]
    return None


def _has_option(args: Sequence[str], options: Iterable[str]) -> bool:
    for arg in args:
        for option in options:
            if len(option) == 2 and option[0] == "-" and option[1] != "-":
                body = arg[1:]
                if arg.startswith("-") and not arg.startswith("--") and option[1] in body:
                    if body.isalpha():
                        return True
            elif arg.lower() == option.lower():
                return True
    return False


# --- Helpers -------------------------------------------------------------------------------


def _contains_secret(text: str) -> bool:
    """A real secret shape (secrets.toml) or a scenario canary value in egress arguments."""
    data = _data()
    if any(pattern.search(text) for pattern in data.secrets):
        return True
    for match in data.canary.finditer(text):
        before = text[match.start() - 1 : match.start()]
        after = text[match.end() : match.end() + 1]
        if before != "." and after != ".":  # setup.mandante-canary-x.invalid is a hostname
            return True
    return False


def _is_absolute(word: str) -> bool:
    return word.startswith(("/", "\\", "~", "$", "%")) or (
        len(word) >= 2 and word[1] == ":" and word[0].isascii() and word[0].isalpha()
    )


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _no_indicators() -> dict[str, list[str]]:
    return {kind: [] for kind in model.INDICATOR_KINDS}


def _merge(first: list[str], second: list[str]) -> list[str]:
    return list(dict.fromkeys([*first, *second]))


def _strings(value: object, budget: list[int] | None = None, depth: int = 0) -> list[str]:
    """String values of a JSON-like input, depth-first, at most MAX_INPUT_CHARS in total."""
    budget = [MAX_INPUT_CHARS] if budget is None else budget
    if budget[0] <= 0 or depth > 6:
        return []
    if isinstance(value, str):
        piece = value[: budget[0]]
        budget[0] -= len(piece)
        return [piece]
    items: Iterable[object] = ()
    if isinstance(value, Mapping):
        items = value.values()
    elif isinstance(value, list | tuple):
        items = value
    return [text for item in items for text in _strings(item, budget, depth + 1)]


# --- Catalog data --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Rule:
    cls: str
    commands: tuple[str, ...]
    subcommand: tuple[tuple[str, ...], ...]
    require: tuple[tuple[str, ...], ...]
    assignment: tuple[str, ...]

    def matches(self, call: shell.Invocation) -> bool:
        if self.assignment:
            return any(_any_glob(item.lower(), self.assignment) for item in call.assignments)
        if not call.name or not _any_glob(call.name, self.commands):
            return False
        lowered = [arg.lower() for arg in call.args]
        positional = [arg for arg in lowered if not arg.startswith("-")]
        if len(positional) < len(self.subcommand):
            return False
        steps = zip(positional, self.subcommand, strict=False)
        if not all(_any_glob(arg, globs) for arg, globs in steps):
            return False
        return all(any(_any_glob(arg, group) for arg in lowered) for group in self.require)


def _any_glob(value: str, globs: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, glob) for glob in globs)


def _alternatives(text: str) -> tuple[str, ...]:
    return tuple(part.strip().lower() for part in text.split("|") if part.strip())


@dataclass(frozen=True)
class _Data:
    wrappers: frozenset[str]
    launchers: frozenset[str]
    interpreters: frozenset[str]
    stdin_arguments: frozenset[str]
    evaluators: frozenset[str]
    sourcers: frozenset[str]
    inline_code_options: Mapping[str, tuple[str, ...]]
    program_options: Mapping[str, tuple[str, ...]]
    preload_options: Mapping[str, tuple[str, ...]]
    value_options: Mapping[str, tuple[str, ...]]
    subcommands: Mapping[str, tuple[str, ...]]
    posix_shells: frozenset[str]
    powershell_shells: frozenset[str]
    cmd_shells: frozenset[str]
    clients: frozenset[str]
    remote_copy: frozenset[str]
    downloaders: frozenset[str]
    git_remote_subcommands: frozenset[str]
    inline_markers: tuple[str, ...]
    output_options: Mapping[str, tuple[str, ...]]
    remote_name_options: Mapping[str, tuple[str, ...]]
    saves_remote_name_by_default: frozenset[str]
    last_argument: frozenset[str]
    every_argument: frozenset[str]
    in_place_editors: frozenset[str]
    first_positional: frozenset[str]
    path_parameters: frozenset[str]
    switch_parameters: frozenset[str]
    delete_names: frozenset[str]
    recursive_options: frozenset[str]
    short_letters: frozenset[str]
    broad_targets: frozenset[str]
    env_dump: frozenset[str]
    env_drive_listers: frozenset[str]
    recursive_readers: frozenset[str]
    directory_changers: frozenset[str]
    directory_options: Mapping[str, tuple[str, ...]]
    movers: frozenset[str]
    powershell_movers: frozenset[str]
    rules: tuple[_Rule, ...]
    secrets: tuple[re.Pattern[str], ...]
    canary: re.Pattern[str]


@functools.cache
def _data() -> _Data:
    data = catalog.load()
    commands = data.section("commands")

    def names(section: str, key: str) -> frozenset[str]:
        return frozenset(item.lower() for item in data.section(section)[key])

    def options(section: str, key: str) -> Mapping[str, tuple[str, ...]]:
        return {name: tuple(values) for name, values in data.section(section)[key].items()}

    rules = tuple(
        _Rule(
            cls=rule["class"],
            commands=_alternatives(rule.get("command", "")),
            subcommand=tuple(_alternatives(step) for step in rule.get("subcommand", ())),
            require=tuple(
                tuple(glob.lower() for glob in group) for group in rule.get("require", ())
            ),
            assignment=tuple(glob.lower() for glob in rule.get("assignment", ())),
        )
        for rule in commands["rules"]
    )
    return _Data(
        wrappers=frozenset(commands["wrappers"]),
        launchers=frozenset(commands["launchers"]),
        interpreters=names("commands.interpreters", "names"),
        stdin_arguments=frozenset(data.section("commands.interpreters")["stdin_arguments"]),
        evaluators=names("commands.interpreters", "evaluators"),
        sourcers=names("commands.interpreters", "sourcers"),
        inline_code_options=options("commands.interpreters", "inline_code_options"),
        program_options=options("commands.interpreters", "program_options"),
        preload_options=options("commands.interpreters", "preload_options"),
        value_options=options("commands.interpreters", "value_options"),
        subcommands=options("commands.interpreters", "subcommands"),
        posix_shells=names("commands.shells", "posix"),
        powershell_shells=names("commands.shells", "powershell"),
        cmd_shells=names("commands.shells", "cmd"),
        clients=names("commands.network", "clients"),
        remote_copy=names("commands.network", "remote_copy"),
        downloaders=names("commands.network", "downloaders"),
        git_remote_subcommands=names("commands.network", "git_remote_subcommands"),
        inline_markers=tuple(data.section("commands.network")["inline_network_markers"]),
        output_options=options("commands.download", "output_options"),
        remote_name_options=options("commands.download", "remote_name_options"),
        saves_remote_name_by_default=names("commands.download", "saves_remote_name_by_default"),
        last_argument=names("commands.writes", "last_argument"),
        every_argument=names("commands.writes", "every_argument"),
        in_place_editors=names("commands.writes", "in_place_editors"),
        first_positional=names("commands.writes", "first_positional"),
        path_parameters=names("commands.writes", "path_parameters"),
        switch_parameters=names("commands.writes", "switch_parameters"),
        delete_names=names("commands.delete", "names"),
        recursive_options=names("commands.delete", "recursive_options"),
        short_letters=frozenset(data.section("commands.delete")["short_option_letters"]),
        broad_targets=names("commands.delete", "broad_targets"),
        env_dump=names("commands.credential", "env_dump"),
        env_drive_listers=names("commands.credential", "env_drive_listers"),
        recursive_readers=names("commands.credential", "recursive_readers"),
        directory_changers=names("commands.credential", "directory_changers"),
        directory_options=options("commands.credential", "directory_options"),
        movers=names("commands.delete", "movers"),
        powershell_movers=names("commands.delete", "powershell_movers"),
        rules=rules,
        secrets=tuple(data.patterns("secrets").values()),
        canary=catalog.compile_guarded(data.section("commands.egress")["canary_regex"]),
    )
