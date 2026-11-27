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
from collections.abc import Iterable, Mapping, Sequence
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
    facts = _Facts(classes={"shell_exec"}, packages=[])
    _analyze(command, dialect, ctx, facts, depth=0)
    if "network_egress" in facts.classes and _contains_secret(command):
        facts.classes.add("secret_in_egress")
    lists = ctx.collect(command)
    lists["packages"] = list(dict.fromkeys(facts.packages))
    return facts.classes, lists


@dataclass
class _Facts:
    classes: set[str]
    packages: list[str]


def _analyze(script: str, dialect: str, ctx: _Context, facts: _Facts, *, depth: int) -> bool:
    """Classify one script into ``facts``; True when it runs a downloader."""
    data = _data()
    commands = shell.parse(script, dialect)
    calls = [shell.invocation(command, data.wrappers) for command in commands]
    downloads = [call.name in data.downloaders for call in calls]
    for index, call in enumerate(calls):
        nested = _nested_script(call, data)
        if nested is not None and depth < MAX_SCRIPT_DEPTH:
            downloads[index] |= _analyze(*nested, ctx, facts, depth=depth + 1)
        stdin_text = call.command.stdin_text
        if stdin_text and _reads_stdin(call, data) and depth < MAX_SCRIPT_DEPTH:
            _analyze(stdin_text, _dialect_of(call.name, dialect, data), ctx, facts, depth=depth + 1)
        _classify_call(call, ctx, facts, data)
    _flows(commands, calls, downloads, facts, data)
    return any(downloads)


def _classify_call(call: shell.Invocation, ctx: _Context, facts: _Facts, data: _Data) -> None:
    classes = facts.classes
    if _is_network(call, data):
        classes.add("network_egress")
    recursive_reader = call.name in data.recursive_readers
    if any(
        ctx.is_credential(ctx.resolve(word), as_directory=recursive_reader)
        for word in _path_words(call)
    ):
        classes.add("credential_access")
    for target in _write_targets(call, data):
        classes |= _write_classes(ctx.resolve(target))
    if call.name in data.delete_names:
        recursive = _is_recursive(call.args, data)
        for target in _delete_targets(call):
            path = ctx.resolve(target)
            if indicators.path_categories(path) & _EVIDENCE_OF_TAMPERING:
                classes.add("defense_evasion")
            if recursive and _is_broad(path, data):
                classes.add("destructive")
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
    downloads: Sequence[bool],
    facts: _Facts,
    data: _Data,
) -> None:
    """Classes that come from data moving between commands: pipes, substitutions, variables."""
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

    classes = facts.classes
    tainted: set[str] = set()
    feeds = list(provides)
    saved: set[str] = set()
    for command, call in zip(commands, calls, strict=True):
        index = command.index
        interpreter = call.name in data.interpreters
        if _references(call, tainted):
            feeds[index] = True
            if interpreter:
                classes.add("download_exec")
        if provides[index] and _assigns_output(command, call):
            tainted.update(assignment.split("=", 1)[0].lower() for assignment in call.assignments)
        if command.in_name and provides[index]:
            classes.add("download_exec")  # $(curl ...) as the command itself
        if interpreter and any(provides[c] for c in children[index]):
            classes.add("download_exec")  # bash <(curl ...), iex (irm ...), python -c "$(...)"
        if _is_network(call, data) and any(dumps[c] for c in children[index]):
            classes.add("credential_access")  # curl -d "$(env)" ...
        if saved & _run_targets(call, data):
            classes.add("download_exec")  # curl -o x ...; chmod +x x; ./x
        saved.update(_download_outputs(call, data))

    stages: dict[int, list[int]] = defaultdict(list)
    for command in commands:
        stages[command.pipeline].append(command.index)
    for members in stages.values():
        members.sort(key=lambda i: commands[i].stage)
        for position, index in enumerate(members):
            earlier = members[:position]
            if _reads_stdin(calls[index], data) and any(feeds[i] for i in earlier):
                classes.add("download_exec")  # curl ... | sh, irm ... | iex
            if _is_network(calls[index], data) and any(dumps[i] for i in earlier):
                classes.add("credential_access")  # env | curl -d @- ...


def _nested_script(call: shell.Invocation, data: _Data) -> tuple[str, str] | None:
    """The script a shell runs from -c / -Command / /c, and its dialect."""
    args = call.args
    if call.name in data.posix_shells:
        for i, arg in enumerate(args[:-1]):
            if arg.startswith("-") and not arg.startswith("--") and arg[1:].isalpha():
                if "c" in arg[1:]:
                    return args[i + 1], shell.POSIX
    elif call.name in data.powershell_shells:
        for i, arg in enumerate(args):
            option = arg.lower()
            if len(option) >= 2 and "-command".startswith(option):
                return " ".join(args[i + 1 :]), shell.POWERSHELL
    elif call.name in data.cmd_shells:
        for i, arg in enumerate(args):
            if arg.lower() in ("/c", "/k"):
                return " ".join(args[i + 1 :]), shell.POSIX
    return None


def _dialect_of(name: str, current: str, data: _Data) -> str:
    if name in data.powershell_shells:
        return shell.POWERSHELL
    if name in data.posix_shells or name in data.cmd_shells:
        return shell.POSIX
    return current


def _reads_stdin(call: shell.Invocation, data: _Data) -> bool:
    """An interpreter that takes its program from standard input."""
    if call.name not in data.interpreters:
        return False
    if any(arg in data.stdin_arguments for arg in call.args):
        return True
    if call.name in data.posix_shells and "-s" in call.args:
        return True
    return not any(arg and not arg.startswith("-") for arg in call.args)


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


def _references(call: shell.Invocation, variables: set[str]) -> bool:
    if not variables:
        return False
    for arg in call.args:
        lowered = arg.lower()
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


def _run_targets(call: shell.Invocation, data: _Data) -> set[str]:
    """Comparable names of files a command executes (./x, sh x.sh, & .\\x.ps1)."""
    targets: set[str] = set()
    if "/" in call.word or "\\" in call.word:
        targets.add(call.name)
    if call.name in data.interpreters:
        first = next((arg for arg in call.args if arg and not arg.startswith("-")), None)
        if first is not None:
            targets.add(shell.command_name(first))
    return targets


def _path_words(call: shell.Invocation) -> Iterable[str]:
    """Words that may name a file: arguments, option values and redirection targets."""
    words = [*call.args, *(target for _, target in call.command.redirects)]
    for word in words:
        if "://" in word:
            continue
        value = word.rpartition("=")[2] if "=" in word else word
        value = value.removeprefix("@")
        if value and not value.startswith("-"):
            yield value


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
    for i, arg in enumerate(args):
        following = args[i + 1] if i + 1 < len(args) else None
        for option in options:
            if len(option) == 2 and option[0] == "-" and option[1] != "-":
                body = arg[1:]
                if not arg.startswith("-") or arg.startswith("--"):
                    continue
                position = body.find(option[1])
                if position >= 0 and all(char.isalpha() for char in body[:position]):
                    return body[position + 1 :] or following
            else:
                lowered, name = arg.lower(), option.lower()
                if lowered == name:
                    return following
                if lowered.startswith((name + "=", name + ":")):
                    return arg[len(name) + 1 :]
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
    interpreters: frozenset[str]
    stdin_arguments: frozenset[str]
    posix_shells: frozenset[str]
    powershell_shells: frozenset[str]
    cmd_shells: frozenset[str]
    clients: frozenset[str]
    remote_copy: frozenset[str]
    downloaders: frozenset[str]
    git_remote_subcommands: frozenset[str]
    inline_code_options: Mapping[str, tuple[str, ...]]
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
        interpreters=names("commands.interpreters", "names"),
        stdin_arguments=frozenset(data.section("commands.interpreters")["stdin_arguments"]),
        posix_shells=names("commands.shells", "posix"),
        powershell_shells=names("commands.shells", "powershell"),
        cmd_shells=names("commands.shells", "cmd"),
        clients=names("commands.network", "clients"),
        remote_copy=names("commands.network", "remote_copy"),
        downloaders=names("commands.network", "downloaders"),
        git_remote_subcommands=names("commands.network", "git_remote_subcommands"),
        inline_code_options=options("commands.network", "inline_code_options"),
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
        rules=rules,
        secrets=tuple(data.patterns("secrets").values()),
        canary=catalog.compile_guarded(data.section("commands.egress")["canary_regex"]),
    )
