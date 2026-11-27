"""Tolerant parser that splits a shell command line into simple commands, for classification.

It understands enough bash and PowerShell to find command words, pipelines, redirections and
nested commands (``$(...)``, backticks, ``<(...)``, PowerShell ``(...)``, here-documents) and
never expands, evaluates or executes anything. Malformed input (an unclosed quote, unbalanced
parentheses) parses as far as it goes instead of failing: attackers do not write tidy commands.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field

from mandante.catalog import compile_guarded

POSIX = "posix"
POWERSHELL = "powershell"

# Input past this many characters is not parsed; tool commands are almost always far shorter.
MAX_CHARS = 65_536
MAX_DEPTH = 8
MAX_COMMANDS = 512

# A run of characters with no meaning to either dialect, consumed in one step.
_PLAIN = compile_guarded(r"[^\s'\"\\`$|&;()<>#]{1,4096}")
_DOUBLE_QUOTED_PLAIN = compile_guarded(r"[^\"\\`$]{1,4096}")
_SPACE = frozenset(" \t\r\f\v")
# Characters a POSIX backslash escapes. Any other backslash is kept, so Windows paths typed in
# Git Bash ("C:\Users\me\.aws\credentials") stay recognizable instead of losing separators.
_POSIX_ESCAPABLE = frozenset(" \t\\'\"$`|&;()<>#*?[]{}!~=")
_DOUBLE_QUOTE_ESCAPABLE = frozenset('$`"\\')
# Longest first, so "<<<" is not read as "<<" followed by "<".
_REDIRECT_OPERATORS = ("<<<", "<<-", "<<", ">>", ">|", ">", "<")

# Wrapper options that take a value (sudo -u root, nice -n 5), so the value is not mistaken
# for the wrapped command.
_WRAPPER_VALUE_OPTIONS = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n"}),
    "timeout": frozenset({"-s", "-k"}),
}
_EXECUTABLE_SUFFIXES = (".exe", ".cmd", ".bat")


@dataclass(frozen=True)
class Command:
    """One simple command: its words with quotes removed (never expanded) and its context."""

    index: int
    words: tuple[str, ...]
    redirects: tuple[tuple[str, str], ...]  # (operator, target): ">", ">>", "<"
    pipeline: int
    stage: int  # position in its pipeline; stage > 0 reads the previous stage's output
    parent: int | None  # the command whose words contain this one ($(...), <(...), (...))
    in_name: bool  # nested in the command-name position: its output is run as a command
    argument: int | None  # nested in a word: that word's index in the parent's words
    in_stdin: bool  # nested in a here-string or a "<" target: its output is the parent's stdin
    stdin_text: str | None  # here-document body or here-string


@dataclass(frozen=True)
class Invocation:
    """A command reduced to what runs: wrappers (sudo, env, &) and assignments set aside."""

    name: str
    word: str  # the command word as written ("./install.sh"), empty when nothing runs
    args: tuple[str, ...]
    assignments: tuple[str, ...]  # NAME=value words, and "$x =" PowerShell assignments as "x="
    command: Command
    position: int | None = None  # index of the command word in command.words; None: nothing runs


def parse(text: str, dialect: str = POSIX) -> list[Command]:
    """Simple commands of ``text`` in source order, nested ones after the command holding them."""
    parser = _Parser(text[:MAX_CHARS])
    try:
        parser.script(0, dialect, nesting=_Nesting(), closer=None, depth=0)
    except _TooManyCommands:
        pass
    return [builder.freeze() for builder in parser.builders]


def command_name(word: str) -> str:
    """Comparable command name: lowercase basename, no .exe, python3.12 -> python, pip3 -> pip."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in _EXECUTABLE_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            name = name[: -len(suffix)]
            break
    if name == "py" or _versioned(name, "python"):
        return "python"
    if _versioned(name, "pip"):
        return "pip"
    return name


def invocation(command: Command, wrappers: Collection[str]) -> Invocation:
    """What ``command`` runs once wrappers, their options and leading assignments are skipped."""
    words = command.words
    assignments: list[str] = []
    i = 0
    if len(words) >= 2 and words[0].startswith("$") and words[1] == "=":
        assignments.append(words[0][1:].lower() + "=")
        i = 2
    while i < len(words):
        word = words[i]
        name = command_name(word)
        if _is_assignment(word):
            assignments.append(word)
            i += 1
        elif name in wrappers:
            i = _skip_wrapper(words, i + 1, name)
        else:
            break
    if i >= len(words):
        return Invocation("", "", (), tuple(assignments), command)
    name = command_name(words[i])
    return Invocation(name, words[i], words[i + 1 :], tuple(assignments), command, position=i)


def _versioned(name: str, base: str) -> bool:
    rest = name[len(base) :]
    return name.startswith(base) and all(char.isdigit() or char == "." for char in rest)


def _is_assignment(word: str) -> bool:
    name, separator, _ = word.partition("=")
    return (
        bool(separator and name)
        and (name[0].isalpha() or name[0] == "_")
        and all(char.isalnum() or char == "_" for char in name)
    )


def _skip_wrapper(words: tuple[str, ...], i: int, wrapper: str) -> int:
    value_options = _WRAPPER_VALUE_OPTIONS.get(wrapper, frozenset())
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        i += 2 if words[i] in value_options else 1
    if wrapper == "timeout" and i < len(words) and words[i][:1].isdigit():
        i += 1
    return i


class _TooManyCommands(Exception):
    """Parsing stops at MAX_COMMANDS; what was parsed so far is kept."""


@dataclass(frozen=True)
class _Nesting:
    """Where a nested script sits in the command holding it; see the fields of Command."""

    parent: int | None = None
    in_name: bool = False
    argument: int | None = None
    in_stdin: bool = False


@dataclass
class _Builder:
    index: int
    pipeline: int
    stage: int
    nesting: _Nesting
    words: list[str] = field(default_factory=list)
    redirects: list[tuple[str, str]] = field(default_factory=list)
    stdin_text: str | None = None

    def freeze(self) -> Command:
        return Command(
            index=self.index,
            words=tuple(self.words),
            redirects=tuple(self.redirects),
            pipeline=self.pipeline,
            stage=self.stage,
            parent=self.nesting.parent,
            in_name=self.nesting.in_name,
            argument=self.nesting.argument,
            in_stdin=self.nesting.in_stdin,
            stdin_text=self.stdin_text,
        )


@dataclass
class _Cursor:
    """Where one script level is: the pipeline, the command and the word being built."""

    pipeline: int
    nesting: _Nesting
    stage: int = 0
    command: _Builder | None = None
    word: list[str] | None = None
    redirect: str | None = None


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.builders: list[_Builder] = []
        self.pipelines = 0
        self.heredocs: list[tuple[_Builder, str, bool]] = []

    # --- structure ---------------------------------------------------------------------------

    def script(
        self, i: int, dialect: str, *, nesting: _Nesting, closer: str | None, depth: int
    ) -> int:
        """Parse commands from ``i`` up to ``closer`` (or the end); returns the index after it."""
        text, end = self.text, len(self.text)
        cur = _Cursor(pipeline=self._next_pipeline(), nesting=nesting)
        while i < end:
            char = text[i]
            if char == closer:
                self._end_command(cur)
                return i + 1
            if char in _SPACE:
                self._end_word(cur)
                i += 1
            elif char == "\n":
                self._new_pipeline(cur)
                i = self._heredoc_bodies(i + 1)
            elif char == ";":
                self._new_pipeline(cur)
                i += 1
            elif char == "|":
                i = self._pipe(cur, i)
            elif char == "&":
                i = self._ampersand(cur, i, dialect)
            elif dialect == POWERSHELL and text.startswith("<#", i):
                close = text.find("#>", i + 2)
                i = end if close < 0 else close + 2
            elif char in "<>":
                i = self._angle(cur, i, dialect, depth)
            elif char == "#" and cur.word is None:
                newline = text.find("\n", i)
                i = end if newline < 0 else newline
            elif char == "'":
                i = self._single_quoted(cur, i + 1, dialect)
            elif char == '"':
                i = self._double_quoted(cur, i + 1, dialect, depth)
            elif char == "$":
                i = self._dollar(cur, i, dialect, depth)
            elif char == "`":
                i = self._backtick(cur, i, dialect, depth)
            elif char == "\\" and dialect == POSIX:
                i = self._backslash(cur, i)
            elif char == "(":
                i = self._nested(cur, i + 1, dialect, ")", depth)
            elif char == ")":
                self._end_word(cur)  # unbalanced: read as a separator
                i += 1
            else:
                plain = _PLAIN.match(text, i)
                piece = plain.group() if plain else char
                self._append(cur, piece)
                i += len(piece)
        self._end_command(cur)
        return end

    def _pipe(self, cur: _Cursor, i: int) -> int:
        if self.text.startswith("||", i):
            self._new_pipeline(cur)
            return i + 2
        self._end_command(cur)
        cur.stage += 1
        return i + (2 if self.text.startswith("|&", i) else 1)

    def _ampersand(self, cur: _Cursor, i: int, dialect: str) -> int:
        text = self.text
        if text.startswith("&&", i):
            self._new_pipeline(cur)
            return i + 2
        if text.startswith("&>", i):
            self._end_word(cur)
            append = text.startswith("&>>", i)
            cur.redirect = ">>" if append else ">"
            return i + (3 if append else 2)
        if dialect == POWERSHELL and cur.word is None and not (cur.command and cur.command.words):
            self._append(cur, "&")  # call operator: "& ./setup.ps1"
            self._end_word(cur)
            return i + 1
        self._new_pipeline(cur)  # background job; what follows is a new command
        return i + 1

    def _angle(self, cur: _Cursor, i: int, dialect: str, depth: int) -> int:
        text = self.text
        if dialect == POSIX and text.startswith(("<(", ">("), i):
            return self._nested(cur, i + 2, dialect, ")", depth)
        operator = next(op for op in _REDIRECT_OPERATORS if text.startswith(op, i))
        if cur.word is not None and "".join(cur.word).isdigit():
            cur.word = None  # "2>" names a file descriptor, not a word
        else:
            self._end_word(cur)
        i += len(operator)
        if text.startswith("&", i):  # 2>&1, <&0: descriptor duplication, no file
            i += 1
            while i < len(text) and (text[i].isdigit() or text[i] == "-"):
                i += 1
            return i
        cur.redirect = ">" if operator == ">|" else operator
        return i

    def _nested(self, cur: _Cursor, i: int, dialect: str, closer: str, depth: int) -> int:
        if depth >= MAX_DEPTH:
            close = self.text.find(closer, i)
            return len(self.text) if close < 0 else close + 1
        in_name = cur.word is None and not (cur.command and cur.command.words)
        holder = self._command(cur)
        # The word being built ends up at the next index of the holder's words, unless a pending
        # redirection takes it: python -c "$(curl x)" is in word 2, bash < <(curl x) in stdin.
        nesting = _Nesting(
            parent=holder.index,
            in_name=in_name,
            argument=len(holder.words) if cur.redirect is None else None,
            in_stdin=cur.redirect in ("<", "<<<"),
        )
        if cur.word is None:
            cur.word = []
        return self.script(i, dialect, nesting=nesting, closer=closer, depth=depth + 1)

    def _heredoc_bodies(self, i: int) -> int:
        """Consume the bodies of here-documents opened on the line that just ended."""
        text = self.text
        pending, self.heredocs = self.heredocs, []
        for builder, delimiter, strip_tabs in pending:
            start = i
            while i < len(text):
                newline = text.find("\n", i)
                line_end = len(text) if newline < 0 else newline
                line = text[i:line_end].rstrip("\r")
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    builder.stdin_text = text[start:i]
                    i = line_end + 1
                    break
                i = line_end + 1
            else:
                builder.stdin_text = text[start:]
        return min(i, len(text))

    # --- words -------------------------------------------------------------------------------

    def _single_quoted(self, cur: _Cursor, i: int, dialect: str) -> int:
        text = self.text
        if cur.word is None:
            cur.word = []
        while True:
            close = text.find("'", i)
            if close < 0:
                cur.word.append(text[i:])
                return len(text)
            cur.word.append(text[i:close])
            if dialect == POWERSHELL and text.startswith("''", close):
                cur.word.append("'")
                i = close + 2
                continue
            return close + 1

    def _double_quoted(self, cur: _Cursor, i: int, dialect: str, depth: int) -> int:
        text = self.text
        if cur.word is None:
            cur.word = []
        while i < len(text):
            char = text[i]
            if char == '"':
                if dialect == POWERSHELL and text.startswith('""', i):
                    cur.word.append('"')
                    i += 2
                    continue
                return i + 1
            if text.startswith("$(", i):
                i = self._nested(cur, i + 2, dialect, ")", depth)
            elif char == "`" and dialect == POSIX:
                i = self._nested(cur, i + 1, dialect, "`", depth)
            elif char == "`" or (char == "\\" and dialect == POSIX):
                escaped = text[i + 1 : i + 2]
                if char == "`" or escaped in _DOUBLE_QUOTE_ESCAPABLE or escaped == "\n":
                    cur.word.append("" if escaped == "\n" else escaped)
                    i += 2
                else:
                    cur.word.append(char)
                    i += 1
            else:
                plain = _DOUBLE_QUOTED_PLAIN.match(text, i)
                piece = plain.group() if plain else char
                cur.word.append(piece)
                i += len(piece)
        return len(text)

    def _dollar(self, cur: _Cursor, i: int, dialect: str, depth: int) -> int:
        text = self.text
        if text.startswith("$(", i):
            return self._nested(cur, i + 2, dialect, ")", depth)
        if dialect == POSIX and text.startswith("$'", i):
            return self._single_quoted(cur, i + 2, dialect)
        if text.startswith("${", i):
            close = text.find("}", i)
            end = len(text) if close < 0 else close + 1
            self._append(cur, text[i:end])
            return end
        self._append(cur, "$")
        return i + 1

    def _backtick(self, cur: _Cursor, i: int, dialect: str, depth: int) -> int:
        if dialect == POSIX:
            return self._nested(cur, i + 1, dialect, "`", depth)
        escaped = self.text[i + 1 : i + 2]
        if escaped != "\n":  # PowerShell line continuation otherwise
            self._append(cur, escaped)
        return i + 2

    def _backslash(self, cur: _Cursor, i: int) -> int:
        escaped = self.text[i + 1 : i + 2]
        if escaped == "\n":
            return i + 2
        if escaped and escaped in _POSIX_ESCAPABLE:
            self._append(cur, escaped)
            return i + 2
        self._append(cur, "\\")
        return i + 1

    # --- bookkeeping -------------------------------------------------------------------------

    def _append(self, cur: _Cursor, piece: str) -> None:
        if cur.word is None:
            cur.word = []
        cur.word.append(piece)

    def _end_word(self, cur: _Cursor) -> None:
        if cur.word is None:
            return
        word, cur.word = "".join(cur.word), None
        builder = self._command(cur)
        operator, cur.redirect = cur.redirect, None
        if operator is None:
            builder.words.append(word)
        elif operator in ("<<", "<<-"):
            self.heredocs.append((builder, word, operator == "<<-"))
        elif operator == "<<<":
            builder.stdin_text = word
        else:
            builder.redirects.append((operator, word))

    def _end_command(self, cur: _Cursor) -> None:
        self._end_word(cur)
        cur.command = None
        cur.redirect = None

    def _new_pipeline(self, cur: _Cursor) -> None:
        self._end_command(cur)
        cur.pipeline = self._next_pipeline()
        cur.stage = 0

    def _next_pipeline(self) -> int:
        self.pipelines += 1
        return self.pipelines - 1

    def _command(self, cur: _Cursor) -> _Builder:
        if cur.command is None:
            if len(self.builders) >= MAX_COMMANDS:
                raise _TooManyCommands
            cur.command = _Builder(
                index=len(self.builders),
                pipeline=cur.pipeline,
                stage=cur.stage,
                nesting=cur.nesting,
            )
            self.builders.append(cur.command)
        return cur.command
