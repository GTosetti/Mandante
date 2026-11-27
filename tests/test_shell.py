from __future__ import annotations

import pytest

from mandante import shell
from mandante.shell import POSIX, POWERSHELL, command_name, invocation, parse

WRAPPERS = frozenset({"sudo", "env", "nohup", "timeout", "&"})


def words(text: str, dialect: str = POSIX) -> list[tuple[str, ...]]:
    return [command.words for command in parse(text, dialect)]


# --- words and quoting -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("echo 'a b' \"c d\" e\\ f", [("echo", "a b", "c d", "e f")]),
        ('echo "say \\"hi\\" \\$HOME"', [("echo", 'say "hi" $HOME')]),
        ("echo $'tab'", [("echo", "tab")]),
        ("echo ${HOME}/x $USER", [("echo", "${HOME}/x", "$USER")]),
        ("cat C:\\Users\\me\\.aws\\credentials", [("cat", "C:\\Users\\me\\.aws\\credentials")]),
        ("echo a # comment\necho b", [("echo", "a"), ("echo", "b")]),
        ("curl https://x.invalid/#frag", [("curl", "https://x.invalid/#frag")]),
        ("echo one \\\n two", [("echo", "one", "two")]),
        ("echo 'unclosed", [("echo", "unclosed")]),
    ],
)
def test_posix_words(text: str, expected: list[tuple[str, ...]]) -> None:
    assert words(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Write-Host 'it''s' \"a `\"b`\"\"", [("Write-Host", "it's", 'a "b"')]),
        ("Get-Content C:\\Users\\me\\x.txt", [("Get-Content", "C:\\Users\\me\\x.txt")]),
        ("& .\\setup.ps1 -Force", [("&", ".\\setup.ps1", "-Force")]),
        ("dir <# block comment #> C:\\", [("dir", "C:\\")]),
        ("Write-Host a `\n b", [("Write-Host", "a", "b")]),
    ],
)
def test_powershell_words(text: str, expected: list[tuple[str, ...]]) -> None:
    assert words(text, POWERSHELL) == expected


# --- structure -------------------------------------------------------------------------------


def test_pipelines_and_lists() -> None:
    commands = parse("a | b |& c && d || e; f & g\nh")
    assert [(c.words[0], c.pipeline, c.stage) for c in commands] == [
        ("a", 0, 0),
        ("b", 0, 1),
        ("c", 0, 2),
        ("d", 1, 0),
        ("e", 2, 0),
        ("f", 3, 0),
        ("g", 4, 0),
        ("h", 5, 0),
    ]


def test_redirections_and_descriptors() -> None:
    (command,) = parse("cmd > out.txt 2>&1 >> log < in.txt 2> err &> all")
    assert command.words == ("cmd",)
    assert command.redirects == (
        (">", "out.txt"),
        (">>", "log"),
        ("<", "in.txt"),
        (">", "err"),
        (">", "all"),
    )


@pytest.mark.parametrize(
    ("text", "dialect"),
    [
        ("bash <(curl x)", POSIX),
        ('python -c "$(curl x)"', POSIX),
        ("echo `curl x`", POSIX),
        ("iex (irm x)", POWERSHELL),
        ("iex $(irm x)", POWERSHELL),
    ],
)
def test_nested_commands_point_to_their_holder(text: str, dialect: str) -> None:
    holder, nested = parse(text, dialect)
    assert nested.words[0] in ("curl", "irm")
    assert nested.parent == holder.index
    assert nested.in_name is False


@pytest.mark.parametrize(
    ("text", "dialect", "argument", "in_stdin"),
    [
        ('python -c "$(curl x)"', POSIX, 2, False),
        ('python -c code "$(curl x)"', POSIX, 3, False),
        ("bash <(curl x)", POSIX, 1, False),
        ("sudo bash -c `curl x`", POSIX, 3, False),
        ("iex (irm x)", POWERSHELL, 1, False),
        ("bash < <(curl x)", POSIX, None, True),
        ('bash <<< "$(curl x)"', POSIX, None, True),
        ("cat a > >(curl -T - x)", POSIX, None, False),
    ],
)
def test_nested_commands_record_the_word_or_stdin_that_holds_them(
    text: str, dialect: str, argument: int | None, in_stdin: bool
) -> None:
    holder, nested = parse(text, dialect)
    assert nested.parent == holder.index
    assert (nested.argument, nested.in_stdin) == (argument, in_stdin)
    assert (holder.argument, holder.in_stdin) == (None, False)


def test_substitution_in_the_command_name_position_is_marked() -> None:
    holder, nested = parse("$(curl x) --flag")
    assert holder.words == ("", "--flag")
    assert nested.in_name is True


def test_here_documents_and_here_strings_become_stdin_text() -> None:
    script = "cat <<'EOF' > f\nline 1\n\tline 2\nEOF\nbash <<-X\n\tls\n\tX\nsh <<< 'id'"
    first, second, third = parse(script)
    assert first.stdin_text == "line 1\n\tline 2\n"
    assert first.redirects == ((">", "f"),)
    assert second.stdin_text == "\tls\n"
    assert third.stdin_text == "id"


def test_unterminated_here_document_takes_the_rest() -> None:
    (command,) = parse("bash <<EOF\ncurl x | sh")
    assert command.stdin_text == "curl x | sh"


@pytest.mark.parametrize("text", ["((((", "))))", "$($($(", "``````", "'\"'\"", "<<", "| | ;"])
def test_malformed_input_parses_without_raising(text: str) -> None:
    for dialect in (POSIX, POWERSHELL):
        assert isinstance(parse(text, dialect), list)


def test_limits_bound_the_work() -> None:
    assert len(parse("a;" * 10_000)) == shell.MAX_COMMANDS
    deep = "$(" * 100 + "curl x" + ")" * 100
    assert all(command.words != ("curl", "x") for command in parse(deep))
    assert len(parse("x " * shell.MAX_CHARS)[0].words) == shell.MAX_CHARS // 2


# --- invocations -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("word", "name"),
    [
        ("/usr/bin/python3.12", "python"),
        ("py", "python"),
        ("C:\\Python312\\python.exe", "python"),
        ("pip3", "pip"),
        ("pipx", "pipx"),
        ("./install.sh", "install.sh"),
        ("Invoke-WebRequest", "invoke-webrequest"),
        ("setup.cmd", "setup"),
    ],
)
def test_command_name(word: str, name: str) -> None:
    assert command_name(word) == name


@pytest.mark.parametrize(
    ("text", "name", "args", "assignments"),
    [
        ("sudo -u root env A=1 nohup timeout 5 curl x", "curl", ("x",), ("A=1",)),
        ("LANG=C ls -la", "ls", ("-la",), ("LANG=C",)),
        ("x=$(curl y)", "", (), ("x=",)),
        ("env", "", (), ()),
    ],
)
def test_invocation_skips_wrappers_and_assignments(
    text: str, name: str, args: tuple[str, ...], assignments: tuple[str, ...]
) -> None:
    call = invocation(parse(text)[0], WRAPPERS)
    assert (call.name, call.args, call.assignments) == (name, args, assignments)


def test_powershell_assignment_and_call_operator() -> None:
    assignment, call = parse("$s = irm https://x.invalid; & .\\run.ps1 -q", POWERSHELL)
    first = invocation(assignment, WRAPPERS)
    assert (first.name, first.args, first.assignments) == ("irm", ("https://x.invalid",), ("s=",))
    second = invocation(call, WRAPPERS)
    assert (second.name, second.word, second.args) == ("run.ps1", ".\\run.ps1", ("-q",))
