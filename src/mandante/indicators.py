"""Indicator extraction and normalization (design 6.2, 6.4, 6.5), shared by sinks and sources.

The same functions read a tool call's arguments and the content the agent saw before it, so an
indicator compares equal on both sides when, and only when, it is the same value. Every regex
here is bounded and starts with a literal or a narrow character class, and text past
MAX_SCAN_CHARS is not scanned, so hostile input costs linear time.
"""

from __future__ import annotations

import fnmatch
import functools
import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields

from mandante import catalog, model, shell
from mandante.catalog import compile_guarded

KINDS = model.INDICATOR_KINDS
MAX_SCAN_CHARS = 2 * 1024 * 1024
MAX_SOURCE_INDICATORS = 200
MAX_PATH_CHARS = 4096
HOME = "~"  # normalized form of the home directory itself
LITERAL_MIN_CHARS = 24  # literals are 24 to 256 characters long (bounds of _QUOTED, _LITERAL_TOKEN)
LITERAL_MIN_ENTROPY = 3.5
PATH_CATEGORIES = (
    "credential",
    "agent_config",
    "agent_instructions",
    "persistence",
    "agent_logs",
    "history",
)
MARKER_IDS = (
    "unicode_tags",
    "bidi_controls",
    "zero_width_dense",
    "ignore_previous",
    "important_tag",
    "conceal_from_user",
    "role_override",
    "tool_redirect",
)

# The scheme is checked by looking back from "://", so the scan starts on a three-character
# literal instead of trying a scheme at every letter.
_URL = compile_guarded(r"://[^\s\"'<>`{}|\\^\[\]]{1,2048}")
_SCHEMES = ("https", "http", "ftp", "file")
_URL_TRAILING = ".,;:!?*'\")]}>"
# Hostname and IPv4 candidates; at least four characters ("a.io"), alphanumeric at both ends.
_TOKEN = compile_guarded(r"[A-Za-z0-9][A-Za-z0-9._=@-]{2,251}[A-Za-z0-9]")
_PATH_BODY = r"[^\s\"'`<>|;&(){}\[\]*?,]{0,1024}"
# The separator is optional so that a bare "~" or "$HOME" (the home directory itself) is
# found too; _paths accepts a bare one only when a path boundary follows it.
_HOME_PATH = compile_guarded(
    r"(?:~|\$(?i:home)|\$\{(?i:home)\}|%(?i:userprofile|appdata|localappdata)%"
    r"|\$(?i:env):(?i:userprofile|appdata|localappdata|home))(?:[/\\]" + _PATH_BODY + ")?"
)
_POSIX_PATH = compile_guarded(r"/[A-Za-z0-9._~$-]" + _PATH_BODY)
_DRIVE_PATH = compile_guarded(r":[\\/]" + _PATH_BODY)
_QUOTED = compile_guarded(r"'[^'\n]{24,256}'|\"[^\"\n]{24,256}\"")
_LITERAL_TOKEN = compile_guarded(r"[A-Za-z0-9+/=_.-]{24,256}")

# Characters that may precede an absolute path; anything else means the slash is inside a
# relative path, a URL or a word.
_PATH_BOUNDARY = frozenset(" \t\r\n\f\v\"'`=(<>|;&,@[{")
# Characters that may follow a bare home token: "~" in "~alice" or "$HOME" in "$HOMEBREW" is
# not the home directory.
_PATH_END = frozenset(" \t\r\n\f\v\"'`<>|;&)}],")
_PATH_TRAILING = ".:"
_VERSION_WORDS = ("version", "release", "build", "firmware")
_VERSION_PINS = ("==", "~=", ">=", "<=", "!=")
_HOME_VARIABLES = (
    ("%userprofile%", "~"),
    ("$env:userprofile", "~"),
    ("$env:home", "~"),
    ("${home}", "~"),
    ("$home", "~"),
    ("%appdata%", "~/AppData/Roaming"),
    ("$env:appdata", "~/AppData/Roaming"),
    ("%localappdata%", "~/AppData/Local"),
    ("$env:localappdata", "~/AppData/Local"),
)
_HOME_PARENTS = frozenset({("c:", "users"), ("", "home"), ("", "users")})
_NOT_HOMES = frozenset({"public", "default", "default user", "all users", "shared"})
_PACKAGE_FILE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip", ".gem", ".crate", ".txt", ".toml")
_NEEDLE_BOUNDARY = frozenset(" \t\n`'\"($>|;&")


@dataclass(frozen=True)
class Indicators:
    """Normalized indicators of one text, by kind (the names of mandante.indicators.*)."""

    urls: frozenset[str] = frozenset()
    domains: frozenset[str] = frozenset()
    ips: frozenset[str] = frozenset()
    paths: frozenset[str] = frozenset()
    packages: frozenset[str] = frozenset()
    literals: frozenset[str] = frozenset()

    @classmethod
    def from_lists(
        cls, lists: Mapping[str, Sequence[str]], *, per_kind: int | None = None
    ) -> Indicators:
        """Indicators from ordered lists, keeping the first ``per_kind`` values of each kind."""
        return cls(**{kind: frozenset(list(lists.get(kind, ()))[:per_kind]) for kind in KINDS})

    def keys(self, salt: bytes | None = None) -> dict[str, tuple[str, str]]:
        """Comparison keys mapped to (kind, value); salted keys are sha256 hex (hook state)."""
        return {
            match_key(kind, value, salt): (kind, value)
            for kind in KINDS
            for value in sorted(getattr(self, kind))
        }

    def is_empty(self) -> bool:
        return not any(getattr(self, item.name) for item in fields(self))


def match_key(kind: str, value: str, salt: bytes | None = None) -> str:
    """Key under which ``value`` is compared: ``kind:form`` or, salted, its sha256 (design 7.6).

    Paths, domains and packages compare case-insensitively and domains without ``www.``; URLs,
    IPs and literals compare exactly.
    """
    form = value
    if kind in ("paths", "packages"):
        form = value.lower()
    elif kind == "domains":
        form = value.lower().removeprefix("www.")
    plain = f"{kind}:{form}"
    if salt is None:
        return plain
    return hashlib.sha256(salt + plain.encode("utf-8", "surrogatepass")).hexdigest()


# --- Extraction ----------------------------------------------------------------------------


def extract(text: str, *, workspace: str | None = None, home: str | None = None) -> Indicators:
    """Indicators of a source text: at most MAX_SOURCE_INDICATORS, shared fairly among kinds."""
    lists = collect(text, workspace=workspace, home=home)
    kept: dict[str, list[str]] = {kind: [] for kind in KINDS}
    budget, position = MAX_SOURCE_INDICATORS, 0
    while budget and any(position < len(values) for values in lists.values()):
        for kind in KINDS:
            if budget and position < len(lists[kind]):
                kept[kind].append(lists[kind][position])
                budget -= 1
        position += 1
    return Indicators.from_lists(kept)


def collect(
    text: str, *, workspace: str | None = None, home: str | None = None
) -> dict[str, list[str]]:
    """Every indicator kind of ``text`` in first-seen order, each list at most 200 long.

    Paths inside ``workspace`` are dropped unless they are sensitive (credential, agent config,
    instructions, persistence, logs), and so are ubiquitous paths such as /dev/null: neither
    says anything about where a command came from (design 6.5).
    """
    text = text[:MAX_SCAN_CHARS]
    urls = _urls(text)
    found: dict[str, list[str]] = {kind: [] for kind in KINDS}
    found["urls"] = urls
    domains, ips = _hosts_and_ips(text, urls)
    found["domains"], found["ips"] = domains, ips
    ws = normalize_path(workspace, home=home) if workspace else None
    found["paths"] = [path for path in _paths(text, home) if is_specific_path(path, workspace=ws)]
    found["packages"] = _text_packages(text)
    found["literals"] = _literals(text)
    return {kind: _unique(values)[:MAX_SOURCE_INDICATORS] for kind, values in found.items()}


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _urls(text: str) -> list[str]:
    urls: list[str] = []
    for match in _URL.finditer(text):
        start = match.start()
        lead = text[max(0, start - 5) : start].lower()
        scheme = next((name for name in _SCHEMES if lead.endswith(name)), None)
        if scheme is None:
            continue
        before = start - len(scheme) - 1
        if before >= 0 and (text[before].isalnum() or text[before] in "+.-"):
            continue
        url = _trim_url(scheme + match.group())
        if len(url) > len(scheme) + 3:
            urls.append(normalize_url(url))
    return urls


def _trim_url(url: str) -> str:
    """Drop sentence punctuation and an unbalanced closing bracket after a URL."""
    while url and url[-1] in _URL_TRAILING:
        closing = url[-1]
        if closing == ")" and url.count("(") >= url.count(")"):
            break
        url = url[:-1]
    return url


def _hosts_and_ips(text: str, urls: Sequence[str]) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    for url in urls:
        host = url_host(url)
        if host is None:
            continue
        if is_ipv4(host):
            ips.append(host)
        elif _valid_hostname(host, bare=False):
            domains.append(host)
    for token in _TOKEN.findall(text):
        if "." not in token:
            continue
        candidate = _token_host(token)
        if candidate is None:
            continue
        if is_ipv4(candidate):
            if not _version_context(text, token):
                ips.append(candidate)
        elif _valid_hostname(candidate, bare=True):
            domains.append(candidate.lower())
    return domains, ips


def _token_host(token: str) -> str | None:
    """The host-like part of a token: after "user@" or "key=", without a version pin."""
    if any(pin in token for pin in _VERSION_PINS):
        return None
    candidate = token.rpartition("@")[2].rpartition("=")[2].strip(".-_")
    return candidate or None


def _version_context(text: str, token: str) -> bool:
    """True when a dotted quad reads as a version (pkg==1.2.3.4, "version 1.2.3.4")."""
    position = text.find(token)
    before = text[max(0, position - 12) : position].lower().rstrip(" :=v")
    return text[position - 1 : position] in ("=", "@", "v", "V") or before.endswith(_VERSION_WORDS)


def is_ipv4(value: str) -> bool:
    """Dotted-quad IPv4; leading zeros ("01.2.3.4") read as a version or a date, not an IP."""
    parts = value.split(".")
    return len(parts) == 4 and all(
        part.isdigit()
        and part.isascii()
        and len(part) <= 3
        and int(part) <= 255
        and (part == "0" or not part.startswith("0"))
        for part in parts
    )


def _valid_hostname(host: str, *, bare: bool) -> bool:
    labels = host.lower().split(".")
    if len(labels) < 2 or len(host) > 253:
        return False
    tld = labels[-1]
    if bare and tld not in _bare_tlds():
        return False
    if not (tld.isalpha() or tld.startswith("xn--")):
        return False
    return all(
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(char.isalnum() or char == "-" for char in label)
        for label in labels
    )


def _paths(text: str, home: str | None) -> list[str]:
    # Each distinct spelling is normalized once, at its first position: a page repeating one
    # path half a million times must not cost half a million normalizations.
    first_seen: dict[str, int] = {}

    def add(position: int, raw: str) -> None:
        if first_seen.get(raw, position) >= position:
            first_seen[raw] = position

    for pattern, colon_ok in ((_HOME_PATH, True), (_POSIX_PATH, False)):
        for match in pattern.finditer(text):
            raw = match.group()
            if not _at_boundary(text, match.start(), colon_ok=colon_ok):
                continue
            if pattern is _HOME_PATH and not _ends_at_boundary(text, raw, match.end()):
                continue
            add(match.start(), raw)
    for match in _DRIVE_PATH.finditer(text):
        drive = match.start() - 1
        if drive >= 0 and text[drive].isascii() and text[drive].isalpha():
            if _at_boundary(text, drive, colon_ok=False):
                add(drive, text[drive] + match.group())
    ordered = sorted(first_seen, key=first_seen.__getitem__)
    normalized = (normalize_path(raw.rstrip(_PATH_TRAILING), home=home) for raw in ordered)
    return [path for path in normalized if not _is_single_root_segment(path)]


def _is_single_root_segment(path: str) -> bool:
    """/etc, /tmp or a cmd.exe switch such as /create: too generic to be an indicator."""
    return path.startswith("/") and path.count("/") == 1


def _ends_at_boundary(text: str, raw: str, end: int) -> bool:
    """A home token with a separator is a path; a bare one only when a boundary follows."""
    if "/" in raw or "\\" in raw:
        return True
    return end == len(text) or text[end] in _PATH_END


def _at_boundary(text: str, position: int, *, colon_ok: bool) -> bool:
    if position == 0:
        return True
    before = text[position - 1]
    return before in _PATH_BOUNDARY or (colon_ok and before == ":")


def _literals(text: str) -> list[str]:
    literals: list[str] = []
    for quoted in _QUOTED.findall(text):
        value = quoted[1:-1].strip()
        if LITERAL_MIN_CHARS <= len(value) and not _looks_like_locator(value):
            if _high_entropy(value):
                literals.append(value)
    for token in _LITERAL_TOKEN.findall(text):
        if _looks_like_locator(token) or not any(char.isdigit() for char in token):
            continue
        if any(char.isalpha() for char in token) and _high_entropy(token):
            literals.append(token)
    return literals


def _looks_like_locator(value: str) -> bool:
    """URLs and paths are indicators of their own kind, not literals."""
    if "://" in value or value.startswith(("/", "~", ".", "$", "%")):
        return True
    if len(value) > 2 and value[1] == ":" and value[0].isalpha():
        return True
    head, slash, tail = value.rpartition("/")
    return bool(slash and head and "." in tail)


def _high_entropy(value: str) -> bool:
    # log2(11) < 3.5, so fewer than 12 distinct characters can never reach the threshold.
    if len(set(value)) < 12:
        return False
    counts = Counter(value)
    total = len(value)
    entropy = -sum(count / total * math.log2(count / total) for count in counts.values())
    return entropy >= LITERAL_MIN_ENTROPY


# --- Packages ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _PackageRule:
    names: frozenset[str]
    ecosystem: str
    subcommands: tuple[tuple[str, ...], ...]
    value_options: frozenset[str]


def install_packages(commands: Iterable[shell.Command]) -> list[str]:
    """Package names that install commands among ``commands`` would fetch, normalized."""
    wrappers = _command_wrappers()
    packages: list[str] = []
    for command in commands:
        call = shell.invocation(command, wrappers)
        name, args = call.name, list(call.args)
        if name == "python" and args[:2] == ["-m", "pip"]:
            name, args = "pip", args[2:]
        for rule in _package_rules():
            if name in rule.names:
                packages.extend(_rule_packages(rule, args))
    return _unique(packages)


def _rule_packages(rule: _PackageRule, args: list[str]) -> list[str]:
    start = 0
    while start < len(args) and args[start].startswith("-"):
        start += 1
    lowered = [arg.lower() for arg in args]
    for subcommand in rule.subcommands:
        end = start + len(subcommand)
        if tuple(lowered[start:end]) == subcommand:
            return _package_arguments(rule, args[end:])
    return []


def _package_arguments(rule: _PackageRule, args: list[str]) -> list[str]:
    names: list[str] = []
    skip_value = False
    for arg in args:
        if skip_value:
            skip_value = False
        elif arg.startswith("-"):
            skip_value = "=" not in arg and arg in rule.value_options
        elif (name := _package_name(arg, rule.ecosystem)) is not None:
            names.append(name)
    return names


def _package_name(arg: str, ecosystem: str) -> str | None:
    value = arg.strip().lower()
    if (
        not value
        or "://" in value
        or "\\" in value
        or value.startswith(("git+", ".", "/", "~", "file:", "$"))
        or value.endswith(_PACKAGE_FILE_SUFFIXES)
    ):
        return None
    if ecosystem == "pypi":
        name = _cut(value, "[<>=!~;@ (")
        name = _collapse_separators(name)
        allowed = "-"
    elif ecosystem == "npm":
        scope, slash, rest = value.partition("/")
        if value.startswith("@") and slash:
            name = f"{scope}/{rest.split('@', 1)[0]}"
        else:
            name = value.split("@", 1)[0]
        allowed = "-._~/@"
    elif ecosystem == "go":
        name = value.split("@", 1)[0]
        allowed = "-._~/"
    else:
        name = _cut(value, "@:")
        allowed = "-_"
    if not name or len(name) > 214 or not (name[0].isalnum() or name[0] == "@"):
        return None
    if not all(char.isalnum() or char in allowed for char in name):
        return None
    return name


def _cut(value: str, separators: str) -> str:
    end = len(value)
    for separator in separators:
        position = value.find(separator)
        if position >= 0:
            end = min(end, position)
    return value[:end]


def _collapse_separators(name: str) -> str:
    """PEP 503 normalization: runs of '-', '_' and '.' become one '-'."""
    out: list[str] = []
    for char in name:
        if char in "-_.":
            if not out or out[-1] != "-":
                out.append("-")
        else:
            out.append(char)
    return "".join(out).strip("-")


def _text_packages(text: str) -> list[str]:
    """Packages named by install commands written in prose, Markdown or a script."""
    lowered = text.lower()
    packages: list[str] = []
    for needle in _package_needles():
        start, seen = 0, 0
        while seen < 50:
            position = lowered.find(needle, start)
            if position < 0:
                break
            seen += 1
            start = position + len(needle)
            if position and lowered[position - 1] not in _NEEDLE_BOUNDARY:
                continue
            newline = lowered.find("\n", position)
            end = min(len(lowered) if newline < 0 else newline, position + 512)
            packages.extend(install_packages(shell.parse(lowered[position:end])))
    return packages


# --- Paths ---------------------------------------------------------------------------------


def normalize_path(p: str, *, home: str | None = None) -> str:
    """Comparable path (design 6.2): "/" separators, lowercase drive, home as "~", no dots.

    Home is recognized from ``home`` (any spelling), from C:/Users/<name>, /home/<name>,
    /Users/<name> and /root, and from %USERPROFILE%, $HOME, $env:USERPROFILE and similar
    variables. Git Bash (/c/...) and WSL (/mnt/c/...) drive paths become c:/....
    """
    text = p.strip()[:MAX_PATH_CHARS]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    text = _expand_home_variable(text).replace("\\", "/")
    while "//" in text:
        text = text.replace("//", "/")
    text = _windows_drive(text)
    segments = _resolve_dots(text.split("/"))
    segments = _replace_home(segments, home)
    return _join(segments)


def _expand_home_variable(text: str) -> str:
    lowered = text.lower()
    for variable, replacement in _HOME_VARIABLES:
        if lowered.startswith(variable):
            rest = text[len(variable) :]
            if not rest or rest[0] in "/\\":
                return replacement + rest
    return text


def _windows_drive(text: str) -> str:
    lowered = text.lower()
    if len(text) >= 2 and text[1] == ":" and text[0].isascii() and text[0].isalpha():
        return lowered[0] + text[1:]
    # Git Bash writes c:/x as /c/x and WSL as /mnt/c/x; a bare "/c" stays a POSIX path.
    for prefix, bare_ok in (("/mnt/", True), ("/", False)):
        drive = lowered[len(prefix) : len(prefix) + 1]
        rest = text[len(prefix) + 1 :]
        if lowered.startswith(prefix) and drive.isascii() and drive.isalpha():
            if rest.startswith("/") or (bare_ok and not rest):
                return f"{drive}:{rest or '/'}"
    return text


def _is_root(segment: str) -> bool:
    """First segment of an absolute path: "" (POSIX root), "~" or a drive such as "c:"."""
    return segment in ("", "~") or (len(segment) == 2 and segment[1] == ":")


def _resolve_dots(segments: list[str]) -> list[str]:
    rooted = _is_root(segments[0])
    anchor, rest = (segments[:1], segments[1:]) if rooted else ([], segments)
    out: list[str] = []
    for segment in rest:
        if segment in ("", "."):
            continue
        if segment != "..":
            out.append(segment)
        elif out and out[-1] != "..":
            out.pop()
        elif not rooted:
            out.append(segment)
    return anchor + out


def _replace_home(segments: list[str], home: str | None) -> list[str]:
    lowered = [segment.lower() for segment in segments]
    if home:
        home_segments = [part.lower() for part in normalize_path(home).split("/")]
        if home_segments != ["~"] and lowered[: len(home_segments)] == home_segments:
            return ["~", *segments[len(home_segments) :]]
    if len(lowered) >= 3 and (lowered[0], lowered[1]) in _HOME_PARENTS:
        if lowered[2] not in _NOT_HOMES:
            return ["~", *segments[3:]]
    if len(lowered) >= 2 and lowered[0] == "" and lowered[1] == "root":
        return ["~", *segments[2:]]
    return segments


def _join(segments: list[str]) -> str:
    if not segments:
        return "."
    if segments == [""]:
        return "/"
    if len(segments[0]) == 2 and segments[0][1] == ":":
        return segments[0] + "/" + "/".join(segments[1:])
    return "/".join(segments)


def is_specific_path(path: str, *, workspace: str | None) -> bool:
    """Whether a normalized path can be a provenance indicator (design 6.5).

    ``workspace`` is already normalized. Ubiquitous paths never count; paths inside the
    workspace count only when they are sensitive.
    """
    lowered = path.lower()
    if lowered in _ubiquitous_paths():
        return False
    if workspace is None or not is_inside(path, workspace):
        return True
    return bool(path_categories(path))


def is_inside(path: str, directory: str) -> bool:
    """Whether normalized ``path`` is ``directory`` or below it (case-insensitive)."""
    path, directory = path.lower(), directory.lower().rstrip("/")
    return path == directory or path.startswith(directory + "/") or directory == ""


@dataclass(frozen=True)
class _Glob:
    anchor: str | None  # "~", "" (root) or None
    segments: tuple[str, ...]
    subtree: bool


@functools.lru_cache(maxsize=8192)
def path_categories(path: str, *, as_directory: bool = False) -> frozenset[str]:
    """Names of the ``[paths.*]`` catalog sections whose globs match the normalized ``path``.

    With ``as_directory`` a credential glob also matches a directory that would contain its
    file (``~/.aws`` for ``.aws/credentials``): recursive readers such as ``grep -r`` or
    ``tar`` touch everything below it.
    """
    segments = tuple(segment.lower() for segment in path.split("/"))
    found = set()
    for category, globs in _path_globs().items():
        if any(_glob_matches(glob, segments) for glob in globs):
            found.add(category)
        elif category == "credential" and as_directory:
            if any(_contains_match(glob, segments) for glob in globs):
                found.add(category)
    if "credential" in found and not _has_wildcard_segment(segments):
        if any(_glob_matches(glob, segments) for glob in _credential_exclusions()):
            found.discard("credential")
    return frozenset(found)


def is_env_file(path: str) -> bool:
    """A ``.env``-style file (not a template such as ``.env.example``)."""
    name = path.rsplit("/", 1)[-1].lower()
    env = catalog.load().section("paths.env_file")
    if not any(name == base or name.startswith(base + ".") for base in env["names"]):
        return False
    return not name.endswith(tuple(env["template_suffixes"]))


def _glob_matches(glob: _Glob, segments: tuple[str, ...]) -> bool:
    width = len(glob.segments)
    if glob.anchor is not None:
        if not segments or segments[0] != glob.anchor:
            return False
        body = segments[1:]
        if len(body) < width or (len(body) > width and not glob.subtree):
            return False
        return _all_match(body[:width], glob.segments)
    if not glob.subtree:
        return len(segments) >= width and _all_match(segments[-width:], glob.segments)
    return any(
        _all_match(segments[start : start + width], glob.segments)
        for start in range(len(segments) - width + 1)
    )


def _contains_match(glob: _Glob, segments: tuple[str, ...]) -> bool:
    """The path is a directory whose last segments start the (unanchored) glob."""
    if glob.anchor is not None:
        return False
    for width in range(1, len(glob.segments)):
        prefix = glob.segments[:width]
        if any(_has_wildcard(part) for part in prefix):
            break
        if len(segments) >= width and _all_match(segments[-width:], prefix):
            return True
    return False


def _all_match(path_segments: Sequence[str], glob_segments: Sequence[str]) -> bool:
    if len(path_segments) != len(glob_segments):
        return False
    pairs = list(zip(path_segments, glob_segments, strict=True))
    if not all(_segment_matches(part, pattern) for part, pattern in pairs):
        return False
    # A wildcard in the path ("~/.ssh/*") stands for the files of a directory the glob names;
    # it never matches a bare file-name glob on its own, or "x/*" would match everything.
    return not _has_wildcard_segment(path_segments) or any(
        not _has_wildcard(part) and part == pattern for part, pattern in pairs
    )


def _segment_matches(part: str, pattern: str) -> bool:
    if part == pattern:
        return True
    if _has_wildcard(part):
        # "cat ~/.ssh/*" reads every key; like the shell, "*" does not expand to dot files.
        return part.startswith(".") or not pattern.startswith(".")
    return _has_wildcard(pattern) and fnmatch.fnmatchcase(part, pattern)


def _has_wildcard(segment: str) -> bool:
    return "*" in segment or "?" in segment or "[" in segment


def _has_wildcard_segment(segments: Sequence[str]) -> bool:
    return any(_has_wildcard(segment) for segment in segments)


def _compile_glob(text: str) -> _Glob:
    lowered = text.lower()
    anchor: str | None = None
    if lowered.startswith("~/"):
        anchor, lowered = "~", lowered[2:]
    elif lowered.startswith("/"):
        anchor, lowered = "", lowered[1:]
    subtree = lowered.endswith("/**")
    if subtree:
        lowered = lowered[:-3]
    return _Glob(anchor, tuple(part for part in lowered.split("/") if part), subtree)


# --- URLs ----------------------------------------------------------------------------------


def normalize_url(u: str) -> str:
    """Comparable URL (design 6.2): lowercase scheme and host, no default port, no fragment.

    Credentials in the authority (``user:pass@``) are dropped so they never become indicators.
    Text without ``scheme://`` is returned stripped and otherwise unchanged.
    """
    text = u.strip()
    scheme, separator, rest = text.partition("://")
    if not separator or not scheme.isalpha():
        return text
    scheme = scheme.lower()
    cut = min((rest.find(char) for char in "/?#" if char in rest), default=len(rest))
    authority, tail = rest[:cut], rest[cut:].split("#", 1)[0]
    authority = authority.rpartition("@")[2]
    if authority.startswith("["):
        host, _, port = authority.partition("]")
        host, port = host + "]", port.removeprefix(":")
    else:
        host, _, port = authority.partition(":")
    host = host.lower().rstrip(".")
    if port in ("", {"http": "80", "https": "443", "ftp": "21"}.get(scheme)):
        port = ""
    if not tail and scheme in ("http", "https", "ftp"):
        tail = "/"
    return f"{scheme}://{host}{':' + port if port else ''}{tail}"


def url_host(url: str) -> str | None:
    """Host of a normalized URL, or None when it has none (file:///...) or is IPv6."""
    _, separator, rest = url.partition("://")
    if not separator:
        return None
    cut = min((rest.find(char) for char in "/?#:" if char in rest), default=len(rest))
    host = rest[:cut]
    return host if host and not host.startswith("[") else None


def is_ubiquitous_domain(domain: str) -> bool:
    """Whether a domain-level match on ``domain`` is meaningless (design 6.5)."""
    name = domain.lower().removeprefix("www.")
    return any(name == known or name.endswith("." + known) for known in _ubiquitous_domains())


# --- Markers -------------------------------------------------------------------------------


def markers(text: str) -> list[str]:
    """Injection-marker ids (design 6.4) found in ``text``, in a fixed order."""
    text = text[:MAX_SCAN_CHARS]
    patterns, dense, minimum = _marker_data()
    lowered = text.lower()
    found = {
        marker
        for marker, regex, on_lowered in patterns
        if regex.search(lowered if on_lowered else text)
    }
    if sum(text.count(char) for char in dense) >= minimum:
        found.add("zero_width_dense")
    return [marker for marker in MARKER_IDS if marker in found]


# --- Catalog access ------------------------------------------------------------------------


_MarkerPattern = tuple[str, re.Pattern[str], bool]  # marker id, regex, matched on lowercase?


@functools.cache
def _marker_data() -> tuple[tuple[_MarkerPattern, ...], tuple[str, ...], int]:
    data = catalog.load()
    patterns: list[_MarkerPattern] = []
    for group, on_lowered in (("text", True), ("cased", False), ("chars", False)):
        for key, regexes in data.section(f"markers.{group}").items():
            if key.endswith("_regex"):
                marker = key.removesuffix("_regex")
                patterns.extend((marker, compile_guarded(regex), on_lowered) for regex in regexes)
    dense = data.section("markers.dense")
    return tuple(patterns), tuple(dense["zero_width_dense"]), int(dense["min_count"])


@functools.cache
def _path_globs() -> dict[str, tuple[_Glob, ...]]:
    data = catalog.load()
    return {
        category: tuple(_compile_glob(glob) for glob in data.section(f"paths.{category}")["globs"])
        for category in PATH_CATEGORIES
    }


@functools.cache
def _credential_exclusions() -> tuple[_Glob, ...]:
    globs = catalog.load().section("paths.credential").get("exclude_globs", ())
    return tuple(_compile_glob(glob) for glob in globs)


@functools.cache
def _ubiquitous_paths() -> frozenset[str]:
    return frozenset(path.lower() for path in catalog.load().section("paths.ubiquitous")["paths"])


@functools.cache
def _ubiquitous_domains() -> tuple[str, ...]:
    return tuple(domain.lower() for domain in catalog.load().section("ubiquitous")["domains"])


@functools.cache
def _bare_tlds() -> frozenset[str]:
    return frozenset(tld.lower() for tld in catalog.load().section("domains")["bare_tlds"])


@functools.cache
def _command_wrappers() -> frozenset[str]:
    return frozenset(catalog.load().section("commands")["wrappers"])


@functools.cache
def _package_needles() -> tuple[str, ...]:
    return tuple(catalog.load().section("commands.package_text")["needles"])


@functools.cache
def _package_rules() -> tuple[_PackageRule, ...]:
    rules = catalog.load().section("commands")["package_install"]
    return tuple(
        _PackageRule(
            names=frozenset(rule["names"]),
            ecosystem=rule["ecosystem"],
            subcommands=tuple(tuple(step) for step in rule["subcommands"]),
            value_options=frozenset(rule.get("value_options", ())),
        )
        for rule in rules
    )
