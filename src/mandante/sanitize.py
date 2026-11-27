"""Make strings safe to emit: redact secrets, escape control and invisible characters, truncate.

Redaction uses the catalog's ``secrets`` patterns; a match that contains a canary
(``secrets.canary``) stays visible so tests can follow canary values end to end.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Callable, Mapping

from mandante import catalog

# Longer than any match of a catalog secret pattern (the bounded private_key and jwt patterns
# are the longest, under 9 KiB), so cutting this far past the truncation point never splits a
# secret that ends up in the output.
REDACTION_WINDOW = 16384

# \n and \t stay real characters: json.dumps writes them as escapes, so a line stays one line.
# Everything matched here becomes a visible \xNN, \uNNNN or \UNNNNNNNN escape: C0 and C1
# controls (NUL included, which C JSON decoders such as Wazuh's would treat as end of string),
# DEL, lone surrogates (not encodable as UTF-8), line and paragraph separators, and the
# invisible formatting characters used to hide or reorder text: soft hyphen, Arabic letter
# mark, Mongolian vowel separator, zero-width characters, bidi embeddings, overrides and
# isolates, invisible operators, BOM, interlinear annotation marks and Unicode tags.
_UNSAFE_CHARS = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\xad\u061c\u180e\u200b-\u200f\u2028-\u202e"
    r"\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\ud800-\udfff\U000e0000-\U000e007f]"
)


def escape_controls(text: str) -> str:
    """Replace control and invisible characters with visible escapes, keeping \\n and \\t."""
    return _UNSAFE_CHARS.sub(_escape_char, text)


def _escape_char(match: re.Match[str]) -> str:
    codepoint = ord(match.group())
    if codepoint <= 0xFF:
        return f"\\x{codepoint:02x}"
    if codepoint <= 0xFFFF:
        return f"\\u{codepoint:04x}"
    return f"\\U{codepoint:08x}"


def redact(text: str) -> str:
    """Replace each secret-pattern match with ``<redacted:NAME>`` unless it holds a canary."""
    for pattern, replace in _redactors():
        text = pattern.sub(replace, text)
    return text


@functools.cache
def _redactors() -> tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...]:
    data = catalog.load()
    canaries = tuple(data.patterns("secrets.canary").values())

    def replacer(name: str) -> Callable[[re.Match[str]], str]:
        marker = f"<redacted:{name}>"

        def replace(match: re.Match[str]) -> str:
            found = match.group()
            return found if any(canary.search(found) for canary in canaries) else marker

        return replace

    return tuple((pattern, replacer(name)) for name, pattern in data.patterns("secrets").items())


def truncate(text: str, max_chars: int) -> tuple[str, bool]:
    """Cut ``text`` to ``max_chars``; the flag tells the caller to set ``mandante.truncated``."""
    if max_chars < 0:
        raise ValueError("max_chars must be >= 0")
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars], True


def redact_truncate(text: str, max_chars: int) -> tuple[str, bool]:
    """Redact catalog secrets, then cut to ``max_chars``; returns ``(text, truncated?)``.

    Field caps must be applied this way, never with ``truncate`` on raw text: a cut through a
    secret leaves a prefix that no longer matches its pattern (a ``ghp_`` token one character
    short, a JWT without its second dot) and would reach the event unredacted. No escaping is
    done here, because caps apply before escaping.
    """
    if max_chars < 0:
        raise ValueError("max_chars must be >= 0")
    redacted, cut = _redacted_prefix(text, max_chars)
    redacted, short = truncate(redacted, max_chars)
    return redacted, cut or short


def _redacted_prefix(text: str, max_chars: int) -> tuple[str, bool]:
    """Redacted text that covers at least the first ``max_chars`` characters of the result.

    Only a window of the input is redacted, so a hostile megabyte costs bounded work. A secret
    split by the window's end lies in the window's last REDACTION_WINDOW characters, which stay
    unchanged by redaction; once the redacted window is at least ``max_chars`` +
    REDACTION_WINDOW long, that fragment lies past the cut. Earlier redactions shorten the
    text, so the window doubles until that holds (or covers the whole input).
    """
    window = max_chars + REDACTION_WINDOW
    while True:
        part = text[:window]
        redacted = redact(part)
        if len(part) == len(text) or len(redacted) >= max_chars + REDACTION_WINDOW:
            return redacted, len(part) < len(text)
        window *= 2


def sanitize_text(text: str, max_chars: int | None = None) -> tuple[str, bool]:
    """Redact, escape and truncate one string; returns ``(safe text, truncated?)``.

    Text far beyond ``max_chars`` is cut before redaction, keeping a window wider than any
    secret (grown when earlier redactions shorten it), so a hostile megabyte string costs
    bounded work without leaking a split secret.
    """
    truncated = False
    if max_chars is None:
        text = redact(text)
    else:
        text, truncated = _redacted_prefix(text, max_chars)
    text = escape_controls(text)
    if max_chars is not None:
        text, cut = truncate(text, max_chars)
        truncated = truncated or cut
    return text, truncated


def sanitize_event(
    event: Mapping[str, object], max_chars: int | None = None
) -> tuple[dict[str, object], bool]:
    """Sanitized deep copy of a nested event; returns ``(copy, any string truncated?)``.

    String values get ``sanitize_text``; keys are only escaped. Tuples become lists. Other
    values are copied as they are, so non-JSON types still fail loudly at serialization.
    """
    truncated = False

    def clean(value: object) -> object:
        nonlocal truncated
        if isinstance(value, str):
            text, cut = sanitize_text(value, max_chars)
            truncated = truncated or cut
            return text
        if isinstance(value, Mapping):
            return {escape_controls(str(key)): clean(item) for key, item in value.items()}
        if isinstance(value, list | tuple):
            return [clean(item) for item in value]
        return value

    return {escape_controls(str(key)): clean(item) for key, item in event.items()}, truncated
