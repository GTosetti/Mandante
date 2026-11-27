"""YAML for rules and scenarios: PyYAML's safe loader with its silent surprises turned into errors.

- A duplicate mapping key is an error; PyYAML keeps the last value without a word.
- Anchors, aliases and merge keys (``<<``) are errors. Nothing here needs them, and aliases are
  how a small document expands into a huge one.
- ``true``/``false`` are booleans, but a plain ``yes``, ``no``, ``on``, ``off`` or a plain date
  or timestamp stays a string. YAML 1.1 loaders (pySigma's among them) read those as booleans
  and dates, so they are returned as :class:`Yaml11Scalar`, letting callers refuse them where
  the other reading would change a rule's meaning.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

MAX_TEXT_CHARS = 1 << 20

_BOOL_TAG = "tag:yaml.org,2002:bool"
_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"
_MERGE_TAG = "tag:yaml.org,2002:merge"
_YAML11_TAG = "tag:mandante,2026:yaml11-scalar"
_BOOL_12 = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")


class YamlError(ValueError):
    """Text that is not YAML, or YAML that uses a construct this loader refuses."""


class Yaml11Scalar(str):
    """A plain scalar that YAML 1.1 reads as a boolean or a date; here it is the text as written."""


class SafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` without duplicate keys, aliases, merge keys or YAML 1.1 coercions."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise yaml.composer.ComposerError(
                None, None, "anchors and aliases are not allowed", event.start_mark
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == _MERGE_TAG:
                raise yaml.constructor.ConstructorError(
                    None, None, "merge keys (<<) are not allowed", key_node.start_mark
                )
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
                seen.add(key)
            except TypeError:
                continue  # unhashable key: the base constructor reports it
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r:.80}", key_node.start_mark
                )
        return super().construct_mapping(node, deep=deep)


def _yaml11_scalar(loader: SafeLoader, node: yaml.ScalarNode) -> Yaml11Scalar:
    return Yaml11Scalar(loader.construct_scalar(node))


def _configure() -> None:
    inherited = yaml.SafeLoader.yaml_implicit_resolvers
    kept = {
        first: [(tag, rx) for tag, rx in resolvers if tag not in (_BOOL_TAG, _TIMESTAMP_TAG)]
        for first, resolvers in inherited.items()
    }
    SafeLoader.yaml_implicit_resolvers = kept
    SafeLoader.add_implicit_resolver(_BOOL_TAG, _BOOL_12, list("tTfF"))
    # Registered after the YAML 1.2 booleans, so true/false still resolve to bool.
    for first, resolvers in inherited.items():
        for tag, rx in resolvers:
            if tag in (_BOOL_TAG, _TIMESTAMP_TAG):
                SafeLoader.add_implicit_resolver(_YAML11_TAG, rx, [first])
    SafeLoader.add_constructor(_YAML11_TAG, _yaml11_scalar)


_configure()


def load_all(text: str) -> list[Any]:
    """Every document in ``text`` (``---``-separated), parsed; raises YamlError."""
    if len(text) > MAX_TEXT_CHARS:
        raise YamlError(f"YAML text is longer than {MAX_TEXT_CHARS} characters")
    try:
        return list(yaml.load_all(text, Loader=SafeLoader))
    except yaml.YAMLError as exc:
        raise YamlError(str(exc)) from exc
    except RecursionError as exc:
        raise YamlError("YAML nesting is too deep") from exc


def load(text: str) -> Any:
    """The single document in ``text``; raises YamlError, also when there are several."""
    documents = load_all(text)
    if len(documents) > 1:
        raise YamlError(f"expected one YAML document, found {len(documents)}")
    return documents[0] if documents else None
