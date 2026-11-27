"""Minimal JSON Schema 2020-12 validator for the keywords mandante's schemas use.

Kept in-repo so the test suite needs no jsonschema dependency. Any keyword outside
ASSERTIONS and ANNOTATIONS raises, so the schemas cannot quietly outgrow the validator.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schema"

ASSERTIONS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "pattern",
        "maxLength",
        "maxItems",
        "minimum",
    }
)
ANNOTATIONS = frozenset({"$schema", "$id", "title", "description"})

_TYPES: dict[str, Callable[[object], bool]] = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, int | float) and not isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "null": lambda value: value is None,
}


def load_schema(name: str) -> dict[str, object]:
    """``load_schema("event")`` reads schema/event.schema.json."""
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


def subschemas(schema: dict[str, object], path: str = "$") -> Iterator[tuple[str, dict]]:
    """Every (path, schema) pair in the tree, the root included."""
    yield path, schema
    for name, child in dict(schema.get("properties", {})).items():
        yield from subschemas(child, f"{path}.{name}")
    for keyword in ("items", "additionalProperties"):
        child = schema.get(keyword)
        if isinstance(child, dict):
            yield from subschemas(child, f"{path}<{keyword}>")


def validate(instance: object, schema: dict[str, object], path: str = "$") -> list[str]:
    """Error messages for ``instance`` against ``schema``; empty when it is valid."""
    unknown = set(schema) - ASSERTIONS - ANNOTATIONS
    if unknown:
        raise ValueError(f"{path}: unsupported schema keywords {sorted(unknown)}")
    errors: list[str] = []
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_TYPES[name](instance) for name in allowed):
            return [f"{path}: expected {allowed}, got {type(instance).__name__}"]
    if "const" in schema and not _same(instance, schema["const"]):
        errors.append(f"{path}: expected {schema['const']!r}, got {instance!r}")
    if "enum" in schema and not any(_same(instance, option) for option in schema["enum"]):
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']}")
    if isinstance(instance, str):
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match {schema['pattern']!r}")
    if _TYPES["number"](instance) and "minimum" in schema and instance < schema["minimum"]:
        errors.append(f"{path}: {instance!r} is below {schema['minimum']}")
    if isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for index, item in enumerate(instance):
                errors += validate(item, schema["items"], f"{path}[{index}]")
    if isinstance(instance, dict):
        errors += _validate_object(instance, schema, path)
    return errors


def _validate_object(instance: dict, schema: dict[str, object], path: str) -> list[str]:
    errors = [
        f"{path}: missing {name!r}" for name in schema.get("required", ()) if name not in instance
    ]
    properties = dict(schema.get("properties", {}))
    additional = schema.get("additionalProperties", True)
    for key, value in instance.items():
        if key in properties:
            errors += validate(value, properties[key], f"{path}.{key}")
        elif additional is False:
            errors.append(f"{path}: unexpected property {key!r}")
        elif isinstance(additional, dict):
            errors += validate(value, additional, f"{path}.{key}")
    return errors


def _same(left: object, right: object) -> bool:
    """JSON equality: unlike Python, true is not 1."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    return left == right
