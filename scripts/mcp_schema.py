"""Offline, fail-closed subset of JSON Schema 2020-12 for pinned MCP outputs.

Hosts bound the size of decoded JSON before calling this module. All schema
branches are checked, including ones not exercised by the current response.
No references, regular expressions or external resolution are supported.
"""

from decimal import Decimal
from math import isfinite as _finite


_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_KINDS = {dict: "object", list: "array", str: "string", int: "number",
          float: "number", bool: "boolean", type(None): "null"}
_TYPES = set(_KINDS.values()) | {"integer"}
_COUNTS = {"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"}
_BOUNDS = {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"}
_KEYWORDS = _COUNTS | _BOUNDS | {
    "title", "description", "type", "enum", "const", "items", "properties",
    "required", "additionalProperties",
}


def _require(valid):
    if not valid:
        raise ValueError("Invalid MCP output schema.")


def _json(value, depth=0):
    kind = type(value)
    if (depth > 64 or kind not in _KINDS or (kind is float and not _finite(value))):
        raise ValueError("Expected bounded JSON data.")
    if kind is dict:
        for key, child in value.items():
            if type(key) is not str:
                raise ValueError("Expected JSON object keys.")
            _json(child, depth + 1)
    elif kind is list:
        for child in value:
            _json(child, depth + 1)


def _number(value):
    """Compare the decimal form serialized for a pinned JSON number."""
    return Decimal(repr(value)) if type(value) is float else value


def _key(value):
    """JSON equality ignores object order, distinguishes false from zero."""
    kind = _KINDS[type(value)]
    if kind == "object":
        return kind, frozenset((k, _key(v)) for k, v in value.items())
    if kind == "array":
        return kind, tuple(_key(item) for item in value)
    return kind, _number(value)


def _integer(value):
    return type(value) is int or (type(value) is float and value.is_integer())


def _names(values):
    _require(type(values) is list and all(type(v) is str for v in values))
    names = frozenset(values)
    _require(len(names) == len(values))
    return names


def _prepare(schema, *, root=False):
    if not root and type(schema) is bool:
        return schema
    _require(type(schema) is dict)
    rules = schema.copy()
    if root and rules.pop("$schema", _DIALECT) not in (_DIALECT, _DIALECT + "#"):
        raise ValueError("Unsupported MCP output schema dialect.")
    if rules.keys() - _KEYWORDS:
        raise ValueError("Unsupported MCP output schema keyword.")
    for name in rules.keys() & {"description", "title"}:
        _require(type(rules[name]) is str)
    for name in rules.keys() & _COUNTS:
        _require(_integer(rules[name]) and rules[name] >= 0)
    for name in rules.keys() & _BOUNDS:
        _require(type(rules[name]) in (int, float))
        rules[name] = _number(rules[name])
    if "type" in rules:
        types = rules["type"]
        names = _names([types] if type(types) is str else types)
        _require(names and names <= _TYPES)
        rules["type"] = names
    if "enum" in rules:
        values = rules["enum"]
        _require(type(values) is list and values)
        rules["enum"] = frozenset(_key(v) for v in values)
        _require(len(rules["enum"]) == len(values))
    if "const" in rules:
        rules["const"] = _key(rules["const"])
    if "required" in rules:
        rules["required"] = _names(rules["required"])
    if "properties" in rules:
        props = rules["properties"]
        _require(type(props) is dict)
        rules["properties"] = {name: _prepare(sub) for name, sub in props.items()}
    for name in rules.keys() & {"items", "additionalProperties"}:
        rules[name] = _prepare(rules[name])
    return rules


def _matches(rules, value):
    if type(rules) is bool:
        return rules
    kind = _KINDS[type(value)]
    if "type" in rules and kind not in rules["type"]:
        if "integer" not in rules["type"] or not _integer(value):
            return False
    if "enum" in rules and _key(value) not in rules["enum"]:
        return False
    if "const" in rules and _key(value) != rules["const"]:
        return False
    if kind == "number":
        value = _number(value)
        return (rules.get("minimum", value) <= value <= rules.get("maximum", value)
                and ("exclusiveMinimum" not in rules or value > rules["exclusiveMinimum"])
                and ("exclusiveMaximum" not in rules or value < rules["exclusiveMaximum"]))
    if kind == "string":
        return rules.get("minLength", 0) <= len(value) <= rules.get("maxLength", len(value))
    if kind == "array":
        return (rules.get("minItems", 0) <= len(value) <= rules.get("maxItems", len(value))
                and ("items" not in rules or all(_matches(rules["items"], v) for v in value)))
    if kind == "object":
        if not rules.get("minProperties", 0) <= len(value) <= rules.get("maxProperties", len(value)):
            return False
        if "required" in rules and not rules["required"] <= value.keys():
            return False
        props = rules.get("properties", {})
        extra = rules.get("additionalProperties", True)
        return all(_matches(props.get(k, extra), v) for k, v in value.items())
    return True


def check_schema(schema):
    """Reject an unsupported pinned schema before exposing the tool."""
    _json(schema)
    _prepare(schema, root=True)


def validate_output(schema, value):
    """Return None on a match. Raise ValueError without echoing schema or data."""
    _json(schema)
    _json(value)
    if not _matches(_prepare(schema, root=True), value):
        raise ValueError("MCP structured content does not match the output schema.")
