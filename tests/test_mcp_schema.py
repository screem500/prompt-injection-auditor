"""Test the offline MCP output schema subset against decoded JSON values."""

import unittest
from copy import deepcopy

from scripts.mcp_schema import validate_output


class TestOutputSchema(unittest.TestCase):
    def reject(self, schema, value):
        with self.assertRaises(ValueError) as caught:
            validate_output(schema, value)
        self.assertNotIn("private-marker", str(caught.exception))

    def test_nested_object_array_and_unicode(self):
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Notes", "description": "Reviewed output", "type": "object",
            "properties": {"tags": {"type": "array", "minItems": 1, "maxItems": 2,
                                    "items": {"type": "string", "minLength": 1, "maxLength": 2}}},
            "required": ["tags"], "additionalProperties": False,
        }
        value = {"tags": ["تم", "😀"]}
        snapshot = deepcopy((schema, value))
        self.assertIsNone(validate_output(schema, value))
        self.assertEqual((schema, value), snapshot)
        for bad in ({}, [], {"tags": ["تم"], "extra": 1}, {"tags": [False]},
                    {"tags": [""]}, {"tags": []}, {"tags": ["abc"]}, {"tags": ["a"] * 3}):
            with self.subTest(value=bad):
                self.reject(schema, bad)

    def test_object_counts_and_boolean_subschemas(self):
        schema = {"type": "object", "minProperties": 1, "maxProperties": 2,
                  "properties": {"free": True, "hidden": False},
                  "additionalProperties": {"type": "integer"}}
        validate_output(schema, {"free": None, "other": 2})
        for bad in ({}, {"hidden": None}, {"other": True}, {"a": 1, "b": 2, "c": 3}):
            self.reject(schema, bad)
        validate_output({"items": False}, [])
        self.reject({"items": False}, [None])

    def test_scalar_types_union_and_bounds(self):
        whole = {"type": ["null", "integer"], "minimum": -2, "maximum": 3}
        for good in (None, -2, 0.0, 3.0):
            validate_output(whole, good)
        for bad in (True, False, -3, "3", 1.25, 4):
            self.reject(whole, bad)
        fraction = {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1}
        validate_output(fraction, 0.5)
        for bad in (False, True, 0, 1):
            self.reject(fraction, bad)
        validate_output({"type": "boolean"}, False)
        self.reject({"type": "boolean"}, 0)

    def test_enum_and_const_observe_json_equality(self):
        schema = {"enum": [{"a": [1, True], "b": None}, False, 2]}
        validate_output(schema, {"b": None, "a": [1.0, True]})
        for bad in (0, True, {"a": [True, 1], "b": None}):
            self.reject(schema, bad)
        validate_output({"const": {"$ref": "literal"}}, {"$ref": "literal"})
        self.reject({"const": {"ok": True}}, {"ok": 1})
        self.reject({"const": None}, "private-marker")

    def test_unused_branches_and_unsupported_keywords_fail_closed(self):
        for sub in ({"$ref": "https://invalid.example/private-marker"},
                    {"$ref": "#/local"}, {"pattern": ".*"}, {"oneOf": [True]},
                    {"type": "private-marker"}, {"items": []}):
            for schema in ({"properties": {"absent": sub}}, {"items": sub},
                           {"additionalProperties": sub}):
                with self.subTest(schema=schema):
                    self.reject(schema, {})
        with self.assertRaisesRegex(ValueError, "dialect"):
            validate_output({"$schema": "https://json-schema.org/draft-07/schema#"}, {})

    def test_invalid_keyword_values_are_never_ignored(self):
        for bad in (None, True, [], {"type": []}, {"type": ["string", "string"]},
                    {"type": [None]}, {"required": "x"}, {"required": ["x", "x"]},
                    {"properties": []}, {"additionalProperties": 1}, {"title": None},
                    {"maxLength": False}, {"minProperties": -1}, {"maxItems": 0.5},
                    {"minimum": True}, {"enum": []}, {"enum": [1, 1.0]}, {"enum": {}}):
            with self.subTest(schema=bad):
                self.reject(bad, {})

    def test_reject_non_json_data_and_excessive_depth(self):
        for value in (float("inf"), float("nan"), (1,), {1: "x"}):
            self.reject({}, {"nested": [value]})
            self.reject({"const": value}, None)
        cycle = []
        cycle.append(cycle)
        self.reject({}, cycle)
