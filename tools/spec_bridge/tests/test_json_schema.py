#!/usr/bin/env python3
"""Conformance tests for the repository's closed JSON Schema subset."""

from __future__ import annotations

import copy
import json
import math
import unittest
from pathlib import Path

from tools import json_schema


ROOT = Path(__file__).resolve().parents[3]


SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://example.invalid/test.schema.json",
    "title": "subset exercise",
    "description": "Exercises every supported assertion used by the repository.",
    "$comment": "annotations are accepted and ignored",
    "$defs": {
        "token": {
            "type": "string",
            "minLength": 2,
            "pattern": "^[a-z]+$",
        },
        "positiveInteger": {"type": "integer", "minimum": 1},
        "nullableToken": {"type": ["string", "null"]},
    },
    "type": "object",
    "required": ["kind", "mode", "name", "count", "tags", "metadata"],
    "properties": {
        "kind": {"const": "fixture"},
        "mode": {"enum": ["one", "two"]},
        "name": {"$ref": "#/$defs/token"},
        "count": {"$ref": "#/$defs/positiveInteger"},
        "optional": {"$ref": "#/$defs/nullableToken"},
        "tags": {
            "type": "array",
            "items": {"$ref": "#/$defs/token"},
            "minItems": 1,
            "maxItems": 2,
            "uniqueItems": True,
        },
        "metadata": {
            "type": "object",
            "propertyNames": {"pattern": "^[a-z]+$"},
            "additionalProperties": {"type": "string"},
            "minProperties": 1,
        },
    },
    "additionalProperties": False,
}


INSTANCE = {
    "kind": "fixture",
    "mode": "one",
    "name": "alpha",
    "count": 1,
    "optional": None,
    "tags": ["aa", "bb"],
    "metadata": {"owner": "test"},
}


class RepositorySchemaAuditTests(unittest.TestCase):
    def test_every_checked_in_schema_uses_only_the_supported_subset(self) -> None:
        paths = sorted((ROOT / "automation/schemas").glob("*.schema.json"))
        paths += sorted((ROOT / "backlog/schemas").glob("*.schema.json"))
        self.assertGreaterEqual(len(paths), 9)

        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                schema = json.loads(path.read_text(encoding="utf-8"))
                json_schema.check_schema(schema)


class ValidationTests(unittest.TestCase):
    def assert_code(self, instance: object, code: str) -> list[json_schema.ValidationIssue]:
        issues = json_schema.validate(instance, SCHEMA)
        self.assertIn(code, {issue.code for issue in issues}, issues)
        return issues

    def test_valid_instance_and_union_type(self) -> None:
        self.assertEqual(json_schema.validate(INSTANCE, SCHEMA), [])
        value = copy.deepcopy(INSTANCE)
        value["optional"] = "value"
        self.assertEqual(json_schema.validate(value, SCHEMA), [])

    def test_required_and_additional_properties(self) -> None:
        missing = copy.deepcopy(INSTANCE)
        missing.pop("name")
        issues = self.assert_code(missing, "required")
        self.assertEqual(issues[0].instance_path, "$.name")

        extra = copy.deepcopy(INSTANCE)
        extra["unexpected"] = True
        issues = self.assert_code(extra, "additionalProperties")
        self.assertEqual(issues[0].instance_path, "$.unexpected")

    def test_const_enum_pattern_and_min_length(self) -> None:
        mutations = (
            ("kind", "other", "const"),
            ("mode", "three", "enum"),
            ("name", "UPPER", "pattern"),
            ("name", "a", "minLength"),
        )
        for field, value, code in mutations:
            with self.subTest(code=code):
                instance = copy.deepcopy(INSTANCE)
                instance[field] = value
                self.assert_code(instance, code)

    def test_array_items_bounds_and_uniqueness(self) -> None:
        mutations = (
            ([1], "type"),
            ([], "minItems"),
            (["aa", "bb", "cc"], "maxItems"),
            (["aa", "aa"], "uniqueItems"),
        )
        for tags, code in mutations:
            with self.subTest(code=code):
                instance = copy.deepcopy(INSTANCE)
                instance["tags"] = tags
                self.assert_code(instance, code)

    def test_object_property_names_values_and_minimum_size(self) -> None:
        instance = copy.deepcopy(INSTANCE)
        instance["metadata"] = {}
        self.assert_code(instance, "minProperties")

        instance["metadata"] = {"Not-Valid": "value"}
        issues = self.assert_code(instance, "pattern")
        self.assertEqual(issues[0].instance_path, '$.metadata["Not-Valid"]')

        instance["metadata"] = {"owner": 7}
        issues = self.assert_code(instance, "type")
        self.assertEqual(issues[0].instance_path, "$.metadata.owner")

    def test_number_minimum_and_integer_type(self) -> None:
        instance = copy.deepcopy(INSTANCE)
        instance["count"] = 0
        self.assert_code(instance, "minimum")

        instance["count"] = 1.0
        self.assertEqual(json_schema.validate(instance, SCHEMA), [])

        instance["count"] = 1.5
        self.assert_code(instance, "type")

        instance["count"] = True
        self.assert_code(instance, "type")

    def test_json_schema_equality_keeps_boolean_distinct_from_number(self) -> None:
        schema = {"enum": [1]}
        self.assertEqual(json_schema.validate(1.0, schema), [])
        self.assert_code_for_schema(True, schema, "enum")

        unique = {"type": "array", "uniqueItems": True}
        self.assert_code_for_schema([1, 1.0], unique, "uniqueItems")
        self.assertEqual(json_schema.validate([True, 1], unique), [])

    def assert_code_for_schema(self, instance: object, schema: object, code: str) -> None:
        self.assertIn(code, {issue.code for issue in json_schema.validate(instance, schema)})

    def test_false_schema_and_schema_valued_additional_properties(self) -> None:
        self.assert_code_for_schema("anything", False, "falseSchema")
        schema = {
            "type": "object",
            "properties": {},
            "additionalProperties": {"type": "integer", "minimum": 1},
        }
        self.assertEqual(json_schema.validate({"a": 1}, schema), [])
        self.assert_code_for_schema({"a": 0}, schema, "minimum")

    def test_non_json_python_values_fail_closed(self) -> None:
        issues = json_schema.validate(float("nan"), {"type": "number"})
        self.assertEqual([issue.code for issue in issues], ["jsonValue"])
        issues = json_schema.validate({1: "bad key"}, {"type": "object"})
        self.assertEqual([issue.code for issue in issues], ["jsonValue"])

    def test_findings_are_deterministic_and_path_rich(self) -> None:
        invalid = {
            "unexpected": True,
            "metadata": {"owner": 3},
            "tags": [],
        }
        first = json_schema.validate(invalid, SCHEMA)
        second = json_schema.validate(invalid, SCHEMA)
        self.assertEqual(first, second)
        self.assertEqual(first, sorted(first, key=lambda issue: (
            issue.instance_path,
            issue.schema_path,
            issue.code,
            issue.message,
        )))
        self.assertTrue(all(issue.instance_path.startswith("$") for issue in first))
        self.assertTrue(all(issue.schema_path.startswith("$schema") for issue in first))
        self.assertTrue(all("schema $schema" in str(issue) for issue in first))

    def test_validate_or_raise_preserves_structured_issues(self) -> None:
        invalid = copy.deepcopy(INSTANCE)
        invalid["count"] = 0
        with self.assertRaises(json_schema.InstanceValidationError) as caught:
            json_schema.validate_or_raise(invalid, SCHEMA)
        self.assertEqual(caught.exception.issues[0].code, "minimum")


class SchemaFailureTests(unittest.TestCase):
    def test_unsupported_keyword_fails_even_below_unused_definition(self) -> None:
        schema = {"$defs": {"unused": {"oneOf": [{"type": "string"}]}}}
        with self.assertRaisesRegex(json_schema.SchemaError, r"unsupported.*oneOf"):
            json_schema.validate(None, schema)

    def test_external_and_unresolved_references_fail(self) -> None:
        with self.assertRaisesRegex(json_schema.SchemaError, "only local"):
            json_schema.check_schema({"$ref": "https://example.invalid/schema"})
        with self.assertRaisesRegex(json_schema.SchemaError, "unresolved"):
            json_schema.check_schema({"$ref": "#/$defs/missing", "$defs": {}})

    def test_malformed_schema_keyword_values_fail(self) -> None:
        schemas = (
            {"type": ["string", "string"]},
            {"required": ["id", "id"]},
            {"pattern": "["},
            {"minItems": -1},
            {"minItems": 2, "maxItems": 1},
            {"uniqueItems": 1},
            {"minimum": float("inf")},
            {"enum": [1, 1.0]},
        )
        for schema in schemas:
            with self.subTest(schema=schema):
                with self.assertRaises(json_schema.SchemaError):
                    json_schema.check_schema(schema)

    def test_pure_reference_cycle_fails_instead_of_recursing(self) -> None:
        schema = {"$defs": {"loop": {"$ref": "#/$defs/loop"}}, "$ref": "#/$defs/loop"}
        with self.assertRaisesRegex(json_schema.SchemaError, "circular"):
            json_schema.validate("value", schema)


if __name__ == "__main__":
    unittest.main()
