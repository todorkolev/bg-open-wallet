#!/usr/bin/env python3
"""Dependency-free validator for the project's JSON Schema 2020-12 subset.

The supported subset is intentionally closed.  A schema containing an unknown
keyword raises :class:`SchemaError`, including when that keyword occurs below
an unused property or definition.  Instance validation returns deterministic,
path-rich :class:`ValidationIssue` values.

This is not a general-purpose JSON Schema implementation.  It implements the
keywords used by ``automation/schemas`` and ``backlog/schemas`` and fails
closed when a future schema introduces a keyword that has not been reviewed.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


ANNOTATION_KEYWORDS = {
    "$schema",
    "$id",
    "title",
    "description",
    "$comment",
}
VALIDATION_KEYWORDS = {
    "$ref",
    "type",
    "required",
    "properties",
    "additionalProperties",
    "propertyNames",
    "const",
    "enum",
    "pattern",
    "minLength",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "minimum",
}
CONTAINER_KEYWORDS = {"$defs"}
SUPPORTED_KEYWORDS = ANNOTATION_KEYWORDS | VALIDATION_KEYWORDS | CONTAINER_KEYWORDS
TYPE_NAMES = {"null", "boolean", "object", "array", "number", "integer", "string"}


class SchemaError(ValueError):
    """The schema is malformed, unsupported, or contains an invalid reference."""


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """One deterministic instance-validation finding."""

    instance_path: str
    schema_path: str
    code: str
    message: str

    def __str__(self) -> str:
        return (
            f"{self.instance_path}: {self.message} "
            f"[{self.code}; schema {self.schema_path}]"
        )


class InstanceValidationError(ValueError):
    """Raised by :func:`validate_or_raise` when an instance is invalid."""

    def __init__(self, issues: list[ValidationIssue]) -> None:
        self.issues = tuple(issues)
        super().__init__("\n".join(str(issue) for issue in issues))


def _path_child(path: str, token: object) -> str:
    if isinstance(token, int):
        return f"{path}[{token}]"
    if isinstance(token, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
        return f"{path}.{token}"
    return f"{path}[{json.dumps(token, ensure_ascii=False)}]"


def _schema_child(path: str, token: object) -> str:
    return _path_child(path, token)


def _is_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and (not isinstance(value, float) or math.isfinite(value))
    )


def _is_integer(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value) and value.is_integer()


def _json_equal(left: object, right: object) -> bool:
    """JSON Schema equality: booleans are not numbers; 1 and 1.0 are equal."""

    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, str) or isinstance(right, str):
        return isinstance(left, str) and isinstance(right, str) and left == right
    if isinstance(left, list) or isinstance(right, list):
        return (
            isinstance(left, list)
            and isinstance(right, list)
            and len(left) == len(right)
            and all(_json_equal(a, b) for a, b in zip(left, right))
        )
    if isinstance(left, Mapping) or isinstance(right, Mapping):
        return (
            isinstance(left, Mapping)
            and isinstance(right, Mapping)
            and set(left) == set(right)
            and all(_json_equal(left[key], right[key]) for key in left)
        )
    return False


def _contains_json_equal(values: list[object], candidate: object) -> bool:
    return any(_json_equal(value, candidate) for value in values)


def _decode_pointer_token(token: str, ref: str) -> str:
    result: list[str] = []
    index = 0
    while index < len(token):
        if token[index] != "~":
            result.append(token[index])
            index += 1
            continue
        if index + 1 >= len(token) or token[index + 1] not in {"0", "1"}:
            raise SchemaError(f"invalid JSON Pointer escape in local $ref {ref!r}")
        result.append("~" if token[index + 1] == "0" else "/")
        index += 2
    return "".join(result)


def _resolve_ref(root: object, ref: object, schema_path: str) -> tuple[object, str]:
    if not isinstance(ref, str) or not ref.startswith("#"):
        raise SchemaError(f"{schema_path}: only local $ref values are supported")
    if ref == "#":
        return root, "$schema"
    if not ref.startswith("#/ ") and not ref.startswith("#/"):
        raise SchemaError(f"{schema_path}: invalid local $ref {ref!r}")
    current = root
    current_path = "$schema"
    for encoded in ref[2:].split("/"):
        token = _decode_pointer_token(encoded, ref)
        if isinstance(current, Mapping):
            if token not in current:
                raise SchemaError(f"{schema_path}: unresolved local $ref {ref!r}")
            current = current[token]
            current_path = _schema_child(current_path, token)
        elif isinstance(current, list):
            if not token.isdigit() or int(token) >= len(current):
                raise SchemaError(f"{schema_path}: unresolved local $ref {ref!r}")
            current = current[int(token)]
            current_path = _schema_child(current_path, int(token))
        else:
            raise SchemaError(f"{schema_path}: unresolved local $ref {ref!r}")
    return current, current_path


def _require_non_negative_integer(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SchemaError(f"{path}: value must be a non-negative integer")
    return value


def _check_schema_node(
    schema: object,
    root: object,
    path: str,
    seen: set[int],
) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, Mapping):
        raise SchemaError(f"{path}: schema must be an object or boolean")
    if id(schema) in seen:
        return
    seen.add(id(schema))
    if not all(isinstance(key, str) for key in schema):
        raise SchemaError(f"{path}: schema object keys must be strings")

    unsupported = sorted(set(schema) - SUPPORTED_KEYWORDS)
    if unsupported:
        raise SchemaError(
            f"{path}: unsupported schema keyword(s): {', '.join(unsupported)}"
        )

    definitions = schema.get("$defs")
    if definitions is not None:
        if not isinstance(definitions, Mapping) or not all(
            isinstance(key, str) for key in definitions
        ):
            raise SchemaError(f"{_schema_child(path, '$defs')}: $defs must be an object")
        for name in sorted(definitions):
            _check_schema_node(
                definitions[name],
                root,
                _schema_child(_schema_child(path, "$defs"), name),
                seen,
            )

    if "$ref" in schema:
        target, target_path = _resolve_ref(root, schema["$ref"], _schema_child(path, "$ref"))
        _check_schema_node(target, root, target_path, seen)

    if "type" in schema:
        declared = schema["type"]
        if isinstance(declared, str):
            names = [declared]
        elif isinstance(declared, list) and declared and all(
            isinstance(item, str) for item in declared
        ):
            names = declared
        else:
            raise SchemaError(f"{_schema_child(path, 'type')}: type must be a string or non-empty string array")
        if len(names) != len(set(names)) or set(names) - TYPE_NAMES:
            raise SchemaError(f"{_schema_child(path, 'type')}: invalid or duplicate JSON type name")

    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, list) or not all(
            isinstance(item, str) for item in required
        ) or len(required) != len(set(required)):
            raise SchemaError(f"{_schema_child(path, 'required')}: required must be a unique string array")

    if "properties" in schema:
        properties = schema["properties"]
        if not isinstance(properties, Mapping) or not all(
            isinstance(key, str) for key in properties
        ):
            raise SchemaError(f"{_schema_child(path, 'properties')}: properties must be an object")
        for name in sorted(properties):
            _check_schema_node(
                properties[name],
                root,
                _schema_child(_schema_child(path, "properties"), name),
                seen,
            )

    if "additionalProperties" in schema:
        additional = schema["additionalProperties"]
        if not isinstance(additional, (bool, Mapping)):
            raise SchemaError(
                f"{_schema_child(path, 'additionalProperties')}: additionalProperties must be a schema or boolean"
            )
        if isinstance(additional, Mapping):
            _check_schema_node(
                additional,
                root,
                _schema_child(path, "additionalProperties"),
                seen,
            )

    if "propertyNames" in schema:
        _check_schema_node(
            schema["propertyNames"],
            root,
            _schema_child(path, "propertyNames"),
            seen,
        )

    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list) or not values:
            raise SchemaError(f"{_schema_child(path, 'enum')}: enum must be a non-empty array")
        for index, value in enumerate(values):
            if _contains_json_equal(values[:index], value):
                raise SchemaError(f"{_schema_child(path, 'enum')}: enum values must be unique")

    if "pattern" in schema:
        pattern = schema["pattern"]
        if not isinstance(pattern, str):
            raise SchemaError(f"{_schema_child(path, 'pattern')}: pattern must be a string")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise SchemaError(f"{_schema_child(path, 'pattern')}: invalid regular expression: {exc}") from exc

    for keyword in ("minLength", "minItems", "maxItems", "minProperties"):
        if keyword in schema:
            _require_non_negative_integer(schema[keyword], _schema_child(path, keyword))
    if "minItems" in schema and "maxItems" in schema and schema["minItems"] > schema["maxItems"]:
        raise SchemaError(f"{path}: minItems must not exceed maxItems")

    if "items" in schema:
        _check_schema_node(schema["items"], root, _schema_child(path, "items"), seen)
    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        raise SchemaError(f"{_schema_child(path, 'uniqueItems')}: uniqueItems must be boolean")
    if "minimum" in schema and not _is_number(schema["minimum"]):
        raise SchemaError(f"{_schema_child(path, 'minimum')}: minimum must be a finite number")


def check_schema(schema: object) -> None:
    """Audit every schema node and local reference, raising on any unsupported form."""

    _check_schema_node(schema, schema, "$schema", set())


def _instance_json_issues(
    value: object,
    path: str,
    active: set[int],
) -> list[ValidationIssue]:
    issue = lambda message: ValidationIssue(path, "$schema", "jsonValue", message)
    if value is None or isinstance(value, (bool, str, int)):
        return []
    if isinstance(value, float):
        return [] if math.isfinite(value) else [issue("non-finite numbers are not JSON values")]
    if isinstance(value, list):
        if id(value) in active:
            return [issue("cyclic containers are not JSON values")]
        active.add(id(value))
        result: list[ValidationIssue] = []
        for index, item in enumerate(value):
            result.extend(_instance_json_issues(item, _path_child(path, index), active))
        active.remove(id(value))
        return result
    if isinstance(value, Mapping):
        if id(value) in active:
            return [issue("cyclic containers are not JSON values")]
        active.add(id(value))
        result = []
        for key in sorted(value, key=lambda item: str(item)):
            if not isinstance(key, str):
                result.append(issue("JSON object keys must be strings"))
                continue
            result.extend(_instance_json_issues(value[key], _path_child(path, key), active))
        active.remove(id(value))
        return result
    return [issue(f"unsupported non-JSON value type {type(value).__name__}")]


def _matches_type(instance: object, type_name: str) -> bool:
    return {
        "null": instance is None,
        "boolean": isinstance(instance, bool),
        "object": isinstance(instance, Mapping),
        "array": isinstance(instance, list),
        "number": _is_number(instance),
        "integer": _is_integer(instance),
        "string": isinstance(instance, str),
    }[type_name]


def _validate_node(
    instance: object,
    schema: object,
    root: object,
    instance_path: str,
    schema_path: str,
    active: set[tuple[int, str]],
) -> list[ValidationIssue]:
    if schema is True:
        return []
    if schema is False:
        return [
            ValidationIssue(
                instance_path,
                schema_path,
                "falseSchema",
                "value is rejected by a false schema",
            )
        ]
    assert isinstance(schema, Mapping)
    marker = (id(schema), instance_path)
    if marker in active:
        raise SchemaError(f"{schema_path}: circular $ref does not advance the instance path")
    active.add(marker)
    issues: list[ValidationIssue] = []

    if "$ref" in schema:
        target, target_path = _resolve_ref(root, schema["$ref"], _schema_child(schema_path, "$ref"))
        issues.extend(
            _validate_node(
                instance,
                target,
                root,
                instance_path,
                target_path,
                active,
            )
        )

    declared = schema.get("type")
    if declared is not None:
        names = [declared] if isinstance(declared, str) else declared
        if not any(_matches_type(instance, name) for name in names):
            expected = " or ".join(names)
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "type"),
                    "type",
                    f"expected {expected}, got {_instance_type_name(instance)}",
                )
            )

    if "const" in schema and not _json_equal(instance, schema["const"]):
        issues.append(
            ValidationIssue(
                instance_path,
                _schema_child(schema_path, "const"),
                "const",
                f"value must equal {json.dumps(schema['const'], ensure_ascii=False, sort_keys=True)}",
            )
        )
    if "enum" in schema and not _contains_json_equal(schema["enum"], instance):
        issues.append(
            ValidationIssue(
                instance_path,
                _schema_child(schema_path, "enum"),
                "enum",
                "value is not in the allowed enum",
            )
        )

    if isinstance(instance, str):
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "pattern"),
                    "pattern",
                    f"string does not match pattern {schema['pattern']!r}",
                )
            )
        if "minLength" in schema and len(instance) < schema["minLength"]:
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "minLength"),
                    "minLength",
                    f"string length must be at least {schema['minLength']}",
                )
            )

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "minItems"),
                    "minItems",
                    f"array must contain at least {schema['minItems']} items",
                )
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "maxItems"),
                    "maxItems",
                    f"array must contain at most {schema['maxItems']} items",
                )
            )
        if schema.get("uniqueItems") is True:
            for index, item in enumerate(instance):
                if _contains_json_equal(instance[:index], item):
                    issues.append(
                        ValidationIssue(
                            _path_child(instance_path, index),
                            _schema_child(schema_path, "uniqueItems"),
                            "uniqueItems",
                            "array item duplicates an earlier item",
                        )
                    )
        if "items" in schema:
            for index, item in enumerate(instance):
                issues.extend(
                    _validate_node(
                        item,
                        schema["items"],
                        root,
                        _path_child(instance_path, index),
                        _schema_child(schema_path, "items"),
                        active,
                    )
                )

    if isinstance(instance, Mapping):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for name in sorted(required):
            if name not in instance:
                issues.append(
                    ValidationIssue(
                        _path_child(instance_path, name),
                        _schema_child(schema_path, "required"),
                        "required",
                        "required property is missing",
                    )
                )
        for name in sorted(properties):
            if name in instance:
                issues.extend(
                    _validate_node(
                        instance[name],
                        properties[name],
                        root,
                        _path_child(instance_path, name),
                        _schema_child(_schema_child(schema_path, "properties"), name),
                        active,
                    )
                )
        if "propertyNames" in schema:
            for name in sorted(instance):
                issues.extend(
                    _validate_node(
                        name,
                        schema["propertyNames"],
                        root,
                        _path_child(instance_path, name),
                        _schema_child(schema_path, "propertyNames"),
                        active,
                    )
                )
        if "additionalProperties" in schema:
            additional = schema["additionalProperties"]
            for name in sorted(set(instance) - set(properties)):
                if additional is False:
                    issues.append(
                        ValidationIssue(
                            _path_child(instance_path, name),
                            _schema_child(schema_path, "additionalProperties"),
                            "additionalProperties",
                            "additional property is not allowed",
                        )
                    )
                elif additional is not True:
                    issues.extend(
                        _validate_node(
                            instance[name],
                            additional,
                            root,
                            _path_child(instance_path, name),
                            _schema_child(schema_path, "additionalProperties"),
                            active,
                        )
                    )
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            issues.append(
                ValidationIssue(
                    instance_path,
                    _schema_child(schema_path, "minProperties"),
                    "minProperties",
                    f"object must contain at least {schema['minProperties']} properties",
                )
            )

    if _is_number(instance) and "minimum" in schema and instance < schema["minimum"]:
        issues.append(
            ValidationIssue(
                instance_path,
                _schema_child(schema_path, "minimum"),
                "minimum",
                f"number must be at least {schema['minimum']}",
            )
        )

    active.remove(marker)
    return issues


def _instance_type_name(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, list):
        return "array"
    if _is_integer(value):
        return "integer"
    if _is_number(value):
        return "number"
    if isinstance(value, str):
        return "string"
    return type(value).__name__


def validate(instance: object, schema: object) -> list[ValidationIssue]:
    """Validate an instance and return sorted findings.

    ``SchemaError`` is raised before instance validation if any schema node uses
    an unsupported or malformed keyword.
    """

    check_schema(schema)
    json_issues = _instance_json_issues(instance, "$", set())
    if json_issues:
        return sorted(
            json_issues,
            key=lambda issue: (issue.instance_path, issue.schema_path, issue.code, issue.message),
        )
    issues = _validate_node(instance, schema, schema, "$", "$schema", set())
    return sorted(
        issues,
        key=lambda issue: (issue.instance_path, issue.schema_path, issue.code, issue.message),
    )


def validate_or_raise(instance: object, schema: object) -> None:
    """Raise :class:`InstanceValidationError` when validation produces findings."""

    issues = validate(instance, schema)
    if issues:
        raise InstanceValidationError(issues)
