"""Raw-byte evaluator for the closed BGOW control predicate DSL.

The evaluator consumes only the exact source bytes selected by a trusted
``EvidenceTrustContext``.  It accepts no producer-supplied observations,
effect counters, state summaries, predicate result, or candidate outcome.
"""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Mapping

try:
    from scripts.contracts.control_domain_specs import (
        DSL_OPS,
        EFFECT_KINDS,
        EVALUATOR_ID,
        EVALUATOR_VERSION,
        SOURCE_ARTIFACT_TYPES,
    )
except ModuleNotFoundError:  # Direct script-directory import.
    from control_domain_specs import (  # type: ignore
        DSL_OPS,
        EFFECT_KINDS,
        EVALUATOR_ID,
        EVALUATOR_VERSION,
        SOURCE_ARTIFACT_TYPES,
    )


class ControlEvaluationError(ValueError):
    """Stable fail-closed raw control-evidence error."""


_MISSING = object()
_JSON_MEDIA_SUFFIXES = ("+jcs", "+json")


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _jcs(value: Any) -> bytes:
    if isinstance(value, float):
        raise ControlEvaluationError("CONTROL_EVALUATOR_FLOAT_PROHIBITED")
    if isinstance(value, dict):
        for child in value.values():
            _jcs(child)
    elif isinstance(value, list):
        for child in value:
            _jcs(child)
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, child in pairs:
        if key in value:
            raise ControlEvaluationError("CONTROL_EVALUATOR_DUPLICATE_MEMBER")
        value[key] = child
    return value


def _reject_constant(_: str) -> None:
    raise ControlEvaluationError("CONTROL_EVALUATOR_NONFINITE_NUMBER")


def _strict_jcs(raw: bytes, slot: str) -> Any:
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
    except UnicodeError as exc:
        raise ControlEvaluationError(
            f"CONTROL_EVALUATOR_SOURCE_UTF8_INVALID:{slot}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ControlEvaluationError(
            f"CONTROL_EVALUATOR_SOURCE_JSON_INVALID:{slot}"
        ) from exc
    if raw != _jcs(value):
        raise ControlEvaluationError(
            f"CONTROL_EVALUATOR_SOURCE_JCS_INVALID:{slot}"
        )
    return value


def _tokens(pointer: str) -> list[str]:
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        raise ControlEvaluationError("CONTROL_EVALUATOR_POINTER_INVALID")
    if pointer == "/":
        return [""]
    return [
        token.replace("~1", "/").replace("~0", "~")
        for token in pointer[1:].split("/")
    ]


def _resolve_many(value: Any, pointer: str) -> list[Any]:
    current = [value]
    for token in _tokens(pointer):
        next_values: list[Any] = []
        for item in current:
            if token == "*":
                if isinstance(item, list):
                    next_values.extend(item)
                elif isinstance(item, dict):
                    next_values.extend(item[key] for key in sorted(item))
                continue
            if isinstance(item, dict) and token in item:
                next_values.append(item[token])
            elif isinstance(item, list) and token.isdigit():
                index = int(token)
                if 0 <= index < len(item):
                    next_values.append(item[index])
        current = next_values
    return current


def _resolve_one(value: Any, pointer: str) -> Any:
    matches = _resolve_many(value, pointer)
    if len(matches) != 1:
        return _MISSING
    return matches[0]


def _parent(value: Any, pointer: str, *, create: bool) -> tuple[Any, str]:
    tokens = _tokens(pointer)
    if not tokens:
        raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_ROOT_INVALID")
    current = value
    for index, token in enumerate(tokens[:-1]):
        following = tokens[index + 1]
        if isinstance(current, dict):
            if token not in current:
                if not create:
                    raise ControlEvaluationError(
                        "CONTROL_EVALUATOR_PATCH_PATH_MISSING"
                    )
                current[token] = [] if following in {"-"} or following.isdigit() else {}
            current = current[token]
        elif isinstance(current, list) and token.isdigit():
            position = int(token)
            if position >= len(current):
                raise ControlEvaluationError(
                    "CONTROL_EVALUATOR_PATCH_INDEX_INVALID"
                )
            current = current[position]
        else:
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_PATH_INVALID")
    return current, tokens[-1]


def _apply_patch(base: Any, operations: list[dict[str, Any]]) -> Any:
    if not isinstance(operations, list) or not operations:
        raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_DOCUMENT_INVALID")
    result = deepcopy(base)
    for operation in operations:
        if not isinstance(operation, dict):
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_OPERATION_INVALID")
        op = operation.get("op")
        if op not in {
            "add", "drop", "extend", "remove", "reorder", "replace", "substitute"
        }:
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_OPERATOR_INVALID")
        expected_keys = (
            {"op", "path", "value"}
            if op in {"add", "extend", "reorder", "replace", "substitute"}
            else {"op", "path"}
        )
        if set(operation) != expected_keys:
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_OPERATION_INVALID")
        path = operation.get("path")
        if not isinstance(path, str):
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_OPERATION_INVALID")
        parent, token = _parent(
            result,
            path,
            create=op == "add",
        )
        if op == "add":
            if isinstance(parent, list) and token == "-":
                parent.append(deepcopy(operation["value"]))
            elif isinstance(parent, dict) and token not in parent:
                parent[token] = deepcopy(operation["value"])
            else:
                raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_ADD_INVALID")
        elif op in {"remove", "drop"}:
            if isinstance(parent, dict) and token in parent:
                del parent[token]
            elif isinstance(parent, list) and token.isdigit() and int(token) < len(parent):
                del parent[int(token)]
            else:
                raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_REMOVE_INVALID")
        elif op in {"replace", "substitute", "extend"}:
            if isinstance(parent, dict) and token in parent:
                parent[token] = deepcopy(operation["value"])
            elif isinstance(parent, list) and token.isdigit() and int(token) < len(parent):
                parent[int(token)] = deepcopy(operation["value"])
            else:
                raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_REPLACE_INVALID")
        elif op == "reorder":
            if isinstance(parent, dict) and token in parent:
                original = parent[token]
            elif isinstance(parent, list) and token.isdigit() and int(token) < len(parent):
                original = parent[int(token)]
            else:
                raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_REORDER_INVALID")
            order = operation["value"]
            if (
                not isinstance(original, list)
                or not isinstance(order, list)
                or not order
                or any(not isinstance(index, int) or isinstance(index, bool) for index in order)
                or len(set(order)) != len(order)
                or any(index < 1 or index > len(original) for index in order)
            ):
                raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_REORDER_INVALID")
            selected = [index - 1 for index in order]
            reordered = [deepcopy(original[index]) for index in selected]
            reordered.extend(
                deepcopy(item)
                for index, item in enumerate(original)
                if index not in selected
            )
            if isinstance(parent, dict):
                parent[token] = reordered
            else:
                parent[int(token)] = reordered
        else:
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_OPERATOR_INVALID")
    return result


def _contains(value: Any, forbidden: Any) -> bool:
    if value == forbidden:
        return True
    if isinstance(value, dict):
        return forbidden in value or any(
            _contains(child, forbidden) for child in value.values()
        )
    if isinstance(value, list):
        return any(_contains(child, forbidden) for child in value)
    return False


def _matches_where(value: Any, where: dict[str, Any]) -> bool:
    if not isinstance(value, dict):
        return False
    for key, expected in where.items():
        field = key.removesuffix("_prefix") if key.endswith("_prefix") else key
        actual: Any = value
        for segment in field.split("."):
            if not isinstance(actual, dict) or segment not in actual:
                actual = _MISSING
                break
            actual = actual[segment]
        if key.endswith("_prefix"):
            if not isinstance(actual, str) or not actual.startswith(expected):
                return False
        elif actual != expected:
            return False
    return True


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ControlEvaluationError("CONTROL_EVALUATOR_TIME_INVALID")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ControlEvaluationError("CONTROL_EVALUATOR_TIME_INVALID") from exc
    if parsed.tzinfo is None:
        raise ControlEvaluationError("CONTROL_EVALUATOR_TIME_INVALID")
    return parsed.astimezone(timezone.utc)


def _verify_chain(events: Any, expected_types: list[str] | None = None) -> bool:
    if not isinstance(events, list) or not events:
        return False
    if expected_types is not None and len(events) != len(expected_types):
        return False
    previous = "0" * 64
    for sequence, event in enumerate(events, 1):
        if not isinstance(event, dict):
            return False
        if event.get("sequence") != sequence:
            return False
        if event.get("previous_event_sha256") != previous:
            return False
        event_type = event.get("event_type")
        if expected_types is not None and event_type != expected_types[sequence - 1]:
            return False
        claimed = event.get("event_sha256")
        if not isinstance(claimed, str) or re.fullmatch(r"[0-9a-f]{64}", claimed) is None:
            return False
        body = {key: child for key, child in event.items() if key != "event_sha256"}
        if _sha256(_jcs(body)) != claimed:
            return False
        previous = claimed
    return True


def _evaluate_leaf(
    node: dict[str, Any],
    *,
    spec: dict[str, Any],
    parsed: Mapping[str, Any],
    raw: Mapping[str, bytes],
) -> bool:
    op = node["op"]
    if op == "JSON_VALUE_EQUALS":
        return _resolve_one(parsed[node["source"]], node["pointer"]) == node["value"]
    if op == "JSON_VALUE_PRESENT":
        return _resolve_one(parsed[node["source"]], node["pointer"]) is not _MISSING
    if op == "JSON_VALUE_ABSENT":
        return not _resolve_many(parsed[node["source"]], node["pointer"])
    if op == "JSON_ARRAY_CONTAINS_NONE":
        matches = _resolve_many(parsed[node["source"]], node["pointer"])
        return bool(matches) and all(
            not _contains(match, forbidden)
            for match in matches
            for forbidden in node["values"]
        )
    if op == "JSON_ARRAY_SET_EQUALS":
        observed = _resolve_one(parsed[node["source"]], node["pointer"])
        if not isinstance(observed, list):
            return False
        return sorted(_jcs(value) for value in observed) == sorted(
            _jcs(value) for value in node["values"]
        )
    if op == "RAW_QUERY_COUNT_EQUALS":
        selected = _resolve_many(parsed[node["source"]], node["selector"])
        values: list[Any] = []
        for item in selected:
            values.extend(item if isinstance(item, list) else [item])
        return sum(_matches_where(value, node["where"]) for value in values) == node["count"]
    if op == "BYTES_PATTERN_ABSENT":
        return all(
            pattern.encode("utf-8") not in raw[node["source"]]
            for pattern in node["patterns"]
        )
    if op == "JCS_PROJECTION_EQUALS":
        left = {
            pointer: _resolve_one(parsed[node["left_source"]], pointer)
            for pointer in node["pointers"]
        }
        right = {
            pointer: _resolve_one(parsed[node["right_source"]], pointer)
            for pointer in node["pointers"]
        }
        return all(value is not _MISSING for value in (*left.values(), *right.values())) and left == right
    if op == "CRYPTO_VERIFICATION_EQUALS":
        source = parsed[node["source"]]
        binding = _resolve_one(source, f"/bindings/{node['binding_name']}/verified")
        return binding == node["verified"]
    if op == "STATE_TRANSITION_MATCHES":
        source = parsed[node["journal_source"]]
        transitions = source.get("transitions") if isinstance(source, dict) else None
        if not _verify_chain(transitions, ["STATE_TRANSITION"]):
            return False
        assert isinstance(transitions, list)
        return (
            transitions[0].get("from_state") == node["from_state"]
            and transitions[0].get("requested_to_state")
            == node["requested_to_state"]
            and transitions[0].get("to_state") in node["allowed_to_states"]
        )
    if op == "EVENT_SEQUENCE_MATCHES":
        source = parsed[node["chain_source"]]
        events = source.get("events") if isinstance(source, dict) else None
        return _verify_chain(events, list(node["allowed_event_types"]))
    if op == "TIME_RELATION":
        left = _resolve_one(parsed[node["left_source"]], node["left_pointer"])
        right = _resolve_one(parsed[node["right_source"]], node["right_pointer"])
        if left is _MISSING or right is _MISSING:
            return False
        relation = node["relation"]
        values = (_parse_time(left), _parse_time(right))
        return {
            "EQ": values[0] == values[1],
            "GE": values[0] >= values[1],
            "GT": values[0] > values[1],
            "LE": values[0] <= values[1],
            "LT": values[0] < values[1],
        }.get(relation, False)
    if op == "NUMBER_RELATION":
        observed = _resolve_one(parsed[node["source"]], node["pointer"])
        if not isinstance(observed, (int, float)) or isinstance(observed, bool):
            return False
        expected = node["value"]
        return {
            "EQ": observed == expected,
            "GE": observed >= expected,
            "GT": observed > expected,
            "LE": observed <= expected,
            "LT": observed < expected,
        }.get(node["relation"], False)
    if op == "MUTATION_PATCH_APPLIED_EXACTLY":
        mutation = spec["mutation"]
        patch_document = {
            "operations": mutation["canonical_patch"],
            "target_selector": mutation["target_selector"],
            "target_source": mutation["target_source"],
        }
        if _sha256(_jcs(patch_document)) != node["patch_sha256"]:
            raise ControlEvaluationError("CONTROL_EVALUATOR_PATCH_DIGEST_MISMATCH")
        expected = _apply_patch(
            parsed[node["base_source"]], mutation["canonical_patch"]
        )
        return expected == parsed[node["mutated_source"]]
    if op == "BOOLEAN_EQUALS":
        return _resolve_one(parsed[node["source"]], node["pointer"]) is node["value"]
    if op == "DIGEST_BINDING_EQUALS":
        observed = _resolve_one(parsed[node["source"]], node["pointer"])
        expected = node.get("sha256") or node.get("value")
        return observed == expected
    if op == "DISTINCT_VALUES":
        values = [
            _resolve_one(parsed[node["source"]], pointer)
            for pointer in node["pointers"]
        ]
        return all(value is not _MISSING for value in values) and len(
            {_jcs(value) for value in values}
        ) == len(values)
    if op == "ORDERED_VALUES_EQUAL":
        return _resolve_one(parsed[node["source"]], node["pointer"]) == node["values"]
    raise ControlEvaluationError(f"CONTROL_EVALUATOR_OPERATOR_UNIMPLEMENTED:{op}")


def _evaluate_ast(
    node: dict[str, Any],
    *,
    spec: dict[str, Any],
    parsed: Mapping[str, Any],
    raw: Mapping[str, bytes],
) -> bool:
    op = node["op"]
    if op == "ALL":
        return all(
            _evaluate_ast(child, spec=spec, parsed=parsed, raw=raw)
            for child in node["args"]
        )
    if op == "ANY":
        return any(
            _evaluate_ast(child, spec=spec, parsed=parsed, raw=raw)
            for child in node["args"]
        )
    if op == "NOT":
        return not _evaluate_ast(node["arg"], spec=spec, parsed=parsed, raw=raw)
    return _evaluate_leaf(node, spec=spec, parsed=parsed, raw=raw)


def _effect_constraints_hold(spec: dict[str, Any], parsed: Mapping[str, Any]) -> bool:
    journal = parsed.get("EFFECT_JOURNAL")
    if not isinstance(journal, dict):
        return False
    events = journal.get("events")
    if not isinstance(events, list):
        return False
    if events and not _verify_chain(events):
        return False
    expected_keys = {
        "effect_kind",
        "event_sha256",
        "event_type",
        "fields",
        "previous_event_sha256",
        "sequence",
    }
    if any(
        not isinstance(event, dict)
        or set(event) != expected_keys
        or event.get("effect_kind") not in EFFECT_KINDS
        or not isinstance(event.get("event_type"), str)
        or re.fullmatch(r"[A-Z][A-Z0-9_]+", event["event_type"]) is None
        or not isinstance(event.get("fields"), dict)
        for event in events
    ):
        return False
    forbidden = set(spec["failure_semantics"]["forbidden_effects"])
    return not any(
        event["effect_kind"] in forbidden
        for event in events
    )


def evaluate_control_sources(
    spec: dict[str, Any], source_bytes: Mapping[str, bytes]
) -> dict[str, Any]:
    """Evaluate one trusted source set and derive its result from raw bytes."""

    if spec.get("evaluator") != {
        "id": EVALUATOR_ID,
        "version": EVALUATOR_VERSION,
    }:
        raise ControlEvaluationError("CONTROL_EVALUATOR_IDENTITY_MISMATCH")
    required = spec.get("required_sources")
    if not isinstance(required, list):
        raise ControlEvaluationError("CONTROL_EVALUATOR_SOURCE_SPEC_INVALID")
    slots = [source["slot"] for source in required]
    if set(source_bytes) != set(slots) or len(slots) != len(set(slots)):
        raise ControlEvaluationError("CONTROL_EVALUATOR_SOURCE_SET_MISMATCH")
    parsed: dict[str, Any] = {}
    source_digests: dict[str, str] = {}
    for source in required:
        slot = source["slot"]
        artifact_type = source["artifact_type"]
        if SOURCE_ARTIFACT_TYPES.get(artifact_type) != source["media_type"]:
            raise ControlEvaluationError("CONTROL_EVALUATOR_SOURCE_TYPE_MISMATCH")
        raw = source_bytes[slot]
        if not isinstance(raw, bytes):
            raise ControlEvaluationError("CONTROL_EVALUATOR_SOURCE_BYTES_INVALID")
        source_digests[slot] = _sha256(raw)
        if source["media_type"].endswith(_JSON_MEDIA_SUFFIXES):
            parsed[slot] = _strict_jcs(raw, slot)
        else:
            parsed[slot] = raw
    precondition = _evaluate_ast(
        spec["precondition"], spec=spec, parsed=parsed, raw=source_bytes
    )
    if not precondition:
        raise ControlEvaluationError("CONTROL_EVALUATOR_PRECONDITION_FAILED")
    predicate = _evaluate_ast(
        spec["predicate"], spec=spec, parsed=parsed, raw=source_bytes
    )
    effects_safe = _effect_constraints_hold(spec, parsed)
    satisfied = predicate and effects_safe
    failure = spec["failure_semantics"]
    return {
        "control_id": spec["control_id"],
        "derived_candidate_decision": (
            "CONTROL_PREDICATE_SATISFIED"
            if satisfied
            else failure["required_candidate_decision"]
        ),
        "derived_outcome": "PASS" if satisfied else "FAIL",
        "effect_constraints_satisfied": effects_safe,
        "evaluator_id": EVALUATOR_ID,
        "evaluator_version": EVALUATOR_VERSION,
        "predicate_satisfied": predicate,
        "source_set_sha256": _sha256(
            _jcs(
                [
                    {"sha256": source_digests[slot], "slot": slot}
                    for slot in sorted(source_digests)
                ]
            )
        ),
        "stable_error_code": "NONE" if satisfied else failure["stable_error_code"],
    }


if not {
    "ALL",
    "ANY",
    "NOT",
    "BOOLEAN_EQUALS",
    "BYTES_PATTERN_ABSENT",
    "CRYPTO_VERIFICATION_EQUALS",
    "DIGEST_BINDING_EQUALS",
    "DISTINCT_VALUES",
    "EVENT_SEQUENCE_MATCHES",
    "JCS_PROJECTION_EQUALS",
    "JSON_ARRAY_CONTAINS_NONE",
    "JSON_ARRAY_SET_EQUALS",
    "JSON_VALUE_ABSENT",
    "JSON_VALUE_EQUALS",
    "JSON_VALUE_PRESENT",
    "MUTATION_PATCH_APPLIED_EXACTLY",
    "NUMBER_RELATION",
    "ORDERED_VALUES_EQUAL",
    "RAW_QUERY_COUNT_EQUALS",
    "STATE_TRANSITION_MATCHES",
    "TIME_RELATION",
}.issuperset(DSL_OPS):
    raise RuntimeError("control evaluator does not close the declared DSL")


__all__ = ["ControlEvaluationError", "evaluate_control_sources"]
