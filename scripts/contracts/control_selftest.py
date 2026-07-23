"""Generate raw, regression-only fixtures for control-definition self-tests.

The output of this module is always ``ORACLE_DEFINITION_SELF_TEST``.  It is
not candidate evidence and cannot satisfy an implementation control.  Fixtures
are synthesized directly from each mutation-specific DSL definition so every
canonical patch and every raw predicate is executed by the fixed evaluator.
"""

from __future__ import annotations

import base64
from copy import deepcopy
from typing import Any, Mapping

try:
    from scripts.contracts.control_domain_specs import SOURCE_ARTIFACT_TYPES
    from scripts.contracts.control_evaluator import (
        ControlEvaluationError,
        _MISSING,
        _apply_patch,
        _jcs,
        _resolve_many,
        _resolve_one,
        _sha256,
        evaluate_control_sources,
    )
except ModuleNotFoundError:  # Direct script-directory import.
    from control_domain_specs import SOURCE_ARTIFACT_TYPES  # type: ignore
    from control_evaluator import (  # type: ignore
        ControlEvaluationError,
        _MISSING,
        _apply_patch,
        _jcs,
        _resolve_many,
        _resolve_one,
        _sha256,
        evaluate_control_sources,
    )


SELF_TEST_EVIDENCE_CLASS = "ORACLE_DEFINITION_SELF_TEST"


class ControlSelfTestError(ValueError):
    """The exact definition fixture could not exercise its predicate."""


def _tokens(pointer: str) -> list[str]:
    return [
        token.replace("~1", "/").replace("~0", "~")
        for token in pointer[1:].split("/")
    ]


def _set_pointer(root: dict[str, Any], pointer: str, value: Any) -> None:
    tokens = _tokens(pointer)

    def assign(current: Any, index: int) -> None:
        token = tokens[index]
        final = index == len(tokens) - 1
        if token == "*":
            if not isinstance(current, list):
                raise ControlSelfTestError("SELF_TEST_WILDCARD_PARENT_INVALID")
            if not current:
                current.append({} if not final else None)
            if final:
                current[0] = deepcopy(value)
            else:
                assign(current[0], index + 1)
            return
        following = None if final else tokens[index + 1]
        if isinstance(current, dict):
            if final:
                current[token] = deepcopy(value)
                return
            if token not in current or not isinstance(current[token], (dict, list)):
                current[token] = [] if following in {"*", "-"} or str(following).isdigit() else {}
            assign(current[token], index + 1)
            return
        if isinstance(current, list) and token.isdigit():
            position = int(token)
            while len(current) <= position:
                current.append({} if not final else None)
            if final:
                current[position] = deepcopy(value)
            else:
                if not isinstance(current[position], (dict, list)):
                    current[position] = [] if following in {"*", "-"} or str(following).isdigit() else {}
                assign(current[position], index + 1)
            return
        raise ControlSelfTestError("SELF_TEST_POINTER_PARENT_INVALID")

    assign(root, 0)


def _delete_pointer(root: dict[str, Any], pointer: str) -> None:
    tokens = _tokens(pointer)
    current: Any = root
    for token in tokens[:-1]:
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdigit() and int(token) < len(current):
            current = current[int(token)]
        else:
            return
    final = tokens[-1]
    if isinstance(current, dict):
        current.pop(final, None)
    elif isinstance(current, list) and final.isdigit() and int(final) < len(current):
        del current[int(final)]


def _different(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if value is None:
        return "NOT_NULL"
    if isinstance(value, str):
        return value + "_DIFFERENT"
    if isinstance(value, list):
        return [*deepcopy(value), "DIFFERENT"]
    if isinstance(value, dict):
        return {**deepcopy(value), "self_test_difference": True}
    return "DIFFERENT"


def _event_chain(event_types: list[str], **fields: Any) -> list[dict[str, Any]]:
    previous = "0" * 64
    events: list[dict[str, Any]] = []
    for sequence, event_type in enumerate(event_types, 1):
        event = {
            "event_type": event_type,
            "previous_event_sha256": previous,
            "sequence": sequence,
            **deepcopy(fields),
        }
        event["event_sha256"] = _sha256(_jcs(event))
        previous = event["event_sha256"]
        events.append(event)
    return events


def _seal_effect_events(objects: dict[str, Any]) -> None:
    journal = objects.get("EFFECT_JOURNAL")
    if not isinstance(journal, dict) or not isinstance(journal.get("events"), list):
        return
    previous = "0" * 64
    for sequence, event in enumerate(journal["events"], 1):
        if not isinstance(event, dict):
            event = {"value": event}
            journal["events"][sequence - 1] = event
        existing_fields = event.pop("value", None)
        event.pop("event_sha256", None)
        event["effect_kind"] = event.get("effect_kind", "OBSERVATION")
        event["event_type"] = event.get("event_type", "SELF_TEST_EVENT")
        event["fields"] = event.get(
            "fields",
            {} if existing_fields is None else {"value": existing_fields},
        )
        event["previous_event_sha256"] = previous
        event["sequence"] = sequence
        event["event_sha256"] = _sha256(_jcs(event))
        previous = event["event_sha256"]


def _query_row(where: dict[str, Any]) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for key, value in where.items():
        field = key.removesuffix("_prefix") if key.endswith("_prefix") else key
        _set_pointer(row, "/" + field.replace(".", "/"), value)
    return row


def _prepare_patch_base(base: dict[str, Any], operation: dict[str, Any]) -> None:
    """Materialize only the parent/target shape needed by one exact patch."""

    tokens = _tokens(operation["path"])
    if not tokens:
        raise ControlSelfTestError("SELF_TEST_PATCH_ROOT_INVALID")
    parent_pointer = "/" + "/".join(
        token.replace("~", "~0").replace("/", "~1") for token in tokens[:-1]
    )
    if tokens[:-1] and _resolve_one(base, parent_pointer) is _MISSING:
        # Setting a harmless sentinel at the final parent child creates all
        # intermediate dictionaries/list indices without creating the patch
        # target itself.
        scaffold_pointer = parent_pointer + "/__self_test_scaffold__"
        _set_pointer(base, scaffold_pointer, True)
        parent = _resolve_one(base, parent_pointer)
        if isinstance(parent, dict):
            parent.pop("__self_test_scaffold__", None)
    op = operation["op"]
    target = operation["path"]
    if op in {"remove", "drop", "replace", "substitute", "extend", "reorder"}:
        if _resolve_one(base, target) is _MISSING:
            _set_pointer(base, target, "SELF_TEST_ORIGINAL")
    elif op == "duplicate":
        if _resolve_one(base, target) is _MISSING:
            _set_pointer(base, target, {"self_test_original": True})


def _set_leaf(
    node: dict[str, Any],
    truth: bool,
    objects: dict[str, Any],
    binary: dict[str, bytes],
) -> None:
    op = node["op"]
    if op == "MUTATION_PATCH_APPLIED_EXACTLY":
        return
    if op in {"JSON_VALUE_EQUALS", "BOOLEAN_EQUALS"}:
        observed = _resolve_one(objects[node["source"]], node["pointer"])
        if truth or observed is _MISSING or observed == node["value"]:
            value = node["value"] if truth else _different(node["value"])
            _set_pointer(objects[node["source"]], node["pointer"], value)
        return
    if op == "JSON_VALUE_PRESENT":
        if truth:
            if _resolve_one(objects[node["source"]], node["pointer"]) is _MISSING:
                _set_pointer(objects[node["source"]], node["pointer"], "PRESENT")
        else:
            _delete_pointer(objects[node["source"]], node["pointer"])
        return
    if op == "JSON_VALUE_ABSENT":
        if truth:
            _delete_pointer(objects[node["source"]], node["pointer"])
        else:
            _set_pointer(objects[node["source"]], node["pointer"], "PRESENT")
        return
    if op == "JSON_ARRAY_CONTAINS_NONE":
        pointer = node["pointer"]
        if "*" in pointer:
            matches = _resolve_many(objects[node["source"]], pointer)
            if not truth or not matches:
                _set_pointer(
                    objects[node["source"]],
                    pointer,
                    {} if truth else {deepcopy(node["values"][0]): True},
                )
        else:
            existing = _resolve_one(objects[node["source"]], pointer)
            if truth and isinstance(existing, list):
                safe = [
                    value
                    for value in existing
                    if all(value != forbidden for forbidden in node["values"])
                ]
                _set_pointer(objects[node["source"]], pointer, safe)
            else:
                _set_pointer(
                    objects[node["source"]],
                    pointer,
                    [] if truth else [deepcopy(node["values"][0])],
                )
        return
    if op == "JSON_ARRAY_SET_EQUALS":
        values = deepcopy(node["values"])
        if not truth:
            values.append("SELF_TEST_EXTRA")
        _set_pointer(objects[node["source"]], node["pointer"], values)
        return
    if op == "ORDERED_VALUES_EQUAL":
        values = deepcopy(node["values"])
        if not truth:
            values = list(reversed(values)) if len(values) > 1 else [*values, "EXTRA"]
        _set_pointer(objects[node["source"]], node["pointer"], values)
        return
    if op == "RAW_QUERY_COUNT_EQUALS":
        count = node["count"] if truth else node["count"] + 1
        _set_pointer(
            objects[node["source"]],
            node["selector"],
            [_query_row(node["where"]) for _ in range(count)],
        )
        return
    if op == "BYTES_PATTERN_ABSENT":
        binary[node["source"]] = (
            b"SELF_TEST_SAFE_BYTES"
            if truth
            else node["patterns"][0].encode("utf-8")
        )
        return
    if op == "JCS_PROJECTION_EQUALS":
        for pointer in node["pointers"]:
            _set_pointer(objects[node["left_source"]], pointer, "REFERENCE")
            _set_pointer(
                objects[node["right_source"]],
                pointer,
                "REFERENCE" if truth else "DIFFERENT",
            )
        return
    if op == "CRYPTO_VERIFICATION_EQUALS":
        _set_pointer(
            objects[node["source"]],
            f"/bindings/{node['binding_name']}/verified",
            node["verified"] if truth else not node["verified"],
        )
        return
    if op == "STATE_TRANSITION_MATCHES":
        to_state = (
            node["allowed_to_states"][0]
            if truth
            else "SELF_TEST_FORBIDDEN_STATE"
        )
        events = _event_chain(
            ["STATE_TRANSITION"],
            from_state=node["from_state"],
            requested_to_state=node["requested_to_state"],
            to_state=to_state,
        )
        objects[node["journal_source"]]["transitions"] = events
        return
    if op == "EVENT_SEQUENCE_MATCHES":
        events = _event_chain(list(node["allowed_event_types"]))
        if not truth:
            events[0]["sequence"] = 2
        objects[node["chain_source"]]["events"] = events
        return
    if op == "TIME_RELATION":
        relation = node["relation"]
        left, right = {
            "EQ": ("2026-07-22T12:00:00Z", "2026-07-22T12:00:00Z"),
            "GE": ("2026-07-22T12:01:00Z", "2026-07-22T12:00:00Z"),
            "GT": ("2026-07-22T12:01:00Z", "2026-07-22T12:00:00Z"),
            "LE": ("2026-07-22T12:00:00Z", "2026-07-22T12:01:00Z"),
            "LT": ("2026-07-22T12:00:00Z", "2026-07-22T12:01:00Z"),
        }[relation]
        if not truth:
            left, right = right, left
            if relation == "EQ":
                left = "2026-07-22T12:01:00Z"
        _set_pointer(objects[node["left_source"]], node["left_pointer"], left)
        _set_pointer(objects[node["right_source"]], node["right_pointer"], right)
        return
    if op == "NUMBER_RELATION":
        expected = node["value"]
        observed = {
            "EQ": expected,
            "GE": expected,
            "GT": expected + 1,
            "LE": expected,
            "LT": expected - 1,
        }[node["relation"]]
        if not truth:
            observed = expected + 1 if node["relation"] in {"EQ", "LE", "LT"} else expected - 1
        _set_pointer(objects[node["source"]], node["pointer"], observed)
        return
    if op == "DIGEST_BINDING_EQUALS":
        _set_pointer(
            objects[node["source"]],
            node["pointer"],
            node["sha256"] if truth else "0" * 64,
        )
        return
    if op == "DISTINCT_VALUES":
        for index, pointer in enumerate(node["pointers"]):
            _set_pointer(
                objects[node["source"]],
                pointer,
                f"VALUE-{index if truth else 0}",
            )
        return
    raise ControlSelfTestError(f"SELF_TEST_OPERATOR_UNSUPPORTED:{op}")


def _set_ast(
    node: dict[str, Any],
    truth: bool,
    objects: dict[str, Any],
    binary: dict[str, bytes],
) -> None:
    op = node["op"]
    if op == "ALL":
        if truth:
            for child in node["args"]:
                _set_ast(child, True, objects, binary)
        else:
            _set_ast(node["args"][0], False, objects, binary)
        return
    if op == "ANY":
        if truth:
            _set_ast(node["args"][0], True, objects, binary)
        else:
            for child in node["args"]:
                _set_ast(child, False, objects, binary)
        return
    if op == "NOT":
        _set_ast(node["arg"], not truth, objects, binary)
        return
    _set_leaf(node, truth, objects, binary)


def _leaves(node: dict[str, Any]) -> list[dict[str, Any]]:
    if node["op"] in {"ALL", "ANY"}:
        return [leaf for child in node["args"] for leaf in _leaves(child)]
    if node["op"] == "NOT":
        return _leaves(node["arg"])
    return [node]


def _negative_leaf(spec: dict[str, Any]) -> dict[str, Any]:
    leaves = [
        leaf
        for leaf in _leaves(spec["predicate"])
        if leaf["op"] != "MUTATION_PATCH_APPLIED_EXACTLY"
    ]
    preferred = (
        "CONTRACT_OUTPUT",
        "POLICY_DECISION",
        "VERIFICATION_RESULT",
        "COVERAGE_RESULT",
        "UI_TREE",
        "STATE_JOURNAL",
        "EFFECT_JOURNAL",
    )

    def score(leaf: dict[str, Any]) -> tuple[int, str]:
        sources = [
            value
            for key, value in leaf.items()
            if key.endswith("source") and isinstance(value, str)
        ]
        rank = min(
            (preferred.index(source) for source in sources if source in preferred),
            default=len(preferred),
        )
        return rank, leaf["op"]

    if not leaves:
        raise ControlSelfTestError("SELF_TEST_NEGATIVE_LEAF_MISSING")
    return min(leaves, key=score)


def _initial_sources(spec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    objects: dict[str, Any] = {}
    binary: dict[str, bytes] = {}
    for source in spec["required_sources"]:
        if source["media_type"].endswith(("+jcs", "+json")):
            objects[source["slot"]] = {}
        else:
            binary[source["slot"]] = b""
    return objects, binary


def _serialize_sources(
    spec: dict[str, Any], objects: Mapping[str, Any], binary: Mapping[str, bytes]
) -> dict[str, bytes]:
    values: dict[str, bytes] = {}
    for source in spec["required_sources"]:
        slot = source["slot"]
        values[slot] = _jcs(objects[slot]) if slot in objects else binary[slot]
    return values


def build_definition_self_test_sources(
    spec: dict[str, Any], *, satisfied: bool
) -> dict[str, bytes]:
    objects, binary = _initial_sources(spec)
    _set_ast(spec["precondition"], True, objects, binary)
    _set_ast(spec["predicate"], True, objects, binary)
    mutation = spec["mutation"]
    target = mutation["target_source"]
    base = target.replace("MUTATED_", "BASE_")
    for operation in mutation["canonical_patch"]:
        _prepare_patch_base(objects[base], operation)
    objects[target] = _apply_patch(
        objects[base], mutation["canonical_patch"]
    )
    if "EFFECT_JOURNAL" in objects:
        objects["EFFECT_JOURNAL"].setdefault("events", [])
    if not satisfied:
        _set_leaf(_negative_leaf(spec), False, objects, binary)
    _seal_effect_events(objects)
    return _serialize_sources(spec, objects, binary)


def _source_records(
    spec: dict[str, Any], sources: Mapping[str, bytes]
) -> list[dict[str, str]]:
    by_slot = {row["slot"]: row for row in spec["required_sources"]}
    return [
        {
            "artifact_type": by_slot[slot]["artifact_type"],
            "media_type": by_slot[slot]["media_type"],
            "raw_base64url": base64.urlsafe_b64encode(sources[slot])
            .rstrip(b"=")
            .decode("ascii"),
            "sha256": _sha256(sources[slot]),
            "slot": slot,
        }
        for slot in sorted(sources)
    ]


def execute_definition_self_test(
    spec: dict[str, Any], predicate_spec_sha256: str
) -> dict[str, Any]:
    positive_sources = build_definition_self_test_sources(spec, satisfied=True)
    negative_sources = build_definition_self_test_sources(spec, satisfied=False)
    try:
        positive = evaluate_control_sources(spec, positive_sources)
        negative = evaluate_control_sources(spec, negative_sources)
    except ControlEvaluationError as exc:
        raise ControlSelfTestError(
            f"SELF_TEST_EVALUATION_FAILED:{spec['control_id']}:{exc}"
        ) from exc
    if positive["derived_outcome"] != "PASS":
        raise ControlSelfTestError(
            f"SELF_TEST_POSITIVE_DID_NOT_PASS:{spec['control_id']}:{positive}"
        )
    if negative["derived_outcome"] != "FAIL":
        raise ControlSelfTestError(
            f"SELF_TEST_NEGATIVE_DID_NOT_FAIL:{spec['control_id']}:{negative}"
        )
    return {
        "control_id": spec["control_id"],
        "evidence_class": SELF_TEST_EVIDENCE_CLASS,
        "negative": {
            "derived_result": negative,
            "sources": _source_records(spec, negative_sources),
        },
        "positive": {
            "derived_result": positive,
            "sources": _source_records(spec, positive_sources),
        },
        "predicate_spec_sha256": predicate_spec_sha256,
    }


__all__ = [
    "ControlSelfTestError",
    "SELF_TEST_EVIDENCE_CLASS",
    "build_definition_self_test_sources",
    "execute_definition_self_test",
]
