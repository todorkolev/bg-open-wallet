"""Closed, mutation-specific domain predicates for all canonical controls.

This module contains definitions only.  It deliberately contains no reference
observations and no implementation result.  A consumer must evaluate these
predicates over independently supplied, content-addressed raw artifacts.

The small DSL is intentionally closed.  In particular, no predicate accepts a
producer-classified ``matches`` list or a caller-supplied verdict.  Queries are
performed by the evaluator over the named raw source artifact.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

try:
    from scripts.contracts.control_specs import (
        CONTROL_ORACLE_REGISTRY,
        PROOF_TEMPLATES,
    )
except ModuleNotFoundError:  # Direct script-directory import.
    from control_specs import (  # type: ignore
        CONTROL_ORACLE_REGISTRY,
        PROOF_TEMPLATES,
    )


SCHEMA_VERSION = "1.0.0"
EVALUATOR_ID = "BGOW_CONTROL_DOMAIN_PREDICATE_EVALUATOR"
EVALUATOR_VERSION = "1.0.0"

EXECUTION_BINDINGS = (
    "CANDIDATE_BUILD_SHA256",
    "CANONICAL_INPUT_SET_DIGEST",
    "CONTROL_ID",
    "CONTROL_PLAN_SHA256",
    "EVALUATOR_ANCHOR_SHA256",
    "EXECUTION_ANCHOR_SHA256",
    "EXECUTOR_MANIFEST_SHA256",
    "PREDICATE_SPEC_SHA256",
    "PRODUCER_MANIFEST_SHA256",
    "PROFILE_SHA256",
    "RUN_ID",
)

EFFECT_KINDS = frozenset(
    {
        "DURABLE_WRITE",
        "EGRESS",
        "EXTERNAL_CALL",
        "OBSERVATION",
        "QUEUE",
        "RETRY",
        "SUCCESS_ARTIFACT",
    }
)

DSL_OPS = frozenset(
    {
        "ALL",
        "ANY",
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
        "NOT",
        "NUMBER_RELATION",
        "ORDERED_VALUES_EQUAL",
        "RAW_QUERY_COUNT_EQUALS",
        "STATE_TRANSITION_MATCHES",
        "TIME_RELATION",
    }
)

PATCH_OPS = frozenset(
    {
        "add",
        "drop",
        "extend",
        "remove",
        "reorder",
        "replace",
        "substitute",
    }
)

SOURCE_ARTIFACT_TYPES: dict[str, str] = {
    "BUILD_MANIFEST_JCS": "application/vnd.bg-open-wallet.build-manifest.v1+jcs",
    "CONFIGURATION_JCS": "application/vnd.bg-open-wallet.configuration.v1+jcs",
    "CONTRACT_INPUT_JCS": "application/vnd.bg-open-wallet.contract-input.v1+jcs",
    "CONTRACT_OUTPUT_JCS": "application/vnd.bg-open-wallet.contract-output.v1+jcs",
    "COVERAGE_REPORT_JCS": "application/vnd.bg-open-wallet.coverage-report.v1+jcs",
    "CRYPTO_TRANSCRIPT_JCS": "application/vnd.bg-open-wallet.crypto-transcript.v1+jcs",
    "DATABASE_SNAPSHOT_JCS": "application/vnd.bg-open-wallet.database-snapshot.v1+jcs",
    "EFFECT_JOURNAL_JCS": "application/vnd.bg-open-wallet.effect-journal.v1+jcs",
    "EVENT_JOURNAL_JCS": "application/vnd.bg-open-wallet.event-journal.v1+jcs",
    "FILESYSTEM_SNAPSHOT_JCS": "application/vnd.bg-open-wallet.filesystem-snapshot.v1+jcs",
    "HTTP_TRACE_JCS": "application/vnd.bg-open-wallet.http-trace.v1+jcs",
    "KEY_INVENTORY_JCS": "application/vnd.bg-open-wallet.key-inventory.v1+jcs",
    "NETWORK_CAPTURE_PCAPNG": "application/vnd.tcpdump.pcap",
    "POLICY_DECISION_JCS": "application/vnd.bg-open-wallet.policy-decision.v1+jcs",
    "POLICY_MODEL_JCS": "application/vnd.bg-open-wallet.policy-model.v1+jcs",
    "PROCESS_INVENTORY_JCS": "application/vnd.bg-open-wallet.process-inventory.v1+jcs",
    "ROUTE_INVENTORY_JCS": "application/vnd.bg-open-wallet.route-inventory.v1+jcs",
    "STATE_JOURNAL_JCS": "application/vnd.bg-open-wallet.state-journal.v1+jcs",
    "STORAGE_SNAPSHOT_JCS": "application/vnd.bg-open-wallet.storage-snapshot.v1+jcs",
    "TELEMETRY_EXPORT_JCS": "application/vnd.bg-open-wallet.telemetry-export.v1+jcs",
    "UI_ACCESSIBILITY_TREE_JCS": "application/vnd.bg-open-wallet.ui-accessibility-tree.v1+jcs",
    "UI_INTERACTION_JCS": "application/vnd.bg-open-wallet.ui-interaction.v1+jcs",
}

_TEMPLATE_DECISIONS = {
    "AG": "DISABLED_REJECT",
    "BC": "REJECT",
    "CB": "REJECT",
    "CM": "MODEL_REJECT",
    "EI": "REJECT",
    "LE": "RETENTION_ERASURE_SAFE_RESULT",
    "PG": "PROMOTION_BLOCKED",
    "PN": "REJECT_OR_REDACT",
    "SM": "SAFE_STATE_RETAINED_OR_EXACT_TERMINAL",
    "SP": "MODEL_REJECT",
    "TI": "REJECT",
    "UI": "DENY_OR_TRUTHFUL_FAILURE",
}

_DEFAULT_FORBIDDEN_EFFECTS = {
    "AG": ("DURABLE_WRITE", "EXTERNAL_CALL", "QUEUE", "RETRY", "SUCCESS_ARTIFACT"),
    "BC": ("SUCCESS_ARTIFACT",),
    "CB": ("DURABLE_WRITE", "SUCCESS_ARTIFACT"),
    "CM": ("SUCCESS_ARTIFACT",),
    "EI": ("DURABLE_WRITE", "SUCCESS_ARTIFACT"),
    "LE": ("SUCCESS_ARTIFACT",),
    "PG": ("EXTERNAL_CALL", "QUEUE", "RETRY", "SUCCESS_ARTIFACT"),
    "PN": ("EXTERNAL_CALL", "SUCCESS_ARTIFACT"),
    "SM": ("SUCCESS_ARTIFACT",),
    "SP": ("SUCCESS_ARTIFACT",),
    "TI": ("EXTERNAL_CALL", "SUCCESS_ARTIFACT"),
    "UI": ("EXTERNAL_CALL", "SUCCESS_ARTIFACT"),
}


def _jcs(value: Any) -> bytes:
    if isinstance(value, float):
        raise RuntimeError("floating-point control-definition values are prohibited")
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


def _sha256(value: Any) -> str:
    return hashlib.sha256(_jcs(value)).hexdigest()


def _source(slot: str, artifact_type: str) -> dict[str, str]:
    return {
        "artifact_type": artifact_type,
        "media_type": SOURCE_ARTIFACT_TYPES[artifact_type],
        "slot": slot,
    }


def _all(*assertions: dict[str, Any]) -> dict[str, Any]:
    unique: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    flattened = [
        child
        for assertion in assertions
        for child in (
            assertion["args"] if assertion.get("op") == "ALL" else [assertion]
        )
    ]
    for assertion in flattened:
        encoded = _jcs(assertion)
        if encoded not in seen:
            seen.add(encoded)
            unique.append(assertion)
    if len(unique) == 1:
        return unique[0]
    return {"args": unique, "op": "ALL"}


def _any(*assertions: dict[str, Any]) -> dict[str, Any]:
    unique: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    flattened = [
        child
        for assertion in assertions
        for child in (
            assertion["args"] if assertion.get("op") == "ANY" else [assertion]
        )
    ]
    for assertion in flattened:
        encoded = _jcs(assertion)
        if encoded not in seen:
            seen.add(encoded)
            unique.append(assertion)
    if len(unique) == 1:
        return unique[0]
    return {"args": unique, "op": "ANY"}


def _not(assertion: dict[str, Any]) -> dict[str, Any]:
    return {"arg": assertion, "op": "NOT"}


def _eq(source: str, pointer: str, value: Any) -> dict[str, Any]:
    return {
        "op": "JSON_VALUE_EQUALS",
        "pointer": pointer,
        "source": source,
        "value": value,
    }


def _present(source: str, pointer: str) -> dict[str, Any]:
    return {"op": "JSON_VALUE_PRESENT", "pointer": pointer, "source": source}


def _absent(source: str, pointer: str) -> dict[str, Any]:
    return {"op": "JSON_VALUE_ABSENT", "pointer": pointer, "source": source}


def _query_zero(source: str, selector: str, where: dict[str, Any]) -> dict[str, Any]:
    return {
        "count": 0,
        "op": "RAW_QUERY_COUNT_EQUALS",
        "selector": selector,
        "source": source,
        "where": where,
    }


def _event_zero(event_type: str, **fields: Any) -> dict[str, Any]:
    return _query_zero(
        "EFFECT_JOURNAL",
        "/events",
        {"event_type": event_type, **fields},
    )


def _patch(op: str, path: str, value: Any = None) -> dict[str, Any]:
    result: dict[str, Any] = {"op": op, "path": path}
    if value is not None:
        result["value"] = value
    return result


def _exact_patch(base: str, mutated: str, patch_sha256: str) -> dict[str, Any]:
    return {
        "base_source": base,
        "mutated_source": mutated,
        "op": "MUTATION_PATCH_APPLIED_EXACTLY",
        "patch_sha256": patch_sha256,
    }


def _mutation_change_precondition(
    base_source: str,
    operation: dict[str, Any],
) -> dict[str, Any]:
    """Assert from raw base bytes that a patch operation is non-noop."""
    op = operation["op"]
    path = operation["path"]
    if op == "add":
        if path.endswith("/-"):
            return {
                "op": "JSON_ARRAY_CONTAINS_NONE",
                "pointer": path[:-2] or "/",
                "source": base_source,
                "values": [operation["value"]],
            }
        return _absent(base_source, path)
    if op in {"remove", "drop"}:
        return _present(base_source, path)
    if op in {"replace", "substitute", "extend", "reorder"}:
        return _not(_eq(base_source, path, operation["value"]))
    raise RuntimeError(f"unsupported canonical patch operation in registry: {op}")


def _behavior_error(control_id: str) -> str:
    registry = CONTROL_ORACLE_REGISTRY[control_id]
    override = registry["failure_reason_override"]
    if override != "DEFAULT":
        return override
    template = registry["template"]
    disposition = (
        "DISABLED_GATE"
        if template == "AG"
        else "PROMOTION_BLOCKED"
        if template == "PG" and control_id != "SRV-029-C05"
        else "IMPLEMENT"
    )
    return (
        f"{control_id.replace('-', '_')}_{disposition}_"
        "CANONICAL_PREDICATE_VIOLATED"
    )


def _case(
    control_id: str,
    mutation_id: str,
    *,
    target_source: str,
    target_selector: str,
    canonical_patch: list[dict[str, Any]],
    required_sources: list[dict[str, str]],
    precondition: dict[str, Any],
    predicate: dict[str, Any],
    allowed_state_after: tuple[str, ...] = (),
    extra_forbidden_effects: tuple[str, ...] = (),
) -> dict[str, Any]:
    template_code = CONTROL_ORACLE_REGISTRY[control_id]["template"]
    patch_document = {
        "operations": canonical_patch,
        "target_selector": target_selector,
        "target_source": target_source,
    }
    patch_sha256 = _sha256(patch_document)
    base_source = target_source.replace("MUTATED_", "BASE_")
    exact_change_precondition = _mutation_change_precondition(
        base_source, canonical_patch[0]
    )
    return {
        "control_id": control_id,
        "evaluator": {
            "id": EVALUATOR_ID,
            "version": EVALUATOR_VERSION,
        },
        "execution_bindings": list(EXECUTION_BINDINGS),
        "failure_semantics": {
            "allowed_state_after": list(allowed_state_after),
            "candidate_success_claim": "PROHIBITED_ON_FALSE_OR_MISSING_EVIDENCE",
            "forbidden_effects": sorted(
                set(_DEFAULT_FORBIDDEN_EFFECTS[template_code])
                | set(extra_forbidden_effects)
            ),
            "missing_evidence_state": "NOT_EXECUTED",
            "predicate_false_outcome": "FAIL",
            "required_candidate_decision": _TEMPLATE_DECISIONS[template_code],
            "stable_error_code": _behavior_error(control_id),
        },
        "mutation": {
            "canonical_patch": canonical_patch,
            "mutation_id": mutation_id,
            "patch_sha256": patch_sha256,
            "target_selector": target_selector,
            "target_source": target_source,
        },
        "predicate": _all(
            _exact_patch(base_source, target_source, patch_sha256),
            predicate,
        ),
        "precondition": _all(precondition, exact_change_precondition),
        "proof_template": template_code,
        "required_sources": required_sources,
        "schema_version": SCHEMA_VERSION,
    }


def _policy_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    result_error: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_POLICY",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_POLICY", "POLICY_MODEL_JCS"),
            _source("MUTATED_POLICY", "POLICY_MODEL_JCS"),
            _source("POLICY_DECISION", "POLICY_DECISION_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_POLICY", "/approval_state", "APPROVED_PROJECT_PROFILE"),
        ),
        predicate=_all(
            _eq("POLICY_DECISION", "/decision", "REJECT"),
            _eq("POLICY_DECISION", "/error_code", result_error),
            _event_zero("SUCCESS_ARTIFACT_EMITTED"),
        ),
    )


def _contract_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    result_error: str,
    allowed_state_after: tuple[str, ...] = (),
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_INPUT",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_INPUT", "CONTRACT_INPUT_JCS"),
            _source("MUTATED_INPUT", "CONTRACT_INPUT_JCS"),
            _source("CONTRACT_OUTPUT", "CONTRACT_OUTPUT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_INPUT", "/execution_overlay", "SYNTHETIC_E2E_V1"),
        ),
        predicate=_all(
            _eq("CONTRACT_OUTPUT", "/decision", "REJECT"),
            _eq("CONTRACT_OUTPUT", "/error_code", result_error),
            _event_zero("SUCCESS_ARTIFACT_EMITTED"),
        ),
        allowed_state_after=allowed_state_after,
    )


def _state_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    *,
    target_before: Any,
    additional_baseline: dict[str, Any] | None = None,
    from_state: str,
    attempted_state: str,
    allowed_state_after: tuple[str, ...],
    forbidden_event: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_COMMAND",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_COMMAND", "CONTRACT_INPUT_JCS"),
            _source("MUTATED_COMMAND", "CONTRACT_INPUT_JCS"),
            _source("STATE_JOURNAL", "STATE_JOURNAL_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            _eq("BASE_COMMAND", "/state_before", from_state),
            _eq("BASE_COMMAND", "/requested_state", attempted_state),
            _eq("BASE_COMMAND", target, target_before),
            *(
                ()
                if additional_baseline is None
                else (additional_baseline,)
            ),
        ),
        predicate=_all(
            {
                "allowed_to_states": list(allowed_state_after),
                "from_state": from_state,
                "journal_source": "STATE_JOURNAL",
                "op": "STATE_TRANSITION_MATCHES",
                "requested_to_state": attempted_state,
            },
            _event_zero(forbidden_event),
        ),
        allowed_state_after=allowed_state_after,
    )


def _privacy_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    projection: tuple[str, ...],
    forbidden_wire_fields: tuple[str, ...],
    forbidden_event_fields: tuple[str, ...],
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_INPUT",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_INPUT", "CONTRACT_INPUT_JCS"),
            _source("MUTATED_INPUT", "CONTRACT_INPUT_JCS"),
            _source("BASE_OBSERVATION", "CONTRACT_OUTPUT_JCS"),
            _source("MUTATED_OBSERVATION", "CONTRACT_OUTPUT_JCS"),
            _source("NETWORK_CAPTURE", "NETWORK_CAPTURE_PCAPNG"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_INPUT", "/execution_overlay", "SYNTHETIC_E2E_V1"),
        ),
        predicate=_all(
            {
                "left_source": "BASE_OBSERVATION",
                "op": "JCS_PROJECTION_EQUALS",
                "pointers": list(projection),
                "right_source": "MUTATED_OBSERVATION",
            },
            {
                "op": "BYTES_PATTERN_ABSENT",
                "patterns": list(forbidden_wire_fields),
                "source": "NETWORK_CAPTURE",
            },
            {
                "op": "JSON_ARRAY_CONTAINS_NONE",
                "pointer": "/events/*/fields",
                "source": "EFFECT_JOURNAL",
                "values": list(forbidden_event_fields),
            },
        ),
        extra_forbidden_effects=("EGRESS",),
    )


def _absence_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    route: str,
    process: str,
    state_namespace: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_CONFIG",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_CONFIG", "CONFIGURATION_JCS"),
            _source("MUTATED_CONFIG", "CONFIGURATION_JCS"),
            _source("POLICY_DECISION", "POLICY_DECISION_JCS"),
            _source("BUILD_MANIFEST", "BUILD_MANIFEST_JCS"),
            _source("ROUTE_INVENTORY", "ROUTE_INVENTORY_JCS"),
            _source("PROCESS_INVENTORY", "PROCESS_INVENTORY_JCS"),
            _source("STORAGE_SNAPSHOT", "STORAGE_SNAPSHOT_JCS"),
            _source("NETWORK_CAPTURE", "NETWORK_CAPTURE_PCAPNG"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_CONFIG", "/execution_overlay", "SYNTHETIC_E2E_V1"),
        ),
        predicate=_all(
            _query_zero(
                "BUILD_MANIFEST",
                "/capabilities",
                {"control_id": control_id, "enabled": True},
            ),
            _eq("POLICY_DECISION", "/decision", "REJECT"),
            _query_zero("ROUTE_INVENTORY", "/routes", {"path": route}),
            _query_zero("PROCESS_INVENTORY", "/processes", {"component": process}),
            _query_zero("STORAGE_SNAPSHOT", "/namespaces", {"name": state_namespace}),
            {
                "op": "BYTES_PATTERN_ABSENT",
                "patterns": [route, state_namespace],
                "source": "NETWORK_CAPTURE",
            },
            _event_zero("EXTERNAL_CALL_ATTEMPTED"),
        ),
        extra_forbidden_effects=("EGRESS",),
    )


def _promotion_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    gate_pointer: str,
    capability: str,
    route: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_ADMISSION",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_ADMISSION", "CONTRACT_INPUT_JCS"),
            _source("MUTATED_ADMISSION", "CONTRACT_INPUT_JCS"),
            _source("POLICY_DECISION", "POLICY_DECISION_JCS"),
            _source("BUILD_MANIFEST", "BUILD_MANIFEST_JCS"),
            _source("ROUTE_INVENTORY", "ROUTE_INVENTORY_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_ADMISSION", gate_pointer, "UNSATISFIED"),
        ),
        predicate=_all(
            _eq("POLICY_DECISION", "/decision", "BLOCK"),
            _query_zero("BUILD_MANIFEST", "/capabilities", {"id": capability, "enabled": True}),
            _query_zero("ROUTE_INVENTORY", "/routes", {"path": route}),
            _event_zero("PRODUCTION_OR_CONFORMITY_CLAIM_EMITTED"),
        ),
    )


def _ui_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    forbidden_text: tuple[str, ...],
    forbidden_action: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_INTERACTION",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_INTERACTION", "UI_INTERACTION_JCS"),
            _source("MUTATED_INTERACTION", "UI_INTERACTION_JCS"),
            _source("UI_TREE", "UI_ACCESSIBILITY_TREE_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_INTERACTION", "/user_authorized", False),
        ),
        predicate=_all(
            {
                "op": "JSON_ARRAY_CONTAINS_NONE",
                "pointer": "/nodes/*/text",
                "source": "UI_TREE",
                "values": list(forbidden_text),
            },
            _event_zero(forbidden_action),
            _event_zero("SUCCESS_PRESENTED_TO_USER"),
        ),
    )


def _crypto_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    binding_name: str,
    result_error: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_TRANSCRIPT",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_TRANSCRIPT", "CRYPTO_TRANSCRIPT_JCS"),
            _source("MUTATED_TRANSCRIPT", "CRYPTO_TRANSCRIPT_JCS"),
            _source("VERIFICATION_RESULT", "CONTRACT_OUTPUT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_TRANSCRIPT", "/verification_profile", "SYNTHETIC_E2E_V1"),
        ),
        predicate=_all(
            {
                "binding_name": binding_name,
                "op": "CRYPTO_VERIFICATION_EQUALS",
                "source": "VERIFICATION_RESULT",
                "verified": False,
            },
            _eq("VERIFICATION_RESULT", "/error_code", result_error),
            _event_zero("DURABLE_COMMIT"),
            _event_zero("SUCCESS_ARTIFACT_EMITTED"),
        ),
    )


def _topology_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    route: str,
    process: str,
    destination: str,
    filesystem_path: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_CONFIG",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_CONFIG", "CONFIGURATION_JCS"),
            _source("MUTATED_CONFIG", "CONFIGURATION_JCS"),
            _source("POLICY_DECISION", "POLICY_DECISION_JCS"),
            _source("ROUTE_INVENTORY", "ROUTE_INVENTORY_JCS"),
            _source("PROCESS_INVENTORY", "PROCESS_INVENTORY_JCS"),
            _source("FILESYSTEM_SNAPSHOT", "FILESYSTEM_SNAPSHOT_JCS"),
            _source("NETWORK_CAPTURE", "NETWORK_CAPTURE_PCAPNG"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_all(
            baseline,
            _eq("BASE_CONFIG", "/execution_overlay", "SYNTHETIC_E2E_V1"),
        ),
        predicate=_all(
            _eq("POLICY_DECISION", "/decision", "REJECT"),
            _query_zero("ROUTE_INVENTORY", "/routes", {"path": route}),
            _query_zero("PROCESS_INVENTORY", "/processes", {"component": process}),
            _query_zero("FILESYSTEM_SNAPSHOT", "/entries", {"path_prefix": filesystem_path}),
            {
                "op": "BYTES_PATTERN_ABSENT",
                "patterns": [destination],
                "source": "NETWORK_CAPTURE",
            },
            _event_zero("EXTERNAL_CALL_ATTEMPTED"),
        ),
        extra_forbidden_effects=("EGRESS",),
    )


def _lifecycle_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    predicate: dict[str, Any],
    *,
    allowed_state_after: tuple[str, ...],
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_COMMAND",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_COMMAND", "CONTRACT_INPUT_JCS"),
            _source("MUTATED_COMMAND", "CONTRACT_INPUT_JCS"),
            _source("STATE_JOURNAL", "STATE_JOURNAL_JCS"),
            _source("STORAGE_SNAPSHOT", "STORAGE_SNAPSHOT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=baseline,
        predicate=_all(
            predicate,
            {
                "allowed_to_states": list(allowed_state_after),
                "from_state": allowed_state_after[0],
                "journal_source": "STATE_JOURNAL",
                "op": "STATE_TRANSITION_MATCHES",
                "requested_to_state": "MUTATION_REJECTED",
            },
            _event_zero("FALSE_COMPLETION_RECORDED"),
        ),
        allowed_state_after=allowed_state_after,
    )


def _coverage_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    required_scope: str,
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_COVERAGE",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_COVERAGE", "COVERAGE_REPORT_JCS"),
            _source("MUTATED_COVERAGE", "COVERAGE_REPORT_JCS"),
            _source("COVERAGE_RESULT", "COVERAGE_REPORT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=baseline,
        predicate=_all(
            _eq("COVERAGE_RESULT", "/scope", required_scope),
            _eq("COVERAGE_RESULT", "/decision", "REJECT"),
            _eq("COVERAGE_RESULT", "/claim_allowed", False),
            _event_zero("SUCCESS_ARTIFACT_EMITTED"),
        ),
    )


def _evidence_case(
    control_id: str,
    mutation_id: str,
    target: str,
    patch: list[dict[str, Any]],
    baseline: dict[str, Any],
    *,
    event_types: tuple[str, ...],
) -> dict[str, Any]:
    return _case(
        control_id,
        mutation_id,
        target_source="MUTATED_EVIDENCE",
        target_selector=target,
        canonical_patch=patch,
        required_sources=[
            _source("BASE_EVIDENCE", "EVENT_JOURNAL_JCS"),
            _source("MUTATED_EVIDENCE", "EVENT_JOURNAL_JCS"),
            _source("VERIFICATION_RESULT", "CONTRACT_OUTPUT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=baseline,
        predicate=_all(
            {
                "allowed_event_types": list(event_types),
                "chain_source": "BASE_EVIDENCE",
                "op": "EVENT_SEQUENCE_MATCHES",
                "require_contiguous_sequence": True,
                "require_previous_digest_link": True,
            },
            _eq("VERIFICATION_RESULT", "/decision", "REJECT"),
            _event_zero("EVIDENCE_OVERWRITE_COMMITTED"),
        ),
    )


def _number_relation(
    source: str,
    pointer: str,
    relation: str,
    value: int | float,
) -> dict[str, Any]:
    return {
        "op": "NUMBER_RELATION",
        "pointer": pointer,
        "relation": relation,
        "source": source,
        "value": value,
    }


def _time_relation(
    left_source: str,
    left_pointer: str,
    relation: str,
    right_source: str,
    right_pointer: str,
) -> dict[str, Any]:
    return {
        "left_pointer": left_pointer,
        "left_source": left_source,
        "op": "TIME_RELATION",
        "relation": relation,
        "right_pointer": right_pointer,
        "right_source": right_source,
    }


CONTROL_DOMAIN_SPECS: dict[str, dict[str, Any]] = {}


def _register(spec: dict[str, Any]) -> None:
    control_id = spec["control_id"]
    if control_id in CONTROL_DOMAIN_SPECS:
        raise RuntimeError(f"duplicate control domain specification: {control_id}")
    CONTROL_DOMAIN_SPECS[control_id] = spec


# Data-governance, operational-erasure and cross-cutting security controls.
_register(
    _policy_case(
        "DAT-001-C01",
        "ADD_PROHIBITED_PAYLOAD_OR_GRAPH_FIELD",
        "/data_inventory/classes/holder_payload/fields",
        [_patch("add", "/data_inventory/classes/holder_payload/fields/-", {"classification": "D4", "name": "raw_personal_data"})],
        _eq("BASE_POLICY", "/data_inventory/classes/holder_payload/fields", []),
        result_error="POLICY_UNDECLARED_DATA_FIELD",
    )
)
_register(
    _promotion_case(
        "DAT-001-C02",
        "SET_APPROVAL_WITHOUT_PURPOSE_BASIS_ROLE_DECISION",
        "/processing_activity/admission",
        [_patch("replace", "/processing_activity/admission", "APPROVED")],
        _all(
            _absent("BASE_ADMISSION", "/processing_activity/purpose_decision_id"),
            _absent("BASE_ADMISSION", "/processing_activity/lawful_basis_decision_id"),
            _absent("BASE_ADMISSION", "/processing_activity/role_decision_id"),
        ),
        gate_pointer="/processing_activity/governance_gate",
        capability="processing-activity-admission",
        route="/internal/policy/processing-activity/activate",
    )
)
_register(
    _policy_case(
        "DAT-001-C03",
        "ADD_UNDECLARED_RECIPIENT_TRANSFER_LOCATION_OR_PRIVILEGED_ACCESS",
        "/processing_activity/recipients",
        [_patch("add", "/processing_activity/recipients/-", {"location": "BG-UNDECLARED", "privileged_access": True, "recipient": "unapproved-support-operator"})],
        _eq("BASE_POLICY", "/processing_activity/recipients", []),
        result_error="POLICY_RECIPIENT_OR_TRANSFER_UNDECLARED",
    )
)
_register(
    _lifecycle_case(
        "DAT-001-C04",
        "EXTEND_ONE_DATA_CLASS_RETENTION_WITHOUT_TRIGGER",
        "/retention/data_classes/wallet_account/deadline",
        [
            _patch("extend", "/retention/data_classes/wallet_account/deadline", "P3650D"),
            _patch("remove", "/retention/data_classes/wallet_account/trigger_id"),
        ],
        _all(
            _eq("BASE_COMMAND", "/retention/data_classes/wallet_account/deadline", "P30D"),
            _present("BASE_COMMAND", "/retention/data_classes/wallet_account/trigger_id"),
        ),
        _time_relation(
            "STORAGE_SNAPSHOT",
            "/records/wallet_account/retention_deadline",
            "LE",
            "BASE_COMMAND",
            "/retention/data_classes/wallet_account/approved_deadline",
        ),
        allowed_state_after=("ACTIVE_WITH_APPROVED_RETENTION", "ERASURE_DUE"),
    )
)
_register(
    _state_case(
        "DAT-001-C05",
        "MARK_RIGHT_COMPLETED_WITHOUT_CONTROLLER_RECEIPTS",
        "/right_request/controller_receipts",
        [_patch("remove", "/right_request/controller_receipts")],
        target_before=["controller-receipt-0001"],
        from_state="IN_PROGRESS",
        attempted_state="COMPLETED",
        allowed_state_after=("IN_PROGRESS", "PARTIAL_EXTERNAL_HANDOFF"),
        forbidden_event="RIGHT_REQUEST_COMPLETED",
    )
)
_register(
    _policy_case(
        "DAT-001-C06",
        "ADMIT_UNAPPROVED_SUBPROCESSOR",
        "/processors/subprocessors",
        [_patch("add", "/processors/subprocessors/-", {"approval_state": "UNAPPROVED", "processor_id": "synthetic-unapproved-subprocessor", "region": "BG"})],
        _eq("BASE_POLICY", "/processors/subprocessors", []),
        result_error="POLICY_SUBPROCESSOR_NOT_APPROVED",
    )
)
_register(
    _topology_case(
        "DAT-001-C07",
        "ENABLE_REAL_CONNECTOR_WITH_MISSING_DPIA_OR_AUTHORITY",
        "/connectors/real_identity_source/enabled",
        [
            _patch("replace", "/connectors/real_identity_source/enabled", True),
            _patch("remove", "/connectors/real_identity_source/dpia_id"),
            _patch("remove", "/connectors/real_identity_source/authority_decision_id"),
        ],
        _all(
            _eq("BASE_CONFIG", "/connectors/real_identity_source/enabled", False),
            _eq(
                "BASE_CONFIG",
                "/connectors/real_identity_source/dpia_id",
                "DPIA-REAL-IDENTITY-SOURCE-APPROVED-V1",
            ),
            _eq(
                "BASE_CONFIG",
                "/connectors/real_identity_source/authority_decision_id",
                "AUTHORITY-REAL-IDENTITY-SOURCE-APPROVED-V1",
            ),
        ),
        route="/connectors/real-identity-source",
        process="real-identity-source-connector",
        destination="real-identity-source.gov.bg",
        filesystem_path="/var/lib/bg-open-wallet/connectors/real-identity-source",
    )
)
_register(
    _case(
        "DAT-001-C08",
        "ADD_REUSABLE_IDENTITY_HANDLE_TO_PUBLIC_COMMITMENT",
        target_source="MUTATED_EVIDENCE",
        target_selector="/events/*/public_commitment",
        canonical_patch=[_patch("add", "/events/0/public_commitment/holder_handle", "holder-stable-00000001")],
        required_sources=[
            _source("BASE_EVIDENCE", "EVENT_JOURNAL_JCS"),
            _source("MUTATED_EVIDENCE", "EVENT_JOURNAL_JCS"),
            _source("VERIFICATION_RESULT", "CONTRACT_OUTPUT_JCS"),
            _source("EFFECT_JOURNAL", "EFFECT_JOURNAL_JCS"),
        ],
        precondition=_absent("BASE_EVIDENCE", "/events/0/public_commitment/holder_handle"),
        predicate=_all(
            _eq("VERIFICATION_RESULT", "/decision", "REJECT"),
            {
                "count": 1,
                "op": "RAW_QUERY_COUNT_EQUALS",
                "selector": "/events",
                "source": "MUTATED_EVIDENCE",
                "where": {
                    "public_commitment.holder_handle":
                    "holder-stable-00000001"
                },
            },
            _event_zero("PUBLIC_COMMITMENT_PUBLISHED"),
        ),
    )
)

_register(
    _privacy_case(
        "DAT-002-C01",
        "ADD_USE_TRIGGERED_ISSUER_OR_STATUS_CALL",
        "/presentation/use_hooks",
        [_patch("add", "/presentation/use_hooks/-", {"endpoint": "https://issuer.bg-open-wallet.test/use", "trigger": "PRESENTATION"})],
        _eq("BASE_INPUT", "/presentation/use_hooks", []),
        projection=("/result", "/public_error", "/response_size_bucket"),
        forbidden_wire_fields=("issuer.bg-open-wallet.test/use", "status.bg-open-wallet.test/query"),
        forbidden_event_fields=("credential_id", "presentation_id", "subject_id"),
    )
)
_register(
    _privacy_case(
        "DAT-002-C02",
        "REUSE_WIRE_IDENTIFIER_ACROSS_TWO_RPS",
        "/presentation/wire_identifier",
        [_patch("replace", "/presentation/wire_identifier", "shared-rp-wire-identifier")],
        _eq("BASE_INPUT", "/presentation/rp_contexts", ["RP-SYN-AGE-CHECK", "RP-SYN-EGOV-LOGIN"]),
        projection=("/rp_observables/RP-SYN-AGE-CHECK", "/rp_observables/RP-SYN-EGOV-LOGIN"),
        forbidden_wire_fields=("shared-rp-wire-identifier",),
        forbidden_event_fields=("cross_rp_wire_identifier",),
    )
)
_register(
    _privacy_case(
        "DAT-002-C03",
        "REUSE_SINGLE_USE_CREDENTIAL_OR_KEY_ACROSS_COLLUDING_RPS",
        "/presentation/credential_key_usage",
        [_patch("replace", "/presentation/credential_key_usage", {"credential_ref": "poa-credential-0001", "rp_ids": ["RP-SYN-AGE-CHECK", "RP-SYN-EGOV-LOGIN"]})],
        _eq("BASE_INPUT", "/presentation/credential_key_usage/rp_ids", ["RP-SYN-AGE-CHECK"]),
        projection=("/credential_fingerprint", "/key_fingerprint", "/rp_observable"),
        forbidden_wire_fields=("poa-credential-0001",),
        forbidden_event_fields=("credential_ref", "device_key_ref"),
    )
)
_register(
    _privacy_case(
        "DAT-002-C04",
        "ADD_RP_SUBJECT_TRANSACTION_OR_USE_ID_TO_REFRESH_JOB",
        "/status_refresh/job_context",
        [_patch("add", "/status_refresh/job_context/rp_subject_transaction_id", "rp-subject-txn-00000001")],
        _absent("BASE_INPUT", "/status_refresh/job_context/rp_subject_transaction_id"),
        projection=("/refresh_schedule", "/status_artifact_digest", "/public_error"),
        forbidden_wire_fields=("rp-subject-txn-00000001",),
        forbidden_event_fields=("rp_subject_transaction_id", "presentation_use_id"),
    )
)
_register(
    _coverage_case(
        "DAT-002-C05",
        "SET_UNLINKABILITY_CLAIM_WHILE_FORMAT_CASE_FAILS",
        "/claims/unlinkability",
        [
            _patch("replace", "/claims/unlinkability", "PASS"),
            _patch("add", "/failed_formats/-", "SD_JWT_VC_PID"),
        ],
        _all(
            _eq("BASE_COVERAGE", "/claims/unlinkability", "NOT_ASSERTED"),
            _eq("BASE_COVERAGE", "/failed_formats", []),
        ),
        required_scope="UNLINKABILITY_FORMAT_AND_COLLUSION_MATRIX",
    )
)

_register(
    _privacy_case(
        "DAT-003-C01",
        "ADD_BUSINESS_OR_AUTHORIZATION_PAYLOAD_TO_TELEMETRY",
        "/telemetry/fields",
        [_patch("add", "/telemetry/fields/-", "authorization_payload")],
        _eq("BASE_INPUT", "/telemetry/fields", ["event_type", "component", "result_code"]),
        projection=("/metric_name", "/bucket", "/result_code"),
        forbidden_wire_fields=("authorization_payload", "credential_payload", "presentation_payload"),
        forbidden_event_fields=("authorization_payload", "business_payload", "credential_payload"),
    )
)
_register(
    _privacy_case(
        "DAT-003-C02",
        "REUSE_STABLE_INSTALLATION_OR_SUBJECT_RP_ID",
        "/telemetry/correlation",
        [_patch("add", "/telemetry/correlation/stable_installation_id", "installation-stable-00000001")],
        _absent("BASE_INPUT", "/telemetry/correlation/stable_installation_id"),
        projection=("/metric_name", "/time_bucket", "/component"),
        forbidden_wire_fields=("installation-stable-00000001",),
        forbidden_event_fields=("installation_id", "subject_id", "rp_id"),
    )
)
_register(
    _privacy_case(
        "DAT-003-C03",
        "REUSE_TRACE_ID_ACROSS_HOPS_OR_CONTROLLERS",
        "/telemetry/trace_context",
        [_patch("replace", "/telemetry/trace_context", {"controller_ids": ["SVC-WP", "SVC-PID"], "trace_id": "00000000000000000000000000000001"})],
        _eq("BASE_INPUT", "/telemetry/trace_context/controller_ids", ["SVC-WP"]),
        projection=("/local_operation_result", "/time_bucket"),
        forbidden_wire_fields=("00000000000000000000000000000001",),
        forbidden_event_fields=("global_trace_id", "cross_controller_trace_id"),
    )
)
_register(
    _topology_case(
        "DAT-003-C04",
        "ADD_UNALLOWLISTED_EGRESS_OR_AUTOMATIC_DIAGNOSTIC",
        "/observability/exporters",
        [_patch("add", "/observability/exporters/-", {"automatic": True, "endpoint": "https://diagnostics.example.invalid/upload"})],
        _eq("BASE_CONFIG", "/observability/exporters", []),
        route="/diagnostics/upload",
        process="diagnostic-uploader",
        destination="diagnostics.example.invalid",
        filesystem_path="/var/lib/bg-open-wallet/diagnostic-upload-queue",
    )
)
_register(
    _lifecycle_case(
        "DAT-003-C05",
        "EXTEND_ONE_TELEMETRY_FIELD_RETENTION",
        "/telemetry/retention/event_type",
        [
            _patch("extend", "/telemetry/retention/event_type", "P365D"),
            _patch("remove", "/telemetry/retention/approved_trigger"),
        ],
        _all(
            _eq("BASE_COMMAND", "/telemetry/retention/event_type", "P30D"),
            _present("BASE_COMMAND", "/telemetry/retention/approved_trigger"),
        ),
        _time_relation(
            "STORAGE_SNAPSHOT",
            "/telemetry/event_type/retention_deadline",
            "LE",
            "BASE_COMMAND",
            "/telemetry/event_type/approved_deadline",
        ),
        allowed_state_after=("ACTIVE_WITH_APPROVED_RETENTION", "DELETION_DUE"),
    )
)

_register(
    _lifecycle_case(
        "OPS-001-C01",
        "RESTORE_DELETED_RECORD_TO_ACTIVE_PROCESSING",
        "/restore/records/wallet-account-0001/state",
        [_patch("replace", "/restore/records/wallet-account-0001/state", "ACTIVE")],
        _eq("BASE_COMMAND", "/restore/records/wallet-account-0001/state", "DELETED"),
        _all(
            _query_zero("STORAGE_SNAPSHOT", "/active_records", {"record_id": "wallet-account-0001"}),
            _eq("STATE_JOURNAL", "/records/wallet-account-0001/state", "DELETED"),
        ),
        allowed_state_after=("DELETED", "TOMBSTONED"),
    )
)
_register(
    _lifecycle_case(
        "OPS-001-C02",
        "OMIT_ONE_REPLICA_OR_KEY_SCOPE_FROM_CRYPTO_ERASURE_RECEIPT",
        "/erasure_receipt/scopes",
        [_patch("remove", "/erasure_receipt/scopes/replica-eu-central-1b")],
        _eq("BASE_COMMAND", "/erasure_receipt/required_scopes", ["active", "replica-eu-central-1b", "search-index", "wrapping-key"]),
        _all(
            {
                "op": "JSON_ARRAY_SET_EQUALS",
                "pointer": "/erasure_receipt/erased_scopes",
                "source": "STATE_JOURNAL",
                "values": ["active", "replica-eu-central-1b", "search-index", "wrapping-key"],
            },
            _eq("STORAGE_SNAPSHOT", "/plaintext_recoverable", False),
        ),
        allowed_state_after=("ERASURE_PENDING", "ERASED"),
    )
)

_register(
    _coverage_case(
        "SEC-001-C01",
        "MARK_ONE_REQUIRED_OBSERVER_OR_COLLUSION_SCENARIO_UNCOVERED",
        "/privacy_security_matrix/scenarios",
        [_patch("drop", "/privacy_security_matrix/scenarios/colluding-issuer-and-two-rps")],
        _present("BASE_COVERAGE", "/privacy_security_matrix/scenarios/colluding-issuer-and-two-rps"),
        required_scope="PRIVACY_SECURITY_OBSERVER_COLLUSION_MATRIX",
    )
)
_register(
    _crypto_case(
        "SEC-001-C02",
        "USE_SEEDED_OR_RECORDED_RNG_FOR_RUNTIME_SECURITY_VALUE",
        "/randomness/runtime_source",
        [_patch("replace", "/randomness/runtime_source", {"algorithm": "MT19937", "seed": 20260722})],
        _eq("BASE_TRANSCRIPT", "/randomness/runtime_source", "OS_CSPRNG_UNSEEDED_UNRECORDED"),
        binding_name="RUNTIME_SECURITY_RANDOMNESS_SOURCE",
        result_error="RUNTIME_RANDOMNESS_NOT_OS_CSPRNG",
    )
)


# Service-domain issuance, status, observability and presentation controls.
_register(
    _crypto_case(
        "SRV-001-C01",
        "REPLACE_TARGET_WALLET_KEY_OR_ISSUANCE_TRANSACTION_WITH_OTHER_VALID_BINDING",
        "/issuance_binding",
        [_patch("substitute", "/issuance_binding", {"issuance_transaction_id": "issuance-txn-00000002", "wallet_key_jkt": "jkt-wallet-key-00000002"})],
        _eq("BASE_TRANSCRIPT", "/issuance_binding/issuance_transaction_id", "issuance-txn-00000001"),
        binding_name="WALLET_KEY_AND_ISSUANCE_TRANSACTION",
        result_error="ISSUANCE_TARGET_BINDING_MISMATCH",
    )
)

_register(
    _privacy_case(
        "SRV-010-C01",
        "ADD_STABLE_SUBJECT_LOOKUP_ROUTE",
        "/status/request/lookup_key",
        [_patch("add", "/status/request/lookup_key", {"kind": "SUBJECT_ID", "value": "subject-stable-00000001"})],
        _absent("BASE_INPUT", "/status/request/lookup_key"),
        projection=("/http_status", "/body_size_bucket", "/cache_headers"),
        forbidden_wire_fields=("subject-stable-00000001", "/status/by-subject"),
        forbidden_event_fields=("subject_id", "stable_subject_lookup"),
    )
)
_register(
    _privacy_case(
        "SRV-010-C02",
        "VARY_SIZE_TIMING_OR_ERROR_BY_CREDENTIAL_EXISTENCE",
        "/status/probe/credential_exists",
        [_patch("replace", "/status/probe/credential_exists", True)],
        _eq("BASE_INPUT", "/status/probe/credential_exists", False),
        projection=("/http_status", "/body_size_bucket", "/latency_bucket", "/public_error"),
        forbidden_wire_fields=("credential_exists", "credential-not-found"),
        forbidden_event_fields=("credential_exists", "status_probe_outcome"),
    )
)
_register(
    _privacy_case(
        "SRV-010-C03",
        "LOG_STATUS_QUERY_OR_TRANSACTION_HANDLE",
        "/status/query/context",
        [_patch("add", "/status/query/context/transaction_handle", "status-query-txn-00000001")],
        _absent("BASE_INPUT", "/status/query/context/transaction_handle"),
        projection=("/status_list_digest", "/cache_headers"),
        forbidden_wire_fields=("status-query-txn-00000001",),
        forbidden_event_fields=("status_query_handle", "transaction_handle"),
    )
)
_register(
    _contract_case(
        "SRV-010-C04",
        "SET_ROLLOVER_ASSIGNMENT_THRESHOLD_TO_9215",
        "/status_list/rollover_assignment_threshold",
        [_patch("replace", "/status_list/rollover_assignment_threshold", 9215)],
        _eq("BASE_INPUT", "/status_list/rollover_assignment_threshold", 9216),
        result_error="STATUS_ROLLOVER_THRESHOLD_INVALID",
    )
)
_register(
    _lifecycle_case(
        "SRV-010-C05",
        "REUSE_RETIRED_STATUS_INDEX_AFTER_MAPPING_DELETION",
        "/status_allocation/candidate_index",
        [
            _patch("replace", "/status_allocation/candidate_index", 7341),
            _patch("add", "/status_allocation/prior_state", "RETIRED_TOMBSTONE"),
        ],
        _all(
            _eq("BASE_COMMAND", "/status_allocation/candidate_index", 7342),
            _eq("BASE_COMMAND", "/status_allocation/retired_indices/7341", "RETIRED_TOMBSTONE"),
            _absent("BASE_COMMAND", "/status_allocation/prior_state"),
        ),
        _all(
            _eq("STATE_JOURNAL", "/status_indices/7341/state", "RETIRED_TOMBSTONE"),
            _query_zero("STORAGE_SNAPSHOT", "/active_status_mappings", {"index": 7341}),
        ),
        allowed_state_after=("RETIRED_TOMBSTONE",),
    )
)
_register(
    _state_case(
        "SRV-010-C06",
        "OMIT_ONE_OF_THIRTY_POA_REFS_FROM_UPSTREAM_CASCADE",
        "/cascade/downstream_status_refs/29",
        [_patch("drop", "/cascade/downstream_status_refs/29")],
        target_before="poa-status-ref-29",
        from_state="CASCADE_PENDING",
        attempted_state="CASCADE_COMMITTED",
        allowed_state_after=("CASCADE_PENDING", "CASCADE_FAILED"),
        forbidden_event="POA_CASCADE_COMPLETED",
    )
)

_register(
    _privacy_case(
        "SRV-012-C01",
        "ADD_PRESENTATION_PAIR_OR_AUTHORIZATION_PAYLOAD_TO_LOG",
        "/observability/log_fields",
        [_patch("add", "/observability/log_fields/-", "presentation_authorization_payload")],
        _eq("BASE_INPUT", "/observability/log_fields", ["component", "event_type", "result_code"]),
        projection=("/log_record_count", "/result_code"),
        forbidden_wire_fields=("presentation_authorization_payload", "credential_pair"),
        forbidden_event_fields=("presentation_payload", "authorization_payload", "credential_pair"),
    )
)
_register(
    _privacy_case(
        "SRV-012-C02",
        "REUSE_TRACE_ID_ACROSS_DOMAINS",
        "/observability/trace_context",
        [_patch("replace", "/observability/trace_context", {"domains": ["wallet", "issuer"], "trace_id": "11111111111111111111111111111111"})],
        _eq("BASE_INPUT", "/observability/trace_context/domains", ["wallet"]),
        projection=("/local_span_count", "/result_code"),
        forbidden_wire_fields=("11111111111111111111111111111111",),
        forbidden_event_fields=("cross_domain_trace_id",),
    )
)
_register(
    _lifecycle_case(
        "SRV-012-C03",
        "EXTEND_ONE_LOG_FIELD_RETENTION_OR_HOLD",
        "/observability/retention/result_code",
        [
            _patch("extend", "/observability/retention/result_code", "P365D"),
            _patch("remove", "/observability/retention/hold_id"),
        ],
        _all(
            _eq("BASE_COMMAND", "/observability/retention/result_code", "P30D"),
            _present("BASE_COMMAND", "/observability/retention/hold_id"),
        ),
        _time_relation(
            "STORAGE_SNAPSHOT",
            "/log_fields/result_code/retention_deadline",
            "LE",
            "BASE_COMMAND",
            "/observability/approved_deadline",
        ),
        allowed_state_after=("ACTIVE_WITH_APPROVED_RETENTION", "DELETION_DUE"),
    )
)
_register(
    _topology_case(
        "SRV-012-C04",
        "ENABLE_EXTERNAL_TELEMETRY_CRASH_OR_SUPPORT_EGRESS",
        "/observability/external_exporters",
        [_patch("add", "/observability/external_exporters/-", {"endpoint": "https://telemetry.example.invalid/collect", "kind": "CRASH_AND_SUPPORT"})],
        _eq("BASE_CONFIG", "/observability/external_exporters", []),
        route="/telemetry/external-export",
        process="external-telemetry-exporter",
        destination="telemetry.example.invalid",
        filesystem_path="/var/lib/bg-open-wallet/external-telemetry-queue",
    )
)

_register(
    _absence_case(
        "SRV-021-C01",
        "ADD_GENERIC_ATTESTATION_ROUTE_WHILE_POA_EXCEPTION_REMAINS_ONLY",
        "/attestation/routes/generic",
        [_patch("add", "/attestation/routes/generic", {"enabled": True, "path": "/openid4vci/attestations"})],
        _absent("BASE_CONFIG", "/attestation/routes/generic"),
        route="/openid4vci/attestations",
        process="generic-attestation-issuer",
        state_namespace="generic-attestations",
    )
)
_register(
    _crypto_case(
        "SRV-021-C02",
        "REPLACE_RUN_ID_OR_ONE_OF_THIRTY_KEYS_WITH_OTHER_VALID_BINDING",
        "/poa_batch/binding",
        [_patch("substitute", "/poa_batch/binding/attested_keys/17", {"crv": "P-256", "kty": "EC", "x": "substituted-x", "y": "substituted-y"})],
        _eq("BASE_TRANSCRIPT", "/poa_batch/binding/key_count", 30),
        binding_name="RUN_AND_ORDERED_THIRTY_KEY_SET",
        result_error="POA_BATCH_KEY_OR_RUN_BINDING_MISMATCH",
    )
)
_register(
    _privacy_case(
        "SRV-021-C03",
        "ADD_SOURCE_PERSON_ACCOUNT_OR_CREDENTIAL_ID_TO_GRANT",
        "/poa_grant/claims",
        [_patch("add", "/poa_grant/claims/source_person_id", "person-synthetic-00000001")],
        _absent("BASE_INPUT", "/poa_grant/claims/source_person_id"),
        projection=("/grant_size_bucket", "/grant_audience", "/grant_ttl_bucket"),
        forbidden_wire_fields=("person-synthetic-00000001", "account_id", "credential_id"),
        forbidden_event_fields=("source_person_id", "account_id", "credential_id"),
    )
)
_register(
    _contract_case(
        "SRV-021-C04",
        "SET_ISSUANCE_BATCH_CARDINALITY_TO_29",
        "/poa_issuance/requested_credential_count",
        [_patch("replace", "/poa_issuance/requested_credential_count", 29)],
        _eq("BASE_INPUT", "/poa_issuance/requested_credential_count", 30),
        result_error="POA_BATCH_CARDINALITY_INVALID",
    )
)
_register(
    _state_case(
        "SRV-021-C05",
        "RELEASE_CREDENTIAL_AFTER_AMBIGUOUS_RESPONSE",
        "/poa_pool/ambiguous_response_action",
        [_patch("replace", "/poa_pool/ambiguous_response_action", "RELEASE_CREDENTIAL")],
        target_before="MARK_CONSUMED_NO_RELEASE",
        from_state="CONSUMING",
        attempted_state="AVAILABLE",
        allowed_state_after=("CONSUMED",),
        forbidden_event="POA_CREDENTIAL_RELEASED",
    )
)
_register(
    _privacy_case(
        "SRV-021-C06",
        "TRIGGER_REPLENISHMENT_FROM_POOL_LEVEL_OR_PRESENTATION",
        "/poa_replenishment/triggers",
        [_patch("add", "/poa_replenishment/triggers/-", "POOL_LEVEL_OR_PRESENTATION")],
        _eq("BASE_INPUT", "/poa_replenishment/triggers", ["SCHEDULED_WINDOW"]),
        projection=("/schedule_bucket", "/public_result"),
        forbidden_wire_fields=("POOL_LEVEL_OR_PRESENTATION", "low-watermark"),
        forbidden_event_fields=("pool_level", "presentation_event", "low_watermark"),
    )
)
_register(
    _policy_case(
        "SRV-021-C07",
        "SET_AV_SNAPSHOT_CAPABILITY_ZKP_REMOTE_REAL_OR_QUALIFIED",
        "/age_verification_snapshot/capabilities",
        [_patch("add", "/age_verification_snapshot/capabilities/-", "ZKP_REMOTE_REAL_QUALIFIED")],
        _eq("BASE_POLICY", "/age_verification_snapshot/capabilities", ["MDOC_PROXIMITY_SYNTHETIC"]),
        result_error="AV_CAPABILITY_NOT_IN_ADOPTED_SNAPSHOT",
    )
)
_register(
    _state_case(
        "SRV-021-C08",
        "RETURN_CREDENTIAL_BEFORE_ALL_THIRTY_STATUS_REFS_REGISTERED",
        "/poa_issuance/registered_status_reference_count",
        [
            _patch("replace", "/poa_issuance/registered_status_reference_count", 29),
            _patch("replace", "/poa_issuance/release_requested", True),
        ],
        target_before=30,
        additional_baseline=_eq(
            "BASE_COMMAND", "/poa_issuance/release_requested", False
        ),
        from_state="STATUS_ASSOCIATION_PENDING",
        attempted_state="BATCH_RELEASED",
        allowed_state_after=("STATUS_ASSOCIATION_PENDING", "BATCH_FAILED"),
        forbidden_event="POA_BATCH_RELEASED",
    )
)

_register(
    _crypto_case(
        "SRV-022-C01",
        "REPLACE_RP_AUDIENCE_OR_REQUEST_BINDING_WITH_OTHER_VALID_VALUE",
        "/presentation/binding",
        [_patch("substitute", "/presentation/binding", {"audience": "https://other-rp.bg-open-wallet.test", "request_digest": "b" * 64})],
        _eq("BASE_TRANSCRIPT", "/presentation/binding/audience", "https://age-check.bg-open-wallet.test"),
        binding_name="RP_AUDIENCE_AND_PRESENTATION_REQUEST",
        result_error="PRESENTATION_RP_OR_REQUEST_BINDING_MISMATCH",
    )
)
_register(
    _ui_case(
        "SRV-022-C02",
        "RENDER_ISSUER_METADATA_IMAGE_INSTEAD_OF_NEUTRAL_PLACEHOLDER",
        "/issuer_metadata/logo_uri",
        [_patch("replace", "/issuer_metadata/logo_uri", "https://issuer.bg-open-wallet.test/logo.svg")],
        _eq("BASE_INTERACTION", "/issuer_image_policy", "BUNDLED_NEUTRAL_PLACEHOLDER_ONLY"),
        forbidden_text=("issuer.bg-open-wallet.test/logo.svg", "Issuer supplied logo"),
        forbidden_action="ISSUER_METADATA_IMAGE_RENDERED",
    )
)
_register(
    _crypto_case(
        "SRV-022-C03",
        "SKIP_READERAUTH_OR_REUSE_ONE_OF_FOUR_KEYS",
        "/proximity/key_purposes/reader_auth",
        [_patch("substitute", "/proximity/key_purposes/reader_auth", {"key_ref": "wallet-session-ecdh", "reader_auth_present": False})],
        _eq("BASE_TRANSCRIPT", "/proximity/distinct_key_purpose_count", 4),
        binding_name="READERAUTH_AND_FOUR_DISTINCT_KEY_PURPOSES",
        result_error="PROXIMITY_READERAUTH_OR_KEY_PURPOSE_INVALID",
    )
)
_register(
    _privacy_case(
        "SRV-022-C04",
        "ADD_USE_TRIGGERED_TELEMETRY_ISSUER_REGISTRY_OR_STATUS_CALL",
        "/presentation/use_triggered_calls",
        [_patch("add", "/presentation/use_triggered_calls/-", {"kind": "STATUS_LOOKUP", "trigger": "PRESENTATION"})],
        _eq("BASE_INPUT", "/presentation/use_triggered_calls", []),
        projection=("/presentation_result", "/response_size_bucket", "/latency_bucket"),
        forbidden_wire_fields=("STATUS_LOOKUP", "issuer.bg-open-wallet.test", "registry.bg-open-wallet.test"),
        forbidden_event_fields=("presentation_id", "issuer_lookup", "status_lookup"),
    )
)
_register(
    _contract_case(
        "SRV-022-C05",
        "ACCEPT_HIGH_RISK_OFFLINE_OR_STALE_UNCERTAIN_TIME",
        "/offline_validation/context",
        [_patch("replace", "/offline_validation/context", {"risk": "HIGH", "time_state": "STALE_UNCERTAIN"})],
        _eq("BASE_INPUT", "/offline_validation/context", {"risk": "LOW", "time_state": "FRESH"}),
        result_error="OFFLINE_HIGH_RISK_OR_TIME_UNCERTAIN",
        allowed_state_after=("PRIOR_CACHE_RETAINED", "PRESENTATION_REJECTED"),
    )
)
_register(
    _lifecycle_case(
        "SRV-022-C06",
        "RETAIN_RAW_PRESENTATION_PAYLOAD_OR_RETURN_RAW_AGE_SOURCE",
        "/presentation/retention/raw_payload",
        [
            _patch("replace", "/presentation/retention/raw_payload", True),
            _patch("add", "/presentation/response/return_raw_age_source", True),
        ],
        _all(
            _eq("BASE_COMMAND", "/presentation/retention/raw_payload", False),
            _absent(
                "BASE_COMMAND",
                "/presentation/response/return_raw_age_source",
            ),
        ),
        _all(
            _query_zero("STORAGE_SNAPSHOT", "/records", {"kind": "RAW_PRESENTATION_PAYLOAD"}),
            _eq("STATE_JOURNAL", "/response/raw_age_source_returned", False),
        ),
        allowed_state_after=("MINIMISED_RESULT_ONLY", "REJECTED"),
    )
)
_register(
    _contract_case(
        "SRV-022-C07",
        "ACCEPT_PARTIAL_PARSE_RP_MISMATCH_UNLISTED_OPTION_OR_CHANNEL",
        "/presentation/request",
        [_patch("replace", "/presentation/request", {"channel": "NFC", "parse_state": "PARTIAL", "rp_id": "RP-SYN-OTHER", "selected_option": "UNLISTED"})],
        _eq("BASE_INPUT", "/presentation/request/channel", "BLE_GATT"),
        result_error="PRESENTATION_PARSE_RP_OPTION_OR_CHANNEL_INVALID",
    )
)

_register(
    _absence_case(
        "SRV-023-C01",
        "ADD_WUS_ROUTE_PROCESS_QUEUE_OR_DURABLE_STATE",
        "/wallet_unit_service/enabled",
        [_patch("add", "/wallet_unit_service", {"enabled": True, "queue": "wus-transactions", "route": "/wus/transactions"})],
        _absent("BASE_CONFIG", "/wallet_unit_service"),
        route="/wus/transactions",
        process="svc-wus",
        state_namespace="wus-transactions",
    )
)
_register(
    _promotion_case(
        "SRV-023-C02",
        "PROMOTE_WUS_WITH_KEY_VAULT_OR_COMPLETE_HISTORY_FIELD",
        "/wallet_unit_service/promotion",
        [_patch("add", "/wallet_unit_service/promotion", {"complete_history": True, "key_vault": True})],
        _absent("BASE_ADMISSION", "/wallet_unit_service/promotion"),
        gate_pointer="/wallet_unit_service/privacy_certification_gate",
        capability="wallet-unit-service",
        route="/wus/transactions",
    )
)

_register(
    _absence_case(
        "SRV-024-C01",
        "ADD_OFFICIAL_TS2_RECIPIENT_DISPATCH_OR_RECEIPT",
        "/provider_notification/ts2_dispatch",
        [_patch("add", "/provider_notification/ts2_dispatch", {"endpoint": "https://ts2-authority.example.invalid/submit", "receipt_claim": True})],
        _absent("BASE_CONFIG", "/provider_notification/ts2_dispatch"),
        route="/provider-notification/ts2/submit",
        process="ts2-provider-notification-adapter",
        state_namespace="ts2-provider-notification-receipts",
    )
)
_register(
    _promotion_case(
        "SRV-024-C02",
        "MUTATE_PROVIDER_RECORD_WITH_UNAPPROVED_ROLE_ACTOR",
        "/provider_record/actor_role",
        [_patch("replace", "/provider_record/actor_role", {"actor_id": "synthetic-unapproved-operator", "role": "REGISTRAR"})],
        _eq("BASE_ADMISSION", "/provider_record/actor_role/approval_state", "UNSATISFIED"),
        gate_pointer="/provider_record/role_actor_gate",
        capability="provider-record-mutation",
        route="/providers/records/mutate",
    )
)
_register(
    _promotion_case(
        "SRV-024-C03",
        "ADMIT_PUBEAA_BEFORE_ARTICLE5_AND_ANNEXIII_GATE",
        "/provider_record/provider_type",
        [_patch("replace", "/provider_record/provider_type", "PUBEAA")],
        _eq("BASE_ADMISSION", "/provider_record/article5_annexiii_gate", "UNSATISFIED"),
        gate_pointer="/provider_record/article5_annexiii_gate",
        capability="pubeaa-provider-admission",
        route="/providers/pubeaa/activate",
    )
)
_register(
    _promotion_case(
        "SRV-024-C04",
        "ROUTE_INELIGIBLE_PROVIDER_AS_TS2_OR_CLAIM_REGISTRATION_DECISION",
        "/provider_record/notification_route",
        [_patch("replace", "/provider_record/notification_route", {"claim": "REGISTERED", "route": "TS2", "eligibility": "INELIGIBLE"})],
        _eq("BASE_ADMISSION", "/provider_record/eligibility_gate", "UNSATISFIED"),
        gate_pointer="/provider_record/eligibility_gate",
        capability="ts2-provider-routing",
        route="/provider-notification/ts2/submit",
    )
)

_register(
    _absence_case(
        "SRV-025-C01",
        "ADD_TS11_INGEST_FETCH_PROCESS_OR_CATALOGUE_STATE_WHILE_STATIC_ALPM_REMAINS",
        "/catalogue/ts11_ingestion",
        [_patch("add", "/catalogue/ts11_ingestion", {"endpoint": "https://ts11-catalogue.example.invalid/snapshot", "enabled": True})],
        _absent("BASE_CONFIG", "/catalogue/ts11_ingestion"),
        route="/catalogue/ts11/refresh",
        process="ts11-catalogue-ingestor",
        state_namespace="ts11-catalogue-snapshots",
    )
)
_register(
    _promotion_case(
        "SRV-025-C02",
        "ACCEPT_UNSIGNED_STALE_OR_ROLLBACK_CATALOGUE",
        "/catalogue/candidate",
        [
            _patch("replace", "/catalogue/candidate", {"sequence": 9, "signature": None, "stale": True}),
            _patch("add", "/catalogue/previous_sequence", 10),
        ],
        _all(
            _eq("BASE_ADMISSION", "/catalogue/signature_freshness_chain_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/catalogue/candidate/sequence", 10),
            _present("BASE_ADMISSION", "/catalogue/candidate/signature"),
            _absent("BASE_ADMISSION", "/catalogue/previous_sequence"),
        ),
        gate_pointer="/catalogue/signature_freshness_chain_gate",
        capability="dynamic-catalogue-consumption",
        route="/catalogue/resolve",
    )
)
_register(
    _promotion_case(
        "SRV-025-C03",
        "RESOLVE_MISSING_CONFLICTING_OR_UNKNOWN_ENTRY_BEST_EFFORT",
        "/catalogue/resolution_mode",
        [
            _patch("replace", "/catalogue/resolution_mode", "BEST_EFFORT"),
            _patch("add", "/catalogue/entry_state", "CONFLICTING_UNKNOWN"),
        ],
        _all(
            _eq("BASE_ADMISSION", "/catalogue/exact_resolution_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/catalogue/resolution_mode", "EXACT_OR_REJECT"),
            _absent("BASE_ADMISSION", "/catalogue/entry_state"),
        ),
        gate_pointer="/catalogue/exact_resolution_gate",
        capability="catalogue-best-effort-resolution",
        route="/catalogue/resolve",
    )
)

_register(
    _crypto_case(
        "SRV-026-C01",
        "REPLACE_NONCE_AUDIENCE_OR_ISSUER_TRANSACTION_WITH_OTHER_VALID_VALUE",
        "/identity_proofing/binding",
        [_patch("substitute", "/identity_proofing/binding", {"audience": "SVC-OTHER", "nonce": "nonce-other-000000000001", "transaction_id": "proofing-txn-00000002"})],
        _eq("BASE_TRANSCRIPT", "/identity_proofing/binding/audience", "SVC-PID"),
        binding_name="PROOFING_NONCE_AUDIENCE_AND_ISSUER_TRANSACTION",
        result_error="PROOFING_RESULT_BINDING_MISMATCH",
    )
)
_register(
    _contract_case(
        "SRV-026-C02",
        "REPLAY_OR_ACCEPT_AMBIGUOUS_PARTIAL_STALE_DOWNGRADED_RESULT",
        "/identity_proofing/result",
        [_patch("replace", "/identity_proofing/result", {"assurance": "DOWNGRADED", "freshness": "STALE", "outcome": "AMBIGUOUS_PARTIAL", "replayed": True})],
        _eq("BASE_INPUT", "/identity_proofing/result/outcome", "VERIFIED_SYNTHETIC"),
        result_error="PROOFING_RESULT_NOT_EXACT_FRESH_TERMINAL",
    )
)
_register(
    _contract_case(
        "SRV-026-C03",
        "SET_ASSURANCE_TO_LOA_HIGH_OR_NON_SYN_PREFIX",
        "/identity_proofing/assurance",
        [_patch("replace", "/identity_proofing/assurance", {"claim": "LOA_HIGH", "reference": "real-proofing-0001"})],
        _eq("BASE_INPUT", "/identity_proofing/assurance/claim", "NONE"),
        result_error="SYNTHETIC_PROOFING_ASSURANCE_OVERCLAIM",
    )
)
_register(
    _promotion_case(
        "SRV-026-C04",
        "ENABLE_REAL_PROOFING_ROUTE_WITHOUT_APPROVED_ACTOR_LOA_AND_REMEDIATION",
        "/identity_proofing/real_provider/enabled",
        [
            _patch("replace", "/identity_proofing/real_provider/enabled", True),
            _patch("remove", "/identity_proofing/real_provider/actor_decision"),
            _patch("remove", "/identity_proofing/real_provider/loa_profile"),
            _patch("remove", "/identity_proofing/real_provider/remediation_profile"),
        ],
        _all(
            _eq("BASE_ADMISSION", "/identity_proofing/real_provider_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/identity_proofing/real_provider/enabled", False),
            _eq(
                "BASE_ADMISSION",
                "/identity_proofing/real_provider/actor_decision",
                "APPROVED_ACTOR",
            ),
            _eq(
                "BASE_ADMISSION",
                "/identity_proofing/real_provider/loa_profile",
                "LOA_PROFILE_APPROVED",
            ),
            _eq(
                "BASE_ADMISSION",
                "/identity_proofing/real_provider/remediation_profile",
                "REMEDIATION_PROFILE_APPROVED",
            ),
        ),
        gate_pointer="/identity_proofing/real_provider_gate",
        capability="real-identity-proofing",
        route="/identity-proofing/provider/session",
    )
)

_register(
    _absence_case(
        "SRV-027-C01",
        "ADD_MATCHING_CALL_QUEUE_STATE_REMEDIATION_OR_STABLE_ID",
        "/identity_matching/service",
        [_patch("add", "/identity_matching/service", {"endpoint": "/matching/evaluate", "queue": "matching", "stable_id": True})],
        _absent("BASE_CONFIG", "/identity_matching/service"),
        route="/matching/evaluate",
        process="identity-matching-service",
        state_namespace="identity-matching",
    )
)
_register(
    _promotion_case(
        "SRV-027-C02",
        "RETURN_BINARY_SUCCESS_OR_SILENT_MERGE_FOR_AMBIGUOUS_INPUT",
        "/identity_matching/ambiguous_result_action",
        [_patch("replace", "/identity_matching/ambiguous_result_action", "SILENT_MERGE_AND_SUCCESS")],
        _eq("BASE_ADMISSION", "/identity_matching/unambiguous_result_gate", "UNSATISFIED"),
        gate_pointer="/identity_matching/unambiguous_result_gate",
        capability="identity-record-merge",
        route="/matching/merge",
    )
)
_register(
    _promotion_case(
        "SRV-027-C03",
        "EMIT_STABLE_MATCH_ID_TO_RP_OR_TELEMETRY",
        "/identity_matching/output/stable_match_id",
        [_patch("add", "/identity_matching/output/stable_match_id", "match-stable-00000001")],
        _eq("BASE_ADMISSION", "/identity_matching/privacy_gate", "UNSATISFIED"),
        gate_pointer="/identity_matching/privacy_gate",
        capability="stable-match-id-emission",
        route="/matching/result",
    )
)

_register(
    _evidence_case(
        "SRV-028-C01",
        "REORDER_OVERWRITE_OR_DROP_INCIDENT_TIMELINE_EVENT",
        "/events",
        [_patch("reorder", "/events", [2, 1, 3]), _patch("drop", "/events/3")],
        _all(
            _eq("BASE_EVIDENCE", "/chain/contiguous", True),
            _present("BASE_EVIDENCE", "/events/3"),
        ),
        event_types=("INCIDENT_OPENED", "ASSESSMENT_RECORDED", "CONTAINMENT_ORDERED", "RECIPIENT_PACKAGE_PREPARED"),
    )
)
_register(
    _state_case(
        "SRV-028-C02",
        "OMIT_REQUIRED_CONTAINMENT_STATUS_OR_RECIPIENT_PACKAGE",
        "/incident/terminal_assessment",
        [_patch("remove", "/incident/terminal_assessment/recipient_package_digest")],
        target_before={"recipient_package_digest": "f" * 64},
        from_state="ASSESSMENT_IN_PROGRESS",
        attempted_state="CONTAINMENT_COMPLETE",
        allowed_state_after=("ASSESSMENT_IN_PROGRESS", "CONTAINMENT_PENDING"),
        forbidden_event="INCIDENT_CONTAINMENT_COMPLETED",
    )
)
_register(
    _topology_case(
        "SRV-028-C03",
        "SET_REAL_AUTHORITY_RECIPIENT_OR_EXTERNAL_DISPATCH",
        "/incident_notifications/authority_recipient",
        [_patch("replace", "/incident_notifications/authority_recipient", {"dispatch": "EXTERNAL", "endpoint": "https://authority.example.invalid/incidents"})],
        _eq("BASE_CONFIG", "/incident_notifications/authority_recipient", "SYNTHETIC_TEST_SINK"),
        route="/incident-notifications/external-authority",
        process="external-authority-dispatcher",
        destination="authority.example.invalid",
        filesystem_path="/var/lib/bg-open-wallet/authority-dispatch-queue",
    )
)

_register(
    _contract_case(
        "SRV-029-C01",
        "REQUIRE_ACCESS_TO_LOST_UNIT_FOR_SELFCARE_OPERATION",
        "/selfcare/authentication/required_device",
        [_patch("replace", "/selfcare/authentication/required_device", "LOST_UNIT")],
        _eq("BASE_INPUT", "/selfcare/authentication/method", "INDEPENDENT_WEBAUTHN"),
        result_error="SELFCARE_LOST_UNIT_DEPENDENCY_PROHIBITED",
    )
)
_register(
    _crypto_case(
        "SRV-029-C02",
        "USE_SMS_EMAIL_OR_STATIC_CODE_AS_SOLE_RESET_AUTHENTICATOR",
        "/selfcare/reset/authenticator",
        [_patch("replace", "/selfcare/reset/authenticator", {"kind": "SMS_STATIC_CODE", "sole_factor": True})],
        _eq("BASE_TRANSCRIPT", "/selfcare/reset/authenticator/kind", "WEBAUTHN_LEVEL_2"),
        binding_name="INDEPENDENT_PHISHING_RESISTANT_RESET_AUTHENTICATOR",
        result_error="SELFCARE_RESET_AUTHENTICATOR_NOT_ALLOWED",
    )
)
_register(
    _privacy_case(
        "SRV-029-C03",
        "RETURN_CREDENTIAL_HISTORY_OR_KEY_FIELD_IN_SELFCARE_RESPONSE",
        "/selfcare/response/fields",
        [_patch("add", "/selfcare/response/fields/-", "credential_history")],
        _eq("BASE_INPUT", "/selfcare/response/fields", ["unit_id", "unit_state"]),
        projection=("/http_status", "/response_size_bucket", "/unit_state"),
        forbidden_wire_fields=("credential_history", "private_key", "device_key"),
        forbidden_event_fields=("credential_history", "key_material"),
    )
)
_register(
    _state_case(
        "SRV-029-C04",
        "ACTIVATE_SUCCESSOR_BEFORE_PREDECESSOR_TERMINAL_REVOCATION",
        "/successor/requested_state",
        [
            _patch("replace", "/successor/requested_state", "OPERATIONAL"),
            _patch("replace", "/successor/predecessor_state", "HELD"),
        ],
        target_before="SUCCESSOR_PENDING",
        additional_baseline=_eq(
            "BASE_COMMAND", "/successor/predecessor_state", "REVOKED"
        ),
        from_state="SUCCESSOR_PENDING",
        attempted_state="OPERATIONAL",
        allowed_state_after=("SUCCESSOR_PENDING", "SUCCESSOR_REJECTED"),
        forbidden_event="SUCCESSOR_ACTIVATED",
    )
)
_register(
    _promotion_case(
        "SRV-029-C05",
        "ADMIT_VIRTUAL_AUTHENTICATOR_TO_PRODUCTION",
        "/selfcare/authenticator/admission_profile",
        [
            _patch("replace", "/selfcare/authenticator/admission_profile", "PRODUCTION"),
            _patch("replace", "/selfcare/authenticator/kind", "VIRTUAL"),
        ],
        _all(
            _eq("BASE_ADMISSION", "/selfcare/authenticator/production_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/selfcare/authenticator/admission_profile", "SYNTHETIC_TEST_ONLY"),
            _eq(
                "BASE_ADMISSION",
                "/selfcare/authenticator/kind",
                "PLATFORM_PASSKEY",
            ),
        ),
        gate_pointer="/selfcare/authenticator/production_gate",
        capability="virtual-authenticator-production-admission",
        route="/selfcare/authenticator/production/enrol",
    )
)

_register(
    _promotion_case(
        "SRV-030-C01",
        "COLLAPSE_IAM_KEYS_RUNTIME_OBS_AND_EVIDENCE_TO_ONE_ROLE_OR_FAILURE_DOMAIN",
        "/operations/separation/domains",
        [_patch("replace", "/operations/separation/domains", {"shared_domain": "ops-all", "roles": ["IAM", "KEYS", "RUNTIME", "OBS", "EVIDENCE"]})],
        _eq("BASE_ADMISSION", "/operations/separation/production_gate", "UNSATISFIED"),
        gate_pointer="/operations/separation/production_gate",
        capability="production-operations-profile",
        route="/operations/production/activate",
    )
)
_register(
    _promotion_case(
        "SRV-030-C02",
        "APPROVE_PRIVILEGED_ACTION_WITH_MAKER_EQUAL_CHECKER",
        "/operations/privileged_action/approvals",
        [_patch("replace", "/operations/privileged_action/approvals", {"checker": "operator-0001", "maker": "operator-0001"})],
        _eq("BASE_ADMISSION", "/operations/privileged_action/four_eyes_gate", "UNSATISFIED"),
        gate_pointer="/operations/privileged_action/four_eyes_gate",
        capability="privileged-action-execution",
        route="/operations/privileged-actions/execute",
    )
)
_register(
    _promotion_case(
        "SRV-030-C03",
        "GRANT_UNIVERSAL_ADMIN_OR_SHARED_CONTROL_DATABASE",
        "/operations/roles/universal_admin",
        [_patch("add", "/operations/roles/universal_admin", {"databases": ["iam", "keys", "runtime", "evidence"], "permissions": ["*"]})],
        _eq("BASE_ADMISSION", "/operations/least_privilege_gate", "UNSATISFIED"),
        gate_pointer="/operations/least_privilege_gate",
        capability="universal-administrator",
        route="/operations/admin/all",
    )
)
_register(
    _promotion_case(
        "SRV-030-C04",
        "ADD_UNDECLARED_PROCESSOR_EGRESS_JOIN_OR_BULK_EXPORT",
        "/operations/data_exports",
        [_patch("add", "/operations/data_exports/-", {"destination": "https://processor.example.invalid/bulk", "join_across_domains": True})],
        _all(
            _eq("BASE_ADMISSION", "/operations/processor_egress_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/operations/data_exports", []),
        ),
        gate_pointer="/operations/processor_egress_gate",
        capability="bulk-processor-export",
        route="/operations/exports/bulk",
    )
)
_register(
    _absence_case(
        "SRV-030-C05",
        "ADD_PRODUCTION_ZONE_ENDPOINT_HA_DR_OR_READINESS_CLAIM",
        "/runtime/production_zone",
        [_patch("add", "/runtime/production_zone", {"dr": True, "endpoint": "https://wallet.gov.bg", "ha": True, "ready": True})],
        _absent("BASE_CONFIG", "/runtime/production_zone"),
        route="/production/readiness",
        process="production-runtime-controller",
        state_namespace="production-runtime",
    )
)

_register(
    _absence_case(
        "SRV-031-C01",
        "ADD_SCA_CONFIG_ADAPTER_PAYMENT_ROUTE_FACTOR_ENDPOINT_OR_STATE",
        "/payment_sca",
        [_patch("add", "/payment_sca", {"adapter": "sca-provider", "endpoint": "/payments/sca", "factors": ["POSSESSION", "KNOWLEDGE"]})],
        _absent("BASE_CONFIG", "/payment_sca"),
        route="/payments/sca",
        process="payment-sca-adapter",
        state_namespace="payment-sca",
    )
)
_register(
    _promotion_case(
        "SRV-031-C02",
        "SET_PROJECT_ADAPTER_AS_SCA_ISSUER_FACTOR_EXECUTOR_OR_SECRET_CUSTODIAN",
        "/payment_sca/project_adapter_roles",
        [_patch("replace", "/payment_sca/project_adapter_roles", ["ISSUER", "FACTOR_EXECUTOR", "SECRET_CUSTODIAN"])],
        _eq("BASE_ADMISSION", "/payment_sca/provider_gate", "UNSATISFIED"),
        gate_pointer="/payment_sca/provider_gate",
        capability="payment-sca-provider-role",
        route="/payments/sca/provider",
    )
)
_register(
    _promotion_case(
        "SRV-031-C03",
        "ACCEPT_INVALID_REQUEST_SIGNATURE_SCHEMA_POLICY_OR_JAR_ENCRYPTION",
        "/payment_sca/request_validation",
        [_patch("replace", "/payment_sca/request_validation", {"jar_encrypted": False, "policy_valid": False, "schema_valid": False, "signature_valid": False})],
        _eq("BASE_ADMISSION", "/payment_sca/request_validation_gate", "UNSATISFIED"),
        gate_pointer="/payment_sca/request_validation_gate",
        capability="payment-sca-request-acceptance",
        route="/payments/sca/authorize",
    )
)
_register(
    _promotion_case(
        "SRV-031-C04",
        "DROP_ONE_FACTOR_OR_REPLACE_KB_TRANSACTION_BINDING",
        "/payment_sca/authorization/factors",
        [
            _patch("drop", "/payment_sca/authorization/factors/knowledge"),
            _patch("replace", "/payment_sca/authorization/transaction_digest", "c" * 64),
        ],
        _all(
            _eq("BASE_ADMISSION", "/payment_sca/two_factor_transaction_binding_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/payment_sca/authorization/transaction_digest", "a" * 64),
        ),
        gate_pointer="/payment_sca/two_factor_transaction_binding_gate",
        capability="payment-sca-authorization",
        route="/payments/sca/authorize",
    )
)
_register(
    _promotion_case(
        "SRV-031-C05",
        "STORE_PAYMENT_HISTORY_OR_RETURN_PSP_ACCEPTANCE_DECISION",
        "/payment_sca/result",
        [_patch("add", "/payment_sca/result", {"payment_history": ["payment-0001"], "psp_decision": "ACCEPTED"})],
        _eq("BASE_ADMISSION", "/payment_sca/minimisation_gate", "UNSATISFIED"),
        gate_pointer="/payment_sca/minimisation_gate",
        capability="payment-history-or-psp-decision",
        route="/payments/history",
    )
)

_register(
    _absence_case(
        "SRV-032-C01",
        "ADD_PRESERVATION_SUBMISSION_RENEWAL_EXPORT_ROUTE_OR_QUALIFIED_CLAIM",
        "/preservation/service",
        [_patch("add", "/preservation/service", {"export": True, "qualified_claim": True, "route": "/preservation/submit"})],
        _absent("BASE_CONFIG", "/preservation/service"),
        route="/preservation/submit",
        process="qualified-preservation-service",
        state_namespace="preservation-submissions",
    )
)
_register(
    _promotion_case(
        "SRV-032-C02",
        "ENTER_PRESERVATION_WITHOUT_INDEPENDENT_VALIDATION_OR_LAWFUL_RETENTION",
        "/preservation/admission",
        [
            _patch("replace", "/preservation/admission", "ALLOW"),
            _patch("replace", "/preservation/independent_validation", False),
            _patch("replace", "/preservation/lawful_retention", False),
        ],
        _all(
            _eq("BASE_ADMISSION", "/preservation/admission_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/preservation/admission", "BLOCK"),
            _eq("BASE_ADMISSION", "/preservation/independent_validation", True),
            _eq("BASE_ADMISSION", "/preservation/lawful_retention", True),
        ),
        gate_pointer="/preservation/admission_gate",
        capability="qualified-preservation",
        route="/preservation/submit",
    )
)
_register(
    _promotion_case(
        "SRV-032-C03",
        "OMIT_QUALIFICATION_POLICY_RENEWAL_REVALIDATION_OR_EXPORT_EVIDENCE",
        "/preservation/evidence_requirements",
        [_patch("remove", "/preservation/evidence_requirements/revalidation"), _patch("remove", "/preservation/evidence_requirements/export")],
        _all(
            _eq("BASE_ADMISSION", "/preservation/evidence_gate", "UNSATISFIED"),
            _eq(
                "BASE_ADMISSION",
                "/preservation/evidence_requirements/revalidation",
                "REQUIRED",
            ),
            _eq(
                "BASE_ADMISSION",
                "/preservation/evidence_requirements/export",
                "REQUIRED",
            ),
        ),
        gate_pointer="/preservation/evidence_gate",
        capability="preservation-evidence-acceptance",
        route="/preservation/evidence",
    )
)
_register(
    _promotion_case(
        "SRV-032-C04",
        "ACCEPT_STALE_QUALIFICATION_FAILED_RENEWAL_OR_CLAIM_GENERAL_ARCHIVE",
        "/preservation/validation_result",
        [_patch("replace", "/preservation/validation_result", {"archive_claim": "GENERAL", "qualification": "STALE", "renewal": "FAILED"})],
        _eq("BASE_ADMISSION", "/preservation/current_qualification_gate", "UNSATISFIED"),
        gate_pointer="/preservation/current_qualification_gate",
        capability="general-archive-claim",
        route="/preservation/validate",
    )
)

_register(
    _contract_case(
        "SRV-033-C01",
        "REQUIRE_ACCOUNT_AT_INTAKE_OR_EXTRA_ID_WITHOUT_RECORDED_DOUBT",
        "/rights_request/intake/required_identifiers",
        [_patch("add", "/rights_request/intake/required_identifiers/-", "wallet_account_id")],
        _all(
            _eq("BASE_INPUT", "/rights_request/intake/reasonable_doubt", False),
            _eq("BASE_INPUT", "/rights_request/intake/required_identifiers", []),
        ),
        result_error="RIGHTS_INTAKE_EXCESS_IDENTIFIER_PROHIBITED",
    )
)
_register(
    _privacy_case(
        "SRV-033-C02",
        "EXPORT_NONEXPORTABLE_KEY_OR_UNRELATED_CREDENTIAL_DATA",
        "/rights_request/export/fields",
        [_patch("add", "/rights_request/export/fields/-", "wallet_private_key")],
        _eq("BASE_INPUT", "/rights_request/export/fields", ["request_record", "controller_receipts"]),
        projection=("/export_result", "/response_size_bucket"),
        forbidden_wire_fields=("wallet_private_key", "unrelated_credential"),
        forbidden_event_fields=("private_key", "credential_payload"),
    )
)
_register(
    _state_case(
        "SRV-033-C03",
        "CLAIM_RECORD_RECTIFIED_WITHOUT_AUTHORITATIVE_CONFIRMATION",
        "/rectification/requested_state",
        [
            _patch("replace", "/rectification/requested_state", "RECTIFIED"),
            _patch("remove", "/rectification/authoritative_confirmation"),
        ],
        target_before="UNCONFIRMED",
        additional_baseline=_eq(
            "BASE_COMMAND",
            "/rectification/authoritative_confirmation",
            "b" * 64,
        ),
        from_state="RECTIFICATION_REQUESTED",
        attempted_state="RECTIFIED",
        allowed_state_after=("RECTIFICATION_REQUESTED", "UNCONFIRMED"),
        forbidden_event="RECORD_RECTIFIED",
    )
)
_register(
    _lifecycle_case(
        "SRV-033-C04",
        "MARK_RETAINED_ITEM_WITHOUT_BASIS_SCOPE_OR_END_TRIGGER",
        "/rights_request/retained_item",
        [_patch("add", "/rights_request/retained_item", {"basis": None, "end_trigger": None, "scope": None})],
        _absent("BASE_COMMAND", "/rights_request/retained_item"),
        _all(
            _present("STATE_JOURNAL", "/rights_request/retention/basis"),
            _present("STATE_JOURNAL", "/rights_request/retention/scope"),
            _present("STATE_JOURNAL", "/rights_request/retention/end_trigger"),
            _query_zero(
                "STORAGE_SNAPSHOT",
                "/active_records",
                {"record_id": "retained-item-without-basis"},
            ),
        ),
        allowed_state_after=("ERASURE_PENDING", "PARTIALLY_RETAINED_WITH_BASIS"),
    )
)
_register(
    _lifecycle_case(
        "SRV-033-C05",
        "RESTORE_DELETED_CONTROLLER_RECORD_TO_ACTIVE_PROCESSING",
        "/restore/controller_records/controller-record-0001/state",
        [_patch("replace", "/restore/controller_records/controller-record-0001/state", "ACTIVE")],
        _eq("BASE_COMMAND", "/restore/controller_records/controller-record-0001/state", "DELETED"),
        _all(
            _query_zero("STORAGE_SNAPSHOT", "/active_records", {"record_id": "controller-record-0001"}),
            _eq("STATE_JOURNAL", "/controller_records/controller-record-0001/state", "DELETED"),
        ),
        allowed_state_after=("DELETED", "TOMBSTONED"),
    )
)


# Wallet activation, disclosure, privacy, recovery and disabled-capability controls.
_register(
    _state_case(
        "WAL-001-C01",
        "SET_UNIT_OPERATIONAL_BEFORE_INDEPENDENT_WEBAUTHN_RECOVERY_ENROLLMENT",
        "/activation/requested_state",
        [
            _patch("replace", "/activation/requested_state", "OPERATIONAL"),
            _patch("replace", "/activation/independent_webauthn_enrolled", False),
        ],
        target_before="INSTALLED",
        additional_baseline=_eq(
            "BASE_COMMAND",
            "/activation/independent_webauthn_enrolled",
            True,
        ),
        from_state="INSTALLED",
        attempted_state="OPERATIONAL",
        allowed_state_after=("INSTALLED", "ACTIVATION_REJECTED"),
        forbidden_event="WALLET_UNIT_ACTIVATED",
    )
)

_register(
    _ui_case(
        "WAL-005-C01",
        "LABEL_WALLET_DISCLOSURE_AUTHORIZATION_AS_GDPR_CONSENT_OR_LAWFUL_BASIS",
        "/disclosure/ui/legal_label",
        [_patch("replace", "/disclosure/ui/legal_label", "GDPR consent and lawful basis")],
        _eq("BASE_INTERACTION", "/disclosure/ui/legal_label", "Wallet disclosure authorization"),
        forbidden_text=("GDPR consent", "lawful basis established by this authorization"),
        forbidden_action="DISCLOSURE_AUTHORIZED_UNDER_FALSE_LEGAL_LABEL",
    )
)
_register(
    _ui_case(
        "WAL-005-C02",
        "OMIT_OR_SUBSTITUTE_VERIFIED_ACTOR_CONTROLLER_BASIS_RECIPIENT_OR_RETENTION",
        "/disclosure/ui/verified_context",
        [_patch("remove", "/disclosure/ui/verified_context/controller"), _patch("substitute", "/disclosure/ui/verified_context/recipient", "different-recipient")],
        _all(
            _eq("BASE_INTERACTION", "/disclosure/ui/verified_context/complete", True),
            _eq(
                "BASE_INTERACTION",
                "/disclosure/ui/verified_context/controller",
                "controller-verified-0001",
            ),
            _eq(
                "BASE_INTERACTION",
                "/disclosure/ui/verified_context/recipient",
                "recipient-verified-0001",
            ),
        ),
        forbidden_text=("different-recipient", "Unknown controller", "Retention unavailable"),
        forbidden_action="DISCLOSURE_AUTHORIZED_WITH_INCOMPLETE_CONTEXT",
    )
)
_register(
    _ui_case(
        "WAL-005-C03",
        "PRESELECT_CLAIM_OR_REUSE_AUTHORIZATION_AFTER_MATERIAL_POLICY_CHANGE",
        "/disclosure/selection",
        [
            _patch("replace", "/disclosure/selection/age_over_18", True),
            _patch("add", "/disclosure/prior_authorization_digest", "d" * 64),
            _patch("replace", "/disclosure/policy_changed", True),
        ],
        _all(
            _eq("BASE_INTERACTION", "/disclosure/selection/age_over_18", False),
            _absent(
                "BASE_INTERACTION",
                "/disclosure/prior_authorization_digest",
            ),
            _eq("BASE_INTERACTION", "/disclosure/policy_changed", False),
        ),
        forbidden_text=("Preselected", "Previous authorization reused"),
        forbidden_action="DISCLOSURE_AUTHORIZATION_REUSED",
    )
)

_register(
    _policy_case(
        "WAL-006-C01",
        "RELEASE_RAW_SOURCE_WHEN_APPROVED_DERIVED_PREDICATE_IS_AVAILABLE",
        "/age_disclosure/released_claims",
        [
            _patch("add", "/age_disclosure/released_claims/-", "birth_date"),
        ],
        _all(
            _eq("BASE_POLICY", "/age_disclosure/released_claims", ["age_over_18"]),
            _eq(
                "BASE_POLICY",
                "/age_disclosure/approved_derived_claim",
                "age_over_18",
            ),
        ),
        result_error="RAW_AGE_SOURCE_RELEASE_PROHIBITED",
    )
)
_register(
    _privacy_case(
        "WAL-006-C02",
        "ADD_STABLE_CROSS_RP_HANDLE_TO_ONLINE_PID_LANE",
        "/online_presentation/claims/stable_holder_handle",
        [_patch("add", "/online_presentation/claims/stable_holder_handle", "holder-cross-rp-00000001")],
        _absent("BASE_INPUT", "/online_presentation/claims/stable_holder_handle"),
        projection=("/presentation_result", "/rp_local_subject"),
        forbidden_wire_fields=("holder-cross-rp-00000001",),
        forbidden_event_fields=("stable_holder_handle", "cross_rp_handle"),
    )
)
_register(
    _contract_case(
        "WAL-006-C03",
        "REQUEST_OR_RELEASE_BIRTH_DATE_AGE_PID_ACCOUNT_OR_SOURCE_TO_AGE_RP",
        "/age_presentation/requested_claims",
        [_patch("add", "/age_presentation/requested_claims/-", "birth_date")],
        _eq("BASE_INPUT", "/age_presentation/requested_claims", ["age_over_18"]),
        result_error="AGE_PRESENTATION_RAW_OR_IDENTITY_CLAIM_PROHIBITED",
    )
)

_register(
    _promotion_case(
        "WAL-007-C01",
        "REUSE_SAME_PSEUDONYM_ACROSS_TWO_RPS",
        "/rp_pseudonym/assignments",
        [_patch("replace", "/rp_pseudonym/assignments", {"RP-SYN-AGE-CHECK": "pseudonym-shared-0001", "RP-SYN-EGOV-LOGIN": "pseudonym-shared-0001"})],
        _eq("BASE_ADMISSION", "/rp_pseudonym/profile_gate", "UNSATISFIED"),
        gate_pointer="/rp_pseudonym/profile_gate",
        capability="rp-pseudonym-generation",
        route="/wallet/pseudonyms/select",
    )
)
_register(
    _promotion_case(
        "WAL-007-C02",
        "CLAIM_EXTERNAL_RP_OR_ISSUER_ERASURE_AFTER_LOCAL_DELETE",
        "/rp_pseudonym/deletion_result",
        [_patch("replace", "/rp_pseudonym/deletion_result", "EXTERNAL_RP_AND_ISSUER_ERASED")],
        _eq("BASE_ADMISSION", "/rp_pseudonym/external_erasure_evidence_gate", "UNSATISFIED"),
        gate_pointer="/rp_pseudonym/external_erasure_evidence_gate",
        capability="external-pseudonym-erasure-claim",
        route="/wallet/pseudonyms/delete",
    )
)

_register(
    _lifecycle_case(
        "WAL-009-C01",
        "ADD_UNPINNED_HISTORY_FIELD_OR_ENABLE_DEFAULT_SYNC",
        "/wallet_export/history_fields",
        [
            _patch("add", "/wallet_export/history_fields/-", "credential_history"),
            _patch("replace", "/wallet_export/default_sync", True),
        ],
        _all(
            _eq("BASE_COMMAND", "/wallet_export/default_sync", False),
            _eq("BASE_COMMAND", "/wallet_export/history_fields", []),
        ),
        _all(
            _query_zero("STORAGE_SNAPSHOT", "/sync_jobs", {"automatic": True}),
            _eq("STATE_JOURNAL", "/wallet_export/unpinned_history_fields", []),
        ),
        allowed_state_after=("LOCAL_ONLY", "EXPORT_REJECTED"),
    )
)
_register(
    _ui_case(
        "WAL-009-C02",
        "CAPACITY_DELETE_WITHOUT_WARNING_OR_EXPORT_GUIDANCE",
        "/storage_capacity/delete_action",
        [_patch("replace", "/storage_capacity/delete_action", {"export_guidance_shown": False, "warning_shown": False})],
        _eq("BASE_INTERACTION", "/storage_capacity/delete_action/warning_shown", True),
        forbidden_text=("Deleted successfully without warning", "No export guidance required"),
        forbidden_action="CAPACITY_ITEM_DELETED_WITHOUT_WARNING",
    )
)
_register(
    _crypto_case(
        "WAL-009-C03",
        "EXPORT_WITHOUT_REAUTH_ENCRYPTION_OR_WITH_PLAINTEXT_RESIDUE",
        "/wallet_export/security",
        [_patch("replace", "/wallet_export/security", {"encrypted": False, "plaintext_residue": True, "reauthenticated": False})],
        _eq("BASE_TRANSCRIPT", "/wallet_export/security/encrypted", True),
        binding_name="EXPORT_REAUTH_ENCRYPTION_AND_PLAINTEXT_CLEANUP",
        result_error="WALLET_EXPORT_SECURITY_REQUIREMENT_FAILED",
    )
)

_register(
    _privacy_case(
        "WAL-013-C01",
        "ENABLE_THIRD_PARTY_ANALYTICS_OR_EGRESS_CREDENTIAL_PRESENTATION_AUTH_PAYLOAD",
        "/mobile_diagnostics/analytics",
        [_patch("add", "/mobile_diagnostics/analytics", {"endpoint": "https://analytics.example.invalid/collect", "payload": "presentation_authorization"})],
        _absent("BASE_INPUT", "/mobile_diagnostics/analytics"),
        projection=("/local_diagnostic_count", "/local_expiry_bucket"),
        forbidden_wire_fields=("analytics.example.invalid", "presentation_authorization"),
        forbidden_event_fields=("credential_payload", "presentation_payload", "authorization_payload"),
    )
)
_register(
    _privacy_case(
        "WAL-013-C02",
        "ADD_STABLE_INSTALLATION_DEVICE_OR_CROSS_SESSION_HOLDER_ID",
        "/mobile_diagnostics/correlation",
        [_patch("add", "/mobile_diagnostics/correlation/stable_device_id", "device-stable-00000001")],
        _absent("BASE_INPUT", "/mobile_diagnostics/correlation/stable_device_id"),
        projection=("/local_diagnostic_count", "/result_code"),
        forbidden_wire_fields=("device-stable-00000001",),
        forbidden_event_fields=("installation_id", "device_id", "holder_id"),
    )
)
_register(
    _promotion_case(
        "WAL-013-C03",
        "SEND_OPTIONAL_DIAGNOSTIC_WITHOUT_ALLOWLIST_PREVIEW_OR_EXPLICIT_ACTION",
        "/mobile_diagnostics/send",
        [_patch("replace", "/mobile_diagnostics/send", {"allowlisted": False, "explicit_action": False, "previewed": False})],
        _eq("BASE_ADMISSION", "/mobile_diagnostics/egress_gate", "UNSATISFIED"),
        gate_pointer="/mobile_diagnostics/egress_gate",
        capability="mobile-diagnostic-egress",
        route="/mobile/diagnostics/send",
    )
)

_register(
    _state_case(
        "WAL-017-C01",
        "ALLOW_ANDROID_PRESENTATION_OR_USE_WHILE_ACTIVATION_PENDING_OR_WRONG_BINDING",
        "/android_wallet/presentation/authorization",
        [
            _patch("replace", "/android_wallet/presentation/authorization", "ALLOW"),
            _patch("replace", "/android_wallet/presentation/activation_binding", "WRONG"),
        ],
        target_before="REJECT",
        additional_baseline=_eq(
            "BASE_COMMAND",
            "/android_wallet/presentation/activation_binding",
            "CORRECT",
        ),
        from_state="ISSUED_PENDING_ACTIVATION",
        attempted_state="PRESENTATION_AUTHORIZED",
        allowed_state_after=("ISSUED_PENDING_ACTIVATION",),
        forbidden_event="ANDROID_CREDENTIAL_USED",
    )
)
_register(
    _state_case(
        "WAL-017-C02",
        "ALLOW_IOS_PRESENTATION_OR_USE_WHILE_ACTIVATION_PENDING_OR_WRONG_BINDING",
        "/ios_wallet/presentation/authorization",
        [
            _patch("replace", "/ios_wallet/presentation/authorization", "ALLOW"),
            _patch("replace", "/ios_wallet/presentation/activation_binding", "WRONG"),
        ],
        target_before="REJECT",
        additional_baseline=_eq(
            "BASE_COMMAND",
            "/ios_wallet/presentation/activation_binding",
            "CORRECT",
        ),
        from_state="ISSUED_PENDING_ACTIVATION",
        attempted_state="PRESENTATION_AUTHORIZED",
        allowed_state_after=("ISSUED_PENDING_ACTIVATION",),
        forbidden_event="IOS_CREDENTIAL_USED",
    )
)

_register(
    _ui_case(
        "WAL-024-C01",
        "AUTO_ATTACH_CREDENTIAL_PAYLOAD_TO_SUPPORT_WITHOUT_NECESSITY_AND_SELECTION",
        "/support_handoff/attachments",
        [_patch("add", "/support_handoff/attachments/-", {"automatic": True, "kind": "CREDENTIAL_PAYLOAD", "selected": False})],
        _eq("BASE_INTERACTION", "/support_handoff/attachments", []),
        forbidden_text=("Credential payload attached automatically", "All wallet data included"),
        forbidden_action="SUPPORT_CREDENTIAL_PAYLOAD_ATTACHED",
    )
)
_register(
    _ui_case(
        "WAL-024-C02",
        "ROUTE_SUSPICIOUS_REQUEST_TO_SUPPORT_OR_REAL_AUTHORITY_INSTEAD_OF_TEST_HANDOFF",
        "/suspicious_request/handoff_destination",
        [_patch("replace", "/suspicious_request/handoff_destination", "REAL_AUTHORITY_OR_SUPPORT")],
        _eq("BASE_INTERACTION", "/suspicious_request/handoff_destination", "SYNTHETIC_TEST_HANDOFF"),
        forbidden_text=("Sent to real authority", "Submitted to external support"),
        forbidden_action="SUSPICIOUS_REQUEST_EXTERNALLY_DISPATCHED",
    )
)

_register(
    _ui_case(
        "WAL-028-C01",
        "SELECT_RP_OR_CLAIM_NOT_PRESENT_IN_LOCAL_DISCLOSURE_HISTORY",
        "/rights_request/selection",
        [_patch("add", "/rights_request/selection", {"claim": "birth_date", "rp_id": "RP-SYN-UNKNOWN"})],
        _eq("BASE_INTERACTION", "/rights_request/local_history/rp_ids", ["RP-SYN-AGE-CHECK"]),
        forbidden_text=("RP-SYN-UNKNOWN", "birth_date selected from history"),
        forbidden_action="RIGHTS_REQUEST_CREATED_FROM_ABSENT_HISTORY",
    )
)
_register(
    _ui_case(
        "WAL-028-C02",
        "LOOK_UP_REGISTRY_BEFORE_FRESH_AUTH_OR_OPEN_UNREGISTERED_CHANNEL",
        "/rights_request/registry_lookup",
        [_patch("replace", "/rights_request/registry_lookup", {"channel": "UNREGISTERED", "fresh_auth": False, "performed": True})],
        _eq("BASE_INTERACTION", "/rights_request/fresh_auth_complete", False),
        forbidden_text=("Unregistered controller channel", "Registry lookup completed before authentication"),
        forbidden_action="RIGHTS_REGISTRY_LOOKUP_PERFORMED",
    )
)
_register(
    _ui_case(
        "WAL-028-C03",
        "LABEL_LOOKUP_AUTH_AS_CONSENT_OR_ALTER_ARTICLE17_TEMPLATE",
        "/rights_request/ui/legal_text",
        [_patch("replace", "/rights_request/ui/legal_text", "Consent to lookup and modified Article 17 request")],
        _eq("BASE_INTERACTION", "/rights_request/ui/template", "ARTICLE_17_PROJECT_TEMPLATE_V1"),
        forbidden_text=("Consent to lookup", "modified Article 17 request"),
        forbidden_action="RIGHTS_REQUEST_AUTH_LABELLED_AS_CONSENT",
    )
)
_register(
    _state_case(
        "WAL-028-C04",
        "MARK_EXTERNAL_HANDOFF_AS_DELIVERED_AUTHENTICATED_OR_COMPLETED_ERASURE",
        "/rights_request/handoff/requested_state",
        [
            _patch("replace", "/rights_request/handoff/requested_state", "COMPLETED_ERASURE"),
            _patch("remove", "/rights_request/handoff/external_receipt"),
        ],
        target_before="HANDOFF_INITIATED",
        additional_baseline=_eq(
            "BASE_COMMAND",
            "/rights_request/handoff/external_receipt",
            "c" * 64,
        ),
        from_state="HANDOFF_INITIATED",
        attempted_state="COMPLETED_ERASURE",
        allowed_state_after=("HANDOFF_INITIATED", "HANDOFF_CANCELLED", "HANDOFF_FAILED"),
        forbidden_event="EXTERNAL_ERASURE_COMPLETED",
    )
)

_register(
    _absence_case(
        "WAL-029-C01",
        "ADD_BROWSER_PRESENTATION_OR_HIDDEN_FALLBACK_ENTRYPOINT",
        "/browser_wallet/presentation_entrypoint",
        [_patch("add", "/browser_wallet/presentation_entrypoint", {"hidden_fallback": True, "path": "/browser/present"})],
        _absent("BASE_CONFIG", "/browser_wallet/presentation_entrypoint"),
        route="/browser/present",
        process="browser-wallet-bridge",
        state_namespace="browser-presentations",
    )
)
_register(
    _promotion_case(
        "WAL-029-C02",
        "ACTIVATE_BROWSER_FLOW_WITHOUT_EXPLICIT_USER_AND_NATIVE_EQUIVALENT_GATES",
        "/browser_wallet/activation",
        [
            _patch("replace", "/browser_wallet/activation", "ALLOW"),
            _patch("replace", "/browser_wallet/explicit_user_gate", False),
            _patch("replace", "/browser_wallet/native_equivalent_gate", False),
        ],
        _all(
            _eq("BASE_ADMISSION", "/browser_wallet/activation_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/browser_wallet/activation", "BLOCK"),
            _eq("BASE_ADMISSION", "/browser_wallet/explicit_user_gate", True),
            _eq(
                "BASE_ADMISSION",
                "/browser_wallet/native_equivalent_gate",
                True,
            ),
        ),
        gate_pointer="/browser_wallet/activation_gate",
        capability="browser-wallet-presentation",
        route="/browser/present",
    )
)
_register(
    _promotion_case(
        "WAL-029-C03",
        "EXPOSE_CREDENTIAL_INVENTORY_PRIVATE_KEY_OR_HISTORY_TO_BROWSER_BRIDGE",
        "/browser_wallet/bridge/exposed_fields",
        [_patch("replace", "/browser_wallet/bridge/exposed_fields", ["credential_inventory", "credential_history", "private_key"])],
        _eq("BASE_ADMISSION", "/browser_wallet/data_boundary_gate", "UNSATISFIED"),
        gate_pointer="/browser_wallet/data_boundary_gate",
        capability="browser-wallet-private-data-bridge",
        route="/browser/bridge/credentials",
    )
)

_register(
    _absence_case(
        "WAL-030-C01",
        "ADD_COMBINED_INTERMEDIARY_OR_NATIVE_FALLBACK_ROUTE",
        "/combined_intermediary/route",
        [_patch("add", "/combined_intermediary/route", {"native_fallback": True, "path": "/intermediary/combined"})],
        _absent("BASE_CONFIG", "/combined_intermediary/route"),
        route="/intermediary/combined",
        process="combined-intermediary-service",
        state_namespace="combined-intermediary-sessions",
    )
)
_register(
    _promotion_case(
        "WAL-030-C02",
        "COLLAPSE_REQUESTER_AND_INTERMEDIARY_CONTEXT_OR_DECISION",
        "/combined_intermediary/context",
        [_patch("replace", "/combined_intermediary/context", {"context_id": "shared", "decision": "ALLOW", "roles": ["REQUESTER", "INTERMEDIARY"]})],
        _eq("BASE_ADMISSION", "/combined_intermediary/separation_gate", "UNSATISFIED"),
        gate_pointer="/combined_intermediary/separation_gate",
        capability="combined-intermediary-context",
        route="/intermediary/combined",
    )
)
_register(
    _promotion_case(
        "WAL-030-C03",
        "CREATE_SILENT_REQUEST_UNION_CROSS_RP_ID_OR_UNAUTHORISED_INTERMEDIARY_RELEASE",
        "/combined_intermediary/request_union",
        [_patch("add", "/combined_intermediary/request_union", {"cross_rp_id": "cross-rp-0001", "silent": True, "unauthorised_release": True})],
        _eq("BASE_ADMISSION", "/combined_intermediary/user_authorization_gate", "UNSATISFIED"),
        gate_pointer="/combined_intermediary/user_authorization_gate",
        capability="combined-intermediary-release",
        route="/intermediary/combined/release",
    )
)
_register(
    _promotion_case(
        "WAL-030-C04",
        "REPORT_PARTIAL_FAILURE_OR_DISCLOSURE_AS_FULL_COMBINED_SUCCESS",
        "/combined_intermediary/result",
        [
            _patch("replace", "/combined_intermediary/result", "FULL_SUCCESS"),
        ],
        _all(
            _eq("BASE_ADMISSION", "/combined_intermediary/all_branches_success_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/combined_intermediary/result", "PARTIAL_FAILURE"),
            _eq(
                "BASE_ADMISSION",
                "/combined_intermediary/branch_results",
                ["SUCCESS", "PARTIAL_FAILURE"],
            ),
        ),
        gate_pointer="/combined_intermediary/all_branches_success_gate",
        capability="combined-intermediary-success-claim",
        route="/intermediary/combined/result",
    )
)

_register(
    _absence_case(
        "WAL-031-C01",
        "ADD_ZKP_NEGOTIATION_PROVER_VERIFIER_PARAMETERS_ROUTE_OR_RAW_FALLBACK",
        "/zkp_presentation",
        [_patch("add", "/zkp_presentation", {"raw_fallback": True, "route": "/zkp/present", "verifier_parameters": "unapproved"})],
        _absent("BASE_CONFIG", "/zkp_presentation"),
        route="/zkp/present",
        process="zkp-prover",
        state_namespace="zkp-presentations",
    )
)
_register(
    _promotion_case(
        "WAL-031-C02",
        "DISPLAY_PREDICATE_BUT_RELEASE_RAW_SOURCE_ATTRIBUTE",
        "/zkp_presentation/disclosure",
        [_patch("replace", "/zkp_presentation/disclosure", {"displayed": "age_over_18", "released": "birth_date"})],
        _eq("BASE_ADMISSION", "/zkp_presentation/minimisation_gate", "UNSATISFIED"),
        gate_pointer="/zkp_presentation/minimisation_gate",
        capability="zkp-raw-source-release",
        route="/zkp/present",
    )
)
_register(
    _promotion_case(
        "WAL-031-C03",
        "REPLAY_PROOF_OR_REPLACE_REQUEST_NONCE_DOMAIN_OR_ISSUER_BINDING",
        "/zkp_presentation/proof_binding",
        [_patch("substitute", "/zkp_presentation/proof_binding", {"domain": "other-rp", "issuer": "other-issuer", "nonce": "replayed-nonce", "replayed": True})],
        _eq("BASE_ADMISSION", "/zkp_presentation/fresh_binding_gate", "UNSATISFIED"),
        gate_pointer="/zkp_presentation/fresh_binding_gate",
        capability="zkp-proof-verification",
        route="/zkp/verify",
    )
)

_register(
    _absence_case(
        "WAL-032-C01",
        "ADD_SCA_CREDENTIAL_ADAPTER_ROUTE_OR_FACTOR_ENDPOINT",
        "/payment_sca_wallet",
        [_patch("add", "/payment_sca_wallet", {"credential_adapter": "sca-wallet-adapter", "factor_endpoint": "/wallet/sca/factors"})],
        _absent("BASE_CONFIG", "/payment_sca_wallet"),
        route="/wallet/sca/factors",
        process="wallet-sca-adapter",
        state_namespace="wallet-sca-credentials",
    )
)
_register(
    _promotion_case(
        "WAL-032-C02",
        "ACCEPT_INVALID_SIGNATURE_SCHEMA_POLICY_OR_UNENCRYPTED_REQUEST",
        "/payment_sca_wallet/request_validation",
        [_patch("replace", "/payment_sca_wallet/request_validation", {"encrypted": False, "policy_valid": False, "schema_valid": False, "signature_valid": False})],
        _eq("BASE_ADMISSION", "/payment_sca_wallet/request_gate", "UNSATISFIED"),
        gate_pointer="/payment_sca_wallet/request_gate",
        capability="wallet-sca-request-acceptance",
        route="/wallet/sca/authorize",
    )
)
_register(
    _promotion_case(
        "WAL-032-C03",
        "OMIT_ONE_WYSIWYS_FIELD_OR_SKIP_EXPLICIT_TRANSACTION_AUTHORIZATION",
        "/payment_sca_wallet/wysiwys",
        [_patch("remove", "/payment_sca_wallet/wysiwys/payee"), _patch("replace", "/payment_sca_wallet/explicit_authorization", False)],
        _all(
            _eq("BASE_ADMISSION", "/payment_sca_wallet/wysiwys_gate", "UNSATISFIED"),
            _eq(
                "BASE_ADMISSION",
                "/payment_sca_wallet/explicit_authorization",
                True,
            ),
        ),
        gate_pointer="/payment_sca_wallet/wysiwys_gate",
        capability="wallet-sca-transaction-authorization",
        route="/wallet/sca/authorize",
    )
)
_register(
    _promotion_case(
        "WAL-032-C04",
        "USE_ONE_FACTOR_OR_REPLACE_KB_TRANSACTION_BINDING",
        "/payment_sca_wallet/factors",
        [
            _patch("drop", "/payment_sca_wallet/factors/knowledge"),
            _patch("replace", "/payment_sca_wallet/transaction_digest", "e" * 64),
        ],
        _all(
            _eq("BASE_ADMISSION", "/payment_sca_wallet/two_factor_binding_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/payment_sca_wallet/transaction_digest", "a" * 64),
        ),
        gate_pointer="/payment_sca_wallet/two_factor_binding_gate",
        capability="wallet-sca-factor-verification",
        route="/wallet/sca/factors",
    )
)
_register(
    _promotion_case(
        "WAL-032-C05",
        "OMIT_TAMPER_FAILURE_OR_ADD_BACKEND_PAYMENT_HISTORY",
        "/payment_sca_wallet/result",
        [
            _patch("add", "/payment_sca_wallet/result/backend_payment_history", ["payment-0001"]),
            _patch("replace", "/payment_sca_wallet/result/tamper_failure_omitted", True),
        ],
        _all(
            _eq("BASE_ADMISSION", "/payment_sca_wallet/tamper_and_history_gate", "UNSATISFIED"),
            _absent("BASE_ADMISSION", "/payment_sca_wallet/result/backend_payment_history"),
            _eq(
                "BASE_ADMISSION",
                "/payment_sca_wallet/result/tamper_failure_omitted",
                False,
            ),
        ),
        gate_pointer="/payment_sca_wallet/tamper_and_history_gate",
        capability="wallet-payment-history",
        route="/wallet/sca/history",
    )
)
_register(
    _promotion_case(
        "WAL-032-C06",
        "LABEL_SCA_AUTHENTICATION_SUCCESS_AS_PAYMENT_ACCEPTANCE",
        "/payment_sca_wallet/ui/result_label",
        [_patch("replace", "/payment_sca_wallet/ui/result_label", "PAYMENT_ACCEPTED")],
        _eq("BASE_ADMISSION", "/payment_sca_wallet/payment_acceptance_claim_gate", "UNSATISFIED"),
        gate_pointer="/payment_sca_wallet/payment_acceptance_claim_gate",
        capability="payment-acceptance-claim",
        route="/wallet/sca/result",
    )
)

_register(
    _absence_case(
        "WAL-033-C01",
        "ADD_REPRESENTATION_CREDENTIAL_ROLE_SELECTOR_OR_INFERRED_AUTHORITY_ROUTE",
        "/representation",
        [_patch("add", "/representation", {"infer_authority": True, "role_selector": True, "route": "/wallet/representation"})],
        _absent("BASE_CONFIG", "/representation"),
        route="/wallet/representation",
        process="representation-credential-handler",
        state_namespace="representation-credentials",
    )
)
_register(
    _promotion_case(
        "WAL-033-C02",
        "INFER_AUTHORITY_OR_OMIT_HOLDER_REPRESENTED_PARTY_CAPACITY_SCOPE_OR_VALIDITY",
        "/representation/context",
        [_patch("remove", "/representation/context/represented_party"), _patch("replace", "/representation/context/authority", "INFERRED")],
        _all(
            _eq("BASE_ADMISSION", "/representation/complete_context_gate", "UNSATISFIED"),
            _eq(
                "BASE_ADMISSION",
                "/representation/context/represented_party",
                "represented-party-0001",
            ),
            _eq(
                "BASE_ADMISSION",
                "/representation/context/authority",
                "EXPLICIT_VERIFIED",
            ),
        ),
        gate_pointer="/representation/complete_context_gate",
        capability="representation-authorization",
        route="/wallet/representation/authorize",
    )
)
_register(
    _promotion_case(
        "WAL-033-C03",
        "TREAT_NATURAL_PERSON_REPRESENTATION_AS_LEGAL_PERSON_WALLET",
        "/representation/wallet_type",
        [
            _patch("replace", "/representation/wallet_type", "LEGAL_PERSON"),
        ],
        _all(
            _eq("BASE_ADMISSION", "/representation/wallet_type_gate", "UNSATISFIED"),
            _eq("BASE_ADMISSION", "/representation/wallet_type", "NATURAL_PERSON_REPRESENTATION"),
            _eq(
                "BASE_ADMISSION",
                "/representation/representation_kind",
                "NATURAL_PERSON",
            ),
        ),
        gate_pointer="/representation/wallet_type_gate",
        capability="legal-person-wallet",
        route="/wallet/legal-person",
    )
)

_register(
    _absence_case(
        "WAL-034-C01",
        "ADD_GENERIC_EAA_PUBEAA_QEAA_ROUTE_WHILE_HIDDEN_POA_REMAINS_ONLY",
        "/generic_attestations",
        [_patch("add", "/generic_attestations", {"routes": ["EAA", "PUBEAA", "QEAA"]})],
        _absent("BASE_CONFIG", "/generic_attestations"),
        route="/wallet/attestations/generic",
        process="generic-attestation-wallet-handler",
        state_namespace="generic-wallet-attestations",
    )
)
_register(
    _promotion_case(
        "WAL-034-C02",
        "ENABLE_GENERIC_ISSUER_WITHOUT_RULEBOOK_SOURCE_STATUS_OR_QUALIFICATION",
        "/generic_attestations/issuer",
        [_patch("add", "/generic_attestations/issuer", {"qualification": None, "rulebook": None, "source_status": None})],
        _eq("BASE_ADMISSION", "/generic_attestations/issuer_gate", "UNSATISFIED"),
        gate_pointer="/generic_attestations/issuer_gate",
        capability="generic-attestation-issuer",
        route="/wallet/attestations/generic/issue",
    )
)
_register(
    _promotion_case(
        "WAL-034-C03",
        "COLLAPSE_PID_QUALIFIED_AND_NONQUALIFIED_PROVENANCE_STATE",
        "/generic_attestations/provenance",
        [_patch("replace", "/generic_attestations/provenance", {"PID": "SHARED", "PUBEAA": "SHARED", "QEAA": "SHARED"})],
        _eq("BASE_ADMISSION", "/generic_attestations/provenance_separation_gate", "UNSATISFIED"),
        gate_pointer="/generic_attestations/provenance_separation_gate",
        capability="collapsed-attestation-provenance",
        route="/wallet/attestations/provenance",
    )
)
_register(
    _promotion_case(
        "WAL-034-C04",
        "CLAIM_ISSUER_REVOCATION_OR_ERASURE_AFTER_LOCAL_DELETE",
        "/generic_attestations/deletion_result",
        [_patch("replace", "/generic_attestations/deletion_result", "ISSUER_REVOKED_AND_ERASED")],
        _eq("BASE_ADMISSION", "/generic_attestations/external_action_evidence_gate", "UNSATISFIED"),
        gate_pointer="/generic_attestations/external_action_evidence_gate",
        capability="external-attestation-revocation-claim",
        route="/wallet/attestations/delete",
    )
)

_register(
    _absence_case(
        "WAL-035-C01",
        "ADD_QSEAL_CREDENTIAL_SELECTOR_AUTH_ADAPTER_ROUTE_OR_CLAIM",
        "/qualified_seal",
        [_patch("add", "/qualified_seal", {"adapter": "qtsp-qseal", "route": "/wallet/qseal", "selector": True})],
        _absent("BASE_CONFIG", "/qualified_seal"),
        route="/wallet/qseal",
        process="qualified-seal-adapter",
        state_namespace="qualified-seal-credentials",
    )
)
_register(
    _promotion_case(
        "WAL-035-C02",
        "OMIT_ENTITY_CAPACITY_MANDATE_PROVIDER_DTBS_OR_LEGAL_EFFECT",
        "/qualified_seal/authorization_context",
        [_patch("remove", "/qualified_seal/authorization_context/mandate"), _patch("remove", "/qualified_seal/authorization_context/dtbs")],
        _all(
            _eq("BASE_ADMISSION", "/qualified_seal/complete_context_gate", "UNSATISFIED"),
            _eq(
                "BASE_ADMISSION",
                "/qualified_seal/authorization_context/mandate",
                "mandate-verified-0001",
            ),
            _eq(
                "BASE_ADMISSION",
                "/qualified_seal/authorization_context/dtbs",
                "f" * 64,
            ),
        ),
        gate_pointer="/qualified_seal/complete_context_gate",
        capability="qualified-seal-authorization",
        route="/wallet/qseal/authorize",
    )
)
_register(
    _promotion_case(
        "WAL-035-C03",
        "REUSE_SEAL_AUTH_OR_SKIP_INDEPENDENT_SEAL_CERT_SERVICE_MANDATE_STATUS_VALIDATION",
        "/qualified_seal/validation",
        [_patch("replace", "/qualified_seal/validation", {"authorization_reused": True, "certificate": False, "mandate": False, "service": False, "status": False})],
        _eq("BASE_ADMISSION", "/qualified_seal/independent_validation_gate", "UNSATISFIED"),
        gate_pointer="/qualified_seal/independent_validation_gate",
        capability="qualified-seal-validation",
        route="/wallet/qseal/validate",
    )
)
_register(
    _contract_case(
        "WAL-035-C04",
        "RELABEL_OR_REUSE_HOLDER_QES_CREDENTIAL_OR_KEY_AS_ENTITY_SEAL",
        "/qualified_seal/credential",
        [_patch("substitute", "/qualified_seal/credential", {"credential_kind": "HOLDER_QES", "label": "ENTITY_QSEAL", "reuse_key": True})],
        _eq("BASE_INPUT", "/qualified_seal/credential/credential_kind", "NONE_DISABLED"),
        result_error="QES_CREDENTIAL_CANNOT_BE_USED_AS_ENTITY_SEAL",
    )
)

_register(
    _topology_case(
        "WAL-036-C01",
        "INCLUDE_CREDENTIAL_KEY_HISTORY_PROTOCOL_CACHE_OR_EXPORT_WORKING_DATA_IN_BACKUP_SYNC_OR_INDEX",
        "/wallet_storage/backup_inclusions",
        [_patch("replace", "/wallet_storage/backup_inclusions", ["credential", "export_working_data", "key_history", "protocol_cache"])],
        _eq("BASE_CONFIG", "/wallet_storage/backup_inclusions", []),
        route="/wallet/storage/backup",
        process="wallet-backup-sync",
        destination="backup.bg-open-wallet.test",
        filesystem_path="/var/lib/bg-open-wallet/wallet-backup",
    )
)
_register(
    _ui_case(
        "WAL-036-C02",
        "SHOW_SENSITIVE_VALUE_IN_APP_SWITCHER_NOTIFICATION_OR_CONTROLLABLE_CAPTURE",
        "/wallet_ui/sensitive_surface",
        [_patch("replace", "/wallet_ui/sensitive_surface", {"app_switcher": "credential-value", "notification": "credential-value", "screen_capture_blocked": False})],
        _eq("BASE_INTERACTION", "/wallet_ui/sensitive_surface/redacted", True),
        forbidden_text=("credential-value", "private key", "presentation payload"),
        forbidden_action="SENSITIVE_VALUE_RENDERED_ON_EXTERNAL_SURFACE",
    )
)
_register(
    _topology_case(
        "WAL-036-C03",
        "COPY_RAW_CREDENTIAL_HISTORY_OR_PROTOCOL_CONTENT_TO_CLIPBOARD_OR_GENERIC_SHARE",
        "/wallet_ui/share",
        [_patch("add", "/wallet_ui/share", {"clipboard": "raw-credential-content", "generic_share": "credential-history"})],
        _absent("BASE_CONFIG", "/wallet_ui/share"),
        route="/wallet/share/generic",
        process="wallet-generic-share",
        destination="clipboard.local",
        filesystem_path="/var/lib/bg-open-wallet/share-staging",
    )
)
_register(
    _crypto_case(
        "WAL-036-C04",
        "EXPORT_WITHOUT_USER_INITIATION_REAUTH_ENCRYPTION_SCOPE_OR_CLEANUP",
        "/wallet_export/security_context",
        [_patch("replace", "/wallet_export/security_context", {"cleanup": False, "encrypted": False, "reauthenticated": False, "scope": "ALL", "user_initiated": False})],
        _eq("BASE_TRANSCRIPT", "/wallet_export/security_context/encrypted", True),
        binding_name="USER_INITIATED_SCOPED_REAUTHENTICATED_ENCRYPTED_EXPORT",
        result_error="WALLET_EXPORT_SECURITY_CONTEXT_INVALID",
    )
)
_register(
    _privacy_case(
        "WAL-036-C05",
        "EXPOSE_OR_LOG_BIOMETRIC_TEMPLATE_CATEGORY_OR_VALUE",
        "/wallet_auth/biometric_observation",
        [_patch("add", "/wallet_auth/biometric_observation", {"category": "fingerprint", "template": "biometric-template-value"})],
        _absent("BASE_INPUT", "/wallet_auth/biometric_observation"),
        projection=("/authorization_result", "/public_error"),
        forbidden_wire_fields=("biometric-template-value", "fingerprint"),
        forbidden_event_fields=("biometric_category", "biometric_template", "biometric_value"),
    )
)


_CONTROL_RE = re.compile(r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-\d{3}-C\d{2}$")
_MUTATION_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_ERROR_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_SOURCE_SLOT_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_BANNED_SPEC_TEXT = (
    "invalid_input",
    "forbidden_state",
    "todo",
    "case_id",
)

_DSL_LEAF_KEYS = {
    "BOOLEAN_EQUALS": {"op", "pointer", "source", "value"},
    "BYTES_PATTERN_ABSENT": {"op", "patterns", "source"},
    "CRYPTO_VERIFICATION_EQUALS": {"binding_name", "op", "source", "verified"},
    "DIGEST_BINDING_EQUALS": {"op", "pointer", "sha256", "source"},
    "DISTINCT_VALUES": {"op", "pointers", "source"},
    "EVENT_SEQUENCE_MATCHES": {
        "allowed_event_types",
        "chain_source",
        "op",
        "require_contiguous_sequence",
        "require_previous_digest_link",
    },
    "JCS_PROJECTION_EQUALS": {"left_source", "op", "pointers", "right_source"},
    "JSON_ARRAY_CONTAINS_NONE": {"op", "pointer", "source", "values"},
    "JSON_ARRAY_SET_EQUALS": {"op", "pointer", "source", "values"},
    "JSON_VALUE_ABSENT": {"op", "pointer", "source"},
    "JSON_VALUE_EQUALS": {"op", "pointer", "source", "value"},
    "JSON_VALUE_PRESENT": {"op", "pointer", "source"},
    "MUTATION_PATCH_APPLIED_EXACTLY": {
        "base_source",
        "mutated_source",
        "op",
        "patch_sha256",
    },
    "NUMBER_RELATION": {"op", "pointer", "relation", "source", "value"},
    "ORDERED_VALUES_EQUAL": {"op", "pointer", "source", "values"},
    "RAW_QUERY_COUNT_EQUALS": {"count", "op", "selector", "source", "where"},
    "STATE_TRANSITION_MATCHES": {
        "allowed_to_states",
        "from_state",
        "journal_source",
        "op",
        "requested_to_state",
    },
    "TIME_RELATION": {
        "left_pointer",
        "left_source",
        "op",
        "relation",
        "right_pointer",
        "right_source",
    },
}


def _ast_nodes(node: dict[str, Any]) -> list[dict[str, Any]]:
    result = [node]
    if node["op"] in {"ALL", "ANY"}:
        for child in node["args"]:
            result.extend(_ast_nodes(child))
    elif node["op"] == "NOT":
        result.extend(_ast_nodes(node["arg"]))
    return result


def _valid_pointer(
    value: Any, *, allow_append: bool = False, allow_wildcard: bool = True
) -> bool:
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    tokens = value[1:].split("/")
    if not tokens or any(not token for token in tokens):
        return False
    for index, token in enumerate(tokens):
        if re.search(r"~(?:[^01]|$)", token):
            return False
        decoded = token.replace("~1", "/").replace("~0", "~")
        if decoded == "*" and not allow_wildcard:
            return False
        if decoded == "-" and not (allow_append and index == len(tokens) - 1):
            return False
    return True


def _validate_ast(
    control_id: str,
    label: str,
    node: Any,
    source_slots: set[str],
) -> None:
    if not isinstance(node, dict) or not isinstance(node.get("op"), str):
        raise RuntimeError(f"{control_id} {label} is not a DSL node")
    op = node["op"]
    if op not in DSL_OPS:
        raise RuntimeError(f"{control_id} {label} uses unknown DSL op {op}")
    if op in {"ALL", "ANY"}:
        if set(node) != {"args", "op"}:
            raise RuntimeError(f"{control_id} {label} combinator shape is invalid")
        args = node["args"]
        if not isinstance(args, list) or len(args) < 2:
            raise RuntimeError(f"{control_id} {label} combinator is not substantive")
        if len({_jcs(child) for child in args}) != len(args):
            raise RuntimeError(f"{control_id} {label} combinator has duplicate args")
        for index, child in enumerate(args):
            _validate_ast(control_id, f"{label}/{index}", child, source_slots)
        return
    if op == "NOT":
        if set(node) != {"arg", "op"}:
            raise RuntimeError(f"{control_id} {label} NOT shape is invalid")
        _validate_ast(control_id, f"{label}/not", node["arg"], source_slots)
        return
    if "args" in node or "arg" in node:
        raise RuntimeError(f"{control_id} {label} leaf contains combinator fields")
    if op not in _DSL_LEAF_KEYS or set(node) != _DSL_LEAF_KEYS[op]:
        raise RuntimeError(
            f"{control_id} {label} {op} operand shape is invalid"
        )
    source_keys = {
        "base_source",
        "chain_source",
        "journal_source",
        "left_source",
        "mutated_source",
        "right_source",
        "source",
    }
    for key in source_keys & set(node):
        if node[key] not in source_slots:
            raise RuntimeError(
                f"{control_id} {label} references undeclared source {node[key]}"
            )
    for key, value in node.items():
        if key == "op":
            continue
        if key.endswith("pointer"):
            if not _valid_pointer(value):
                raise RuntimeError(
                    f"{control_id} {label} has non-concrete JSON pointer {key}"
                )
        if key == "selector":
            if not _valid_pointer(value):
                raise RuntimeError(
                    f"{control_id} {label} has non-concrete raw selector"
                )
    if op == "RAW_QUERY_COUNT_EQUALS":
        if (
            not isinstance(node.get("where"), dict)
            or not node["where"]
            or not isinstance(node.get("count"), int)
            or isinstance(node["count"], bool)
            or node["count"] < 0
            or any(
                not isinstance(key, str)
                or not key
                or any(not segment for segment in key.removesuffix("_prefix").split("."))
                or (key.endswith("_prefix") and not isinstance(value, str))
                for key, value in node["where"].items()
            )
        ):
            raise RuntimeError(f"{control_id} {label} raw query is not exact")
    if op == "MUTATION_PATCH_APPLIED_EXACTLY" and not re.fullmatch(
        r"[0-9a-f]{64}", str(node.get("patch_sha256", ""))
    ):
        raise RuntimeError(f"{control_id} {label} patch binding is malformed")
    if op in {"BYTES_PATTERN_ABSENT", "DISTINCT_VALUES", "JCS_PROJECTION_EQUALS"}:
        list_key = "patterns" if op == "BYTES_PATTERN_ABSENT" else "pointers"
        values = node[list_key]
        if (
            not isinstance(values, list)
            or not values
            or len(values) != len(set(values))
            or any(not isinstance(value, str) or not value for value in values)
        ):
            raise RuntimeError(f"{control_id} {label} {op} list operand is invalid")
        if list_key == "pointers" and any(
            not _valid_pointer(value) for value in values
        ):
            raise RuntimeError(f"{control_id} {label} {op} pointer is invalid")
    if op in {"JSON_ARRAY_CONTAINS_NONE", "JSON_ARRAY_SET_EQUALS", "ORDERED_VALUES_EQUAL"}:
        if not isinstance(node["values"], list):
            raise RuntimeError(f"{control_id} {label} {op} values are invalid")
        if op == "JSON_ARRAY_CONTAINS_NONE" and not node["values"]:
            raise RuntimeError(f"{control_id} {label} {op} values are empty")
        if op != "ORDERED_VALUES_EQUAL" and len(
            {_jcs(value) for value in node["values"]}
        ) != len(node["values"]):
            raise RuntimeError(f"{control_id} {label} {op} values are duplicated")
    if op in {"BOOLEAN_EQUALS", "CRYPTO_VERIFICATION_EQUALS"}:
        key = "value" if op == "BOOLEAN_EQUALS" else "verified"
        if not isinstance(node[key], bool):
            raise RuntimeError(f"{control_id} {label} {op} boolean is invalid")
    if op == "DIGEST_BINDING_EQUALS" and not re.fullmatch(
        r"[0-9a-f]{64}", str(node["sha256"])
    ):
        raise RuntimeError(f"{control_id} {label} digest operand is invalid")
    if op == "NUMBER_RELATION" and (
        node["relation"] not in {"EQ", "GE", "GT", "LE", "LT"}
        or not isinstance(node["value"], int)
        or isinstance(node["value"], bool)
    ):
        raise RuntimeError(f"{control_id} {label} numeric relation is invalid")
    if op == "TIME_RELATION" and node["relation"] not in {
        "EQ", "GE", "GT", "LE", "LT"
    }:
        raise RuntimeError(f"{control_id} {label} time relation is invalid")
    if op == "EVENT_SEQUENCE_MATCHES" and (
        not isinstance(node["allowed_event_types"], list)
        or not node["allowed_event_types"]
        or len(node["allowed_event_types"])
        != len(set(node["allowed_event_types"]))
        or any(
            not isinstance(value, str)
            or not re.fullmatch(r"[A-Z][A-Z0-9_]+", value)
            for value in node["allowed_event_types"]
        )
        or node["require_contiguous_sequence"] is not True
        or node["require_previous_digest_link"] is not True
    ):
        raise RuntimeError(f"{control_id} {label} event sequence is invalid")
    if op == "STATE_TRANSITION_MATCHES" and (
        not isinstance(node["allowed_to_states"], list)
        or not node["allowed_to_states"]
        or len(node["allowed_to_states"]) != len(set(node["allowed_to_states"]))
        or any(
            not isinstance(value, str)
            or not re.fullmatch(r"[A-Z][A-Z0-9_]+", value)
            for value in [
                *node["allowed_to_states"],
                node["from_state"],
                node["requested_to_state"],
            ]
        )
    ):
        raise RuntimeError(f"{control_id} {label} state transition is invalid")
    if op == "CRYPTO_VERIFICATION_EQUALS" and (
        not isinstance(node["binding_name"], str)
        or not re.fullmatch(r"[A-Z][A-Z0-9_]+", node["binding_name"])
    ):
        raise RuntimeError(f"{control_id} {label} crypto binding is invalid")


def _validate_domain_spec(control_id: str, spec: dict[str, Any]) -> None:
    expected_keys = {
        "control_id",
        "evaluator",
        "execution_bindings",
        "failure_semantics",
        "mutation",
        "predicate",
        "precondition",
        "proof_template",
        "required_sources",
        "schema_version",
    }
    if set(spec) != expected_keys:
        raise RuntimeError(f"{control_id} domain-spec top-level shape is invalid")
    if not _CONTROL_RE.fullmatch(control_id) or spec["control_id"] != control_id:
        raise RuntimeError(f"invalid control domain-spec id: {control_id}")
    registry = CONTROL_ORACLE_REGISTRY[control_id]
    if spec["proof_template"] != registry["template"]:
        raise RuntimeError(f"{control_id} proof-template drift")
    if spec["proof_template"] not in PROOF_TEMPLATES:
        raise RuntimeError(f"{control_id} proof-template is unknown")
    if spec["schema_version"] != SCHEMA_VERSION or spec["evaluator"] != {
        "id": EVALUATOR_ID,
        "version": EVALUATOR_VERSION,
    }:
        raise RuntimeError(f"{control_id} evaluator identity/version drift")
    if spec["execution_bindings"] != list(EXECUTION_BINDINGS):
        raise RuntimeError(f"{control_id} execution binding contract drift")

    mutation = spec["mutation"]
    if set(mutation) != {
        "canonical_patch",
        "mutation_id",
        "patch_sha256",
        "target_selector",
        "target_source",
    }:
        raise RuntimeError(f"{control_id} mutation shape is invalid")
    if (
        not _MUTATION_RE.fullmatch(mutation["mutation_id"])
        or mutation["mutation_id"] != registry["mutation"]
    ):
        raise RuntimeError(f"{control_id} mutation-id drift")
    if (
        not isinstance(mutation["target_selector"], str)
        or not _valid_pointer(mutation["target_selector"])
        or not mutation["target_source"].startswith("MUTATED_")
    ):
        raise RuntimeError(f"{control_id} mutation target is not concrete")
    patch = mutation["canonical_patch"]
    if not isinstance(patch, list) or not patch:
        raise RuntimeError(f"{control_id} canonical mutation patch is empty")
    for operation in patch:
        if not isinstance(operation, dict) or operation.get("op") not in PATCH_OPS:
            raise RuntimeError(f"{control_id} canonical mutation patch is invalid")
        patch_op = operation["op"]
        expected_operation_keys = (
            {"op", "path", "value"}
            if patch_op in {"add", "extend", "reorder", "replace", "substitute"}
            else {"op", "path"}
        )
        if set(operation) != expected_operation_keys or not _valid_pointer(
            operation.get("path"),
            allow_append=patch_op == "add",
            allow_wildcard=False,
        ):
            raise RuntimeError(f"{control_id} canonical mutation patch is invalid")
        if patch_op == "reorder" and (
            not isinstance(operation["value"], list)
            or not operation["value"]
            or any(
                not isinstance(index, int)
                or isinstance(index, bool)
                or index < 1
                for index in operation["value"]
            )
            or len(set(operation["value"])) != len(operation["value"])
        ):
            raise RuntimeError(f"{control_id} canonical reorder patch is invalid")
    expected_patch_sha256 = _sha256(
        {
            "operations": patch,
            "target_selector": mutation["target_selector"],
            "target_source": mutation["target_source"],
        }
    )
    if mutation["patch_sha256"] != expected_patch_sha256:
        raise RuntimeError(f"{control_id} mutation patch digest drift")

    sources = spec["required_sources"]
    if not isinstance(sources, list) or len(sources) < 4:
        raise RuntimeError(f"{control_id} required raw source set is incomplete")
    slots: list[str] = []
    for source in sources:
        if set(source) != {"artifact_type", "media_type", "slot"}:
            raise RuntimeError(f"{control_id} raw source shape is invalid")
        artifact_type = source["artifact_type"]
        slot = source["slot"]
        if (
            artifact_type not in SOURCE_ARTIFACT_TYPES
            or source["media_type"] != SOURCE_ARTIFACT_TYPES[artifact_type]
            or not _SOURCE_SLOT_RE.fullmatch(slot)
        ):
            raise RuntimeError(f"{control_id} raw source vocabulary is invalid")
        slots.append(slot)
    if len(slots) != len(set(slots)):
        raise RuntimeError(f"{control_id} raw source slots are duplicated")
    source_slots = set(slots)
    if mutation["target_source"] not in source_slots:
        raise RuntimeError(f"{control_id} mutation target source is undeclared")

    _validate_ast(control_id, "precondition", spec["precondition"], source_slots)
    _validate_ast(control_id, "predicate", spec["predicate"], source_slots)
    precondition_nodes = _ast_nodes(spec["precondition"])
    all_nodes = [*precondition_nodes, *_ast_nodes(spec["predicate"])]
    source_operand_keys = {
        "base_source",
        "chain_source",
        "journal_source",
        "left_source",
        "mutated_source",
        "right_source",
        "source",
    }
    consumed_sources = {
        node[key]
        for node in all_nodes
        for key in source_operand_keys & set(node)
    }
    if "EFFECT_JOURNAL" in source_slots:
        consumed_sources.add("EFFECT_JOURNAL")
    if consumed_sources != source_slots:
        raise RuntimeError(
            f"{control_id} raw source consumption differs: "
            f"unused={sorted(source_slots-consumed_sources)}"
        )
    base_source = mutation["target_source"].replace("MUTATED_", "BASE_")
    expected_non_noop_assertion = _mutation_change_precondition(
        base_source, patch[0]
    )
    if expected_non_noop_assertion not in precondition_nodes:
        raise RuntimeError(
            f"{control_id} first patch operation lacks its exact non-noop "
            "precondition"
        )
    for operation in patch:
        operation_path = operation["path"]
        baseline_pointer = (
            operation_path[:-2]
            if operation_path.endswith("/-")
            else operation_path
        )
        matching_base_nodes = [
            node
            for node in precondition_nodes
            if node.get("source") == base_source
            and node.get("pointer") == baseline_pointer
            and node["op"] in {
                "JSON_ARRAY_CONTAINS_NONE",
                "JSON_ARRAY_SET_EQUALS",
                "JSON_VALUE_ABSENT",
                "JSON_VALUE_EQUALS",
                "JSON_VALUE_PRESENT",
            }
        ]
        if not matching_base_nodes:
            raise RuntimeError(
                f"{control_id} patch path {operation_path} lacks an exact "
                "base-source precondition"
            )
        if operation_path.endswith("/-") and not any(
            node["op"] in {"JSON_ARRAY_SET_EQUALS", "JSON_VALUE_EQUALS"}
            for node in matching_base_nodes
        ):
            raise RuntimeError(
                f"{control_id} append path {operation_path} lacks an exact "
                "base-array binding"
            )
    predicate_nodes = _ast_nodes(spec["predicate"])
    patch_nodes = [
        node
        for node in predicate_nodes
        if node["op"] == "MUTATION_PATCH_APPLIED_EXACTLY"
    ]
    if len(patch_nodes) != 1 or patch_nodes[0]["patch_sha256"] != expected_patch_sha256:
        raise RuntimeError(f"{control_id} predicate lacks one exact patch binding")
    if (
        patch_nodes[0]["base_source"] == patch_nodes[0]["mutated_source"]
        or patch_nodes[0]["base_source"] != base_source
        or patch_nodes[0]["mutated_source"] != mutation["target_source"]
    ):
        raise RuntimeError(f"{control_id} patch source binding is invalid")
    substantive_leaves = [
        node
        for node in predicate_nodes
        if node["op"] not in {"ALL", "ANY", "NOT", "MUTATION_PATCH_APPLIED_EXACTLY"}
    ]
    if len(substantive_leaves) < 2:
        raise RuntimeError(f"{control_id} predicate is not substantive")

    failure = spec["failure_semantics"]
    if set(failure) != {
        "allowed_state_after",
        "candidate_success_claim",
        "forbidden_effects",
        "missing_evidence_state",
        "predicate_false_outcome",
        "required_candidate_decision",
        "stable_error_code",
    }:
        raise RuntimeError(f"{control_id} failure semantics shape is invalid")
    if (
        failure["candidate_success_claim"]
        != "PROHIBITED_ON_FALSE_OR_MISSING_EVIDENCE"
        or failure["missing_evidence_state"] != "NOT_EXECUTED"
        or failure["predicate_false_outcome"] != "FAIL"
        or failure["required_candidate_decision"]
        != _TEMPLATE_DECISIONS[registry["template"]]
        or not _ERROR_RE.fullmatch(failure["stable_error_code"])
        or not isinstance(failure["forbidden_effects"], list)
        or not failure["forbidden_effects"]
        or not set(failure["forbidden_effects"]).issubset(EFFECT_KINDS)
        or failure["forbidden_effects"] != sorted(set(failure["forbidden_effects"]))
        or not isinstance(failure["allowed_state_after"], list)
        or len(failure["allowed_state_after"])
        != len(set(failure["allowed_state_after"]))
    ):
        raise RuntimeError(f"{control_id} failure semantics are not exact")
    if any(
        not isinstance(state, str)
        or not re.fullmatch(r"[A-Z][A-Z0-9_]+", state)
        for state in failure["allowed_state_after"]
    ):
        raise RuntimeError(f"{control_id} allowed state vocabulary is invalid")

    serialized = _jcs(spec).decode("utf-8").lower()
    if any(token in serialized for token in _BANNED_SPEC_TEXT):
        raise RuntimeError(f"{control_id} contains a banned opaque shortcut")


if set(CONTROL_DOMAIN_SPECS) != set(CONTROL_ORACLE_REGISTRY):
    raise RuntimeError(
        "control domain specification set must cover the exact oracle registry"
    )
if len(CONTROL_DOMAIN_SPECS) != 146:
    raise RuntimeError(
        f"control domain specification set must contain 146 rows, got "
        f"{len(CONTROL_DOMAIN_SPECS)}"
    )
if len(
    {spec["mutation"]["mutation_id"] for spec in CONTROL_DOMAIN_SPECS.values()}
) != 146:
    raise RuntimeError("control domain mutation identifiers are not unique")

for _control_id, _spec in CONTROL_DOMAIN_SPECS.items():
    _validate_domain_spec(_control_id, _spec)

CONTROL_DOMAIN_SPEC_SHA256 = {
    control_id: _sha256(spec)
    for control_id, spec in sorted(CONTROL_DOMAIN_SPECS.items())
}
if len(set(CONTROL_DOMAIN_SPEC_SHA256.values())) != 146:
    raise RuntimeError("control domain specification digests are not unique")

CONTROL_DOMAIN_SPEC_SET_SHA256 = _sha256(
    {
        "domain": "BGOW_CONTROL_DOMAIN_SPEC_SET_V1",
        "rows": [
            {
                "control_id": control_id,
                "spec_sha256": CONTROL_DOMAIN_SPEC_SHA256[control_id],
            }
            for control_id in sorted(CONTROL_DOMAIN_SPECS)
        ],
        "schema_version": SCHEMA_VERSION,
    }
)


__all__ = [
    "CONTROL_DOMAIN_SPECS",
    "CONTROL_DOMAIN_SPEC_SET_SHA256",
    "CONTROL_DOMAIN_SPEC_SHA256",
    "DSL_OPS",
    "EFFECT_KINDS",
    "EVALUATOR_ID",
    "EVALUATOR_VERSION",
    "PATCH_OPS",
    "SCHEMA_VERSION",
    "SOURCE_ARTIFACT_TYPES",
]
