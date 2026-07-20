#!/usr/bin/env python3
"""Deterministically replay one Definition-of-Ready assessment.

The record is not an agent-authored PASS label.  It is content addressed and
bound to the exact task contract, exported specification snapshot and compiled
BOOTSTRAP/RELEASE scope.  Every DOR-001..012 result must be present exactly
once, cite typed evidence that resolves against those inputs, and satisfy the
mechanical and reviewed-assertion rules below.

This module is read-only.  It does not change a task state, create a record, or
unlock activation.  A campaign manifest must independently pin the returned
``readiness_record_digest`` before a lifecycle transition can consume it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import json_schema as checked_json_schema  # noqa: E402


DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DOR_IDS = tuple(f"DOR-{number:03d}" for number in range(1, 13))
ACTIVE_OWNER_STATES = frozenset({"RUNNING", "VERIFYING", "REWORK"})
EXPECTED_MODES = {
    "DOR-001": "MECHANICAL",
    "DOR-002": "HYBRID",
    "DOR-003": "HYBRID",
    "DOR-004": "REVIEWED_ASSERTION",
    "DOR-005": "HYBRID",
    "DOR-006": "REVIEWED_ASSERTION",
    "DOR-007": "REVIEWED_ASSERTION",
    "DOR-008": "REVIEWED_ASSERTION",
    "DOR-009": "HYBRID",
    "DOR-010": "MECHANICAL",
    "DOR-011": "MECHANICAL",
    "DOR-012": "MECHANICAL",
}
REQUIRED_CLAIMS = {
    "DOR-002": frozenset({"FIELD_OWNERS_CONFIRMED"}),
    "DOR-003": frozenset(
        {
            "POSITIVE_TESTS_DEFINED",
            "NEGATIVE_TESTS_DEFINED",
            "PRIVACY_TESTS_DEFINED",
            "FAILURE_PATH_TESTS_DEFINED",
        }
    ),
    "DOR-005": frozenset({"DEPENDENCIES_COMPLETE", "REQUIRED_DOUBLES_AVAILABLE"}),
    "DOR-006": frozenset(
        {"SECURITY_CONSTRAINTS_RECORDED", "PRIVACY_CONSTRAINTS_RECORDED"}
    ),
    "DOR-007": frozenset(
        {
            "MIGRATION_EXPECTATIONS_RECORDED",
            "BACKWARD_COMPATIBILITY_EXPECTATIONS_RECORDED",
        }
    ),
    "DOR-008": frozenset({"INSTITUTIONAL_DEPENDENCY_OWNERS_ASSIGNED"}),
    "DOR-009": frozenset({"BASELINE_RELEVANCE_REVIEWED"}),
}
TASK_EVIDENCE_FIELDS = frozenset(
    {
        "immutable.requirement_ids",
        "immutable.referenced_ids",
        "immutable.acceptance_ids",
        "immutable.contract_ids",
        "immutable.control_ids",
        "immutable.depends_on",
        "immutable.inputs",
        "immutable.outputs",
        "immutable.blocking_decisions",
        "immutable.owned_paths",
        "immutable.forbidden_paths",
        "immutable.verification_commands",
        "immutable.evidence_outputs",
        "immutable.reviewer_role",
    }
)


Finding = dict[str, Any]


class ReadinessError(ValueError):
    """A durable JSON input cannot be parsed without ambiguity."""


def _finding(code: str, detail: str, **context: object) -> Finding:
    result: Finding = {"code": code, "detail": detail}
    result.update({key: value for key, value in context.items() if value is not None})
    return result


def _ordered(findings: list[Finding]) -> list[Finding]:
    unique = {
        canonical_json(item): item
        for item in findings
    }
    return sorted(
        unique.values(),
        key=lambda item: (
            str(item.get("code", "")),
            str(item.get("gate_id", "")),
            str(item.get("ref", "")),
            canonical_json(item),
        ),
    )


def strict_json_loads(text: str, label: str = "JSON") -> object:
    """Reject duplicate keys and non-finite numbers in durable JSON."""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ReadinessError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> object:
        raise ReadinessError(f"{label}: non-finite JSON number {token!r} is forbidden")

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ReadinessError(f"{label}: invalid JSON: {exc}") from exc


def canonical_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ReadinessError(f"value is not finite canonical JSON: {exc}") from exc


def canonical_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def record_digest(record: Mapping[str, Any]) -> str:
    material = {
        key: value
        for key, value in record.items()
        if key not in {"$schema", "readiness_record_digest"}
    }
    return canonical_digest(material)


def _object(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _unique_strings(value: object, *, non_empty: bool = False) -> list[str] | None:
    if (
        not isinstance(value, list)
        or not all(isinstance(item, str) and item for item in value)
        or len(value) != len(set(value))
        or (non_empty and not value)
    ):
        return None
    return list(value)


def _task_immutable(task: Mapping[str, Any]) -> Mapping[str, Any]:
    immutable = task.get("immutable")
    return immutable if isinstance(immutable, Mapping) else task


def _task_execution(task: Mapping[str, Any]) -> Mapping[str, Any]:
    value = task.get("execution")
    return value if isinstance(value, Mapping) else {}


def task_scope_binding(task: Mapping[str, Any]) -> tuple[object, object]:
    """Return generic binding, accepting a v3 release task for replay only."""

    immutable = _task_immutable(task)
    scope_kind = immutable.get("scope_kind")
    scope_digest = immutable.get("scope_digest")
    if scope_kind is None and scope_digest is None:
        return "RELEASE", immutable.get("release_scope_digest")
    return scope_kind, scope_digest


def _catalog_map(snapshot: Mapping[str, Any], name: str) -> dict[str, Mapping[str, Any]]:
    catalogs = _object(snapshot.get("catalogs")) or {}
    raw = catalogs.get(name)
    result: dict[str, Mapping[str, Any]] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, Mapping) and isinstance(item.get("id"), str):
                result[str(item["id"])] = item
    elif isinstance(raw, Mapping):
        for identifier, item in raw.items():
            if isinstance(identifier, str) and isinstance(item, Mapping):
                result[identifier] = {"id": identifier, **item}
    return result


def _scope_digest(scope: Mapping[str, Any]) -> tuple[str | None, str | None]:
    kind = scope.get("kind")
    if kind == "release-scope":
        material = {
            "schema_version": scope.get("schema_version"),
            "spec_snapshot_digest": scope.get("spec_snapshot_digest"),
            "release_profile_id": scope.get("release_profile_id"),
            "capability_dispositions": scope.get("capability_dispositions"),
            "obligations": scope.get("obligations"),
        }
        return "RELEASE", canonical_digest(material)
    if kind == "bootstrap-scope":
        material = {
            "schema_version": scope.get("schema_version"),
            "kind": scope.get("kind"),
            "scope_class": scope.get("scope_class"),
            "authorizes_release": scope.get("authorizes_release"),
            "bootstrap_plan_digest": scope.get("bootstrap_plan_digest"),
            "spec_snapshot_digest": scope.get("spec_snapshot_digest"),
            "allowed_work_packages": scope.get("allowed_work_packages"),
            "obligations": scope.get("obligations"),
        }
        return "BOOTSTRAP", canonical_digest(material)
    return None, None


def _claimed_scope_digest(scope: Mapping[str, Any]) -> object:
    if scope.get("kind") == "bootstrap-scope":
        return scope.get("bootstrap_scope_digest")
    return scope.get("release_scope_digest")


def _field_value(task: Mapping[str, Any], ref: str) -> object:
    if ref not in TASK_EVIDENCE_FIELDS:
        raise KeyError(ref)
    _, field = ref.split(".", 1)
    return _task_immutable(task).get(field)


def _parse_scope_pattern(value: object) -> tuple[tuple[str, ...], bool] | None:
    if not isinstance(value, str) or not value or value.startswith(("/", "~")):
        return None
    if value.endswith("/") or "\\" in value or "\x00" in value:
        return None
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None
    recursive = parts[-1] == "**"
    literals = parts[:-1] if recursive else parts
    if not literals or any(any(token in part for token in "*?[]") for part in literals):
        return None
    return tuple(literals), recursive


def _scopes_overlap(left: str, right: str) -> bool:
    left_value = _parse_scope_pattern(left)
    right_value = _parse_scope_pattern(right)
    if left_value is None or right_value is None:
        return True
    left_parts, left_recursive = left_value
    right_parts, right_recursive = right_value
    shared = min(len(left_parts), len(right_parts))
    if left_parts[:shared] != right_parts[:shared]:
        return False
    if len(left_parts) == len(right_parts):
        return True
    return left_recursive if len(left_parts) < len(right_parts) else right_recursive


def active_ownership_material(
    target_task: Mapping[str, Any],
    peer_tasks: Sequence[Mapping[str, Any]],
) -> list[dict[str, object]]:
    target_id = _task_immutable(target_task).get("id")
    material: list[dict[str, object]] = []
    for peer in peer_tasks:
        immutable = _task_immutable(peer)
        execution = _task_execution(peer)
        task_id = immutable.get("id")
        if task_id == target_id or execution.get("state") not in ACTIVE_OWNER_STATES:
            continue
        owned_paths = _unique_strings(immutable.get("owned_paths"))
        material.append(
            {
                "task_id": task_id,
                "state": execution.get("state"),
                "owned_paths": sorted(owned_paths) if owned_paths is not None else immutable.get("owned_paths"),
            }
        )
    return sorted(material, key=lambda item: str(item.get("task_id", "")))


def _schema_findings(
    record: object,
    schema_path: Path | None,
    *,
    code_prefix: str = "READINESS",
    schema: object | None = None,
) -> list[Finding]:
    try:
        resolved_schema = (
            schema
            if schema is not None
            else strict_json_loads(
                schema_path.read_text(encoding="utf-8"), str(schema_path)
            )
            if schema_path is not None
            else None
        )
        if resolved_schema is None:
            raise ReadinessError("schema object/path is unavailable")
        checked_json_schema.check_schema(resolved_schema)
        issues = checked_json_schema.validate(record, resolved_schema)
    except (OSError, checked_json_schema.SchemaError, ReadinessError) as exc:
        return [_finding(f"{code_prefix}_SCHEMA_UNAVAILABLE", str(exc))]
    return [
        _finding(f"{code_prefix}_SCHEMA_INVALID", str(issue))
        for issue in issues
    ]


def _base_input_findings(
    task: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    scope: Mapping[str, Any],
    record: Mapping[str, Any],
) -> tuple[list[Finding], dict[str, Mapping[str, Any]]]:
    findings: list[Finding] = []
    immutable = _task_immutable(task)
    scope_kind, task_scope_digest = task_scope_binding(task)
    computed_scope_kind, computed_scope_digest = _scope_digest(scope)
    claimed_scope_digest = _claimed_scope_digest(scope)

    expected_bindings = {
        "run_id": immutable.get("run_id"),
        "task_id": immutable.get("id"),
        "task_contract_digest": immutable.get("task_contract_digest"),
        "spec_snapshot_digest": immutable.get("spec_snapshot_digest"),
        "scope_kind": scope_kind,
        "scope_digest": task_scope_digest,
    }
    for field, expected in expected_bindings.items():
        if record.get(field) != expected:
            findings.append(
                _finding(
                    "READINESS_BINDING_MISMATCH",
                    f"readiness {field} differs from the exact task binding",
                    field=field,
                )
            )
    for field in ("task_contract_digest", "spec_snapshot_digest", "scope_digest"):
        value = record.get(field)
        if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
            findings.append(
                _finding("READINESS_BINDING_INVALID", f"{field} is not a canonical digest", field=field)
            )

    if scope.get("status") != "READY" or scope.get("blockers") != []:
        findings.append(_finding("SCOPE_NOT_READY", "readiness requires a blocker-free READY scope"))
    if computed_scope_kind != scope_kind:
        findings.append(_finding("SCOPE_KIND_MISMATCH", "compiled scope kind differs from task scope_kind"))
    if claimed_scope_digest != computed_scope_digest:
        findings.append(_finding("SCOPE_DIGEST_INVALID", "compiled scope digest does not match canonical content"))
    if task_scope_digest != claimed_scope_digest:
        findings.append(_finding("SCOPE_BINDING_MISMATCH", "task does not bind the supplied compiled scope"))

    snapshot_digest = snapshot.get("snapshot_digest")
    snapshot_material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    if snapshot_digest != canonical_digest(snapshot_material):
        findings.append(_finding("SNAPSHOT_DIGEST_INVALID", "snapshot digest does not match canonical content"))
    if immutable.get("spec_snapshot_digest") != snapshot_digest:
        findings.append(_finding("SNAPSHOT_BINDING_MISMATCH", "task does not bind the supplied snapshot"))
    if scope.get("spec_snapshot_digest") != snapshot_digest:
        findings.append(_finding("SCOPE_SNAPSHOT_MISMATCH", "scope does not bind the supplied snapshot"))

    quality_gates = _object(snapshot.get("quality_gates")) or {}
    dor = _object(quality_gates.get("definition_of_ready")) or {}
    gate_ids = _unique_strings(dor.get("ids"))
    if gate_ids is None or tuple(sorted(gate_ids)) != DOR_IDS:
        findings.append(
            _finding("DOR_CATALOG_INVALID", "snapshot must export exactly DOR-001 through DOR-012")
        )
    if record.get("quality_gate_catalog_digest") != dor.get("digest"):
        findings.append(
            _finding("DOR_CATALOG_BINDING_MISMATCH", "record does not bind the snapshot DoR catalog")
        )

    obligations: dict[str, Mapping[str, Any]] = {}
    raw_obligations = scope.get("obligations")
    if isinstance(raw_obligations, list):
        for obligation in raw_obligations:
            if isinstance(obligation, Mapping) and isinstance(obligation.get("id"), str):
                obligations[str(obligation["id"])] = obligation
    assigned = _unique_strings(immutable.get("obligation_ids"), non_empty=True)
    if assigned is None:
        findings.append(_finding("TASK_OBLIGATIONS_INVALID", "task obligation_ids must be unique and non-empty"))
        assigned = []
    unknown = sorted(set(assigned) - set(obligations))
    if unknown:
        findings.append(
            _finding("TASK_OBLIGATION_UNKNOWN", "task assigns obligations absent from scope", ids=unknown)
        )
    return findings, {identifier: obligations[identifier] for identifier in assigned if identifier in obligations}


def _evidence_findings(
    task: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    assigned_obligations: Mapping[str, Mapping[str, Any]],
    peer_tasks: Sequence[Mapping[str, Any]],
    gate: Mapping[str, Any],
) -> tuple[list[Finding], set[tuple[str, str]]]:
    findings: list[Finding] = []
    resolved: set[tuple[str, str]] = set()
    gate_id = gate.get("gate_id")
    sources = _object(snapshot.get("sources")) or {}
    baseline = {
        item.get("path"): item
        for item in snapshot.get("baseline_artifacts", [])
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    } if isinstance(snapshot.get("baseline_artifacts"), list) else {}
    active_material = active_ownership_material(task, peer_tasks)

    refs = gate.get("evidence_refs")
    if not isinstance(refs, list):
        return [_finding("GATE_EVIDENCE_INVALID", "evidence_refs must be an array", gate_id=gate_id)], resolved
    for evidence in refs:
        if not isinstance(evidence, Mapping):
            findings.append(_finding("GATE_EVIDENCE_INVALID", "evidence ref must be an object", gate_id=gate_id))
            continue
        kind = evidence.get("kind")
        ref = evidence.get("ref")
        claimed_digest = evidence.get("digest")
        expected_digest: object | None = None
        if kind == "TASK_FIELD" and isinstance(ref, str):
            try:
                expected_digest = canonical_digest(_field_value(task, ref))
            except KeyError:
                pass
        elif kind == "SNAPSHOT_SOURCE" and isinstance(ref, str):
            source = _object(sources.get(ref))
            if source is not None:
                expected_digest = source.get("content_digest")
        elif kind == "SCOPE_OBLIGATION" and isinstance(ref, str):
            obligation = assigned_obligations.get(ref)
            if obligation is not None:
                expected_digest = canonical_digest(obligation)
        elif kind == "BASELINE_ARTIFACT" and isinstance(ref, str):
            artifact = _object(baseline.get(ref))
            if artifact is not None:
                expected_digest = artifact.get("digest")
        elif kind == "VERIFICATION_COMMAND" and isinstance(ref, str):
            commands = _unique_strings(_task_immutable(task).get("verification_commands"))
            if commands is not None and ref in commands:
                expected_digest = canonical_digest(ref)
        elif kind == "ACTIVE_OWNERSHIP_SET" and ref == "active-task-ownership":
            expected_digest = canonical_digest(active_material)
        if expected_digest is None:
            findings.append(
                _finding(
                    "GATE_EVIDENCE_UNRESOLVED",
                    "typed evidence does not resolve against the frozen inputs",
                    gate_id=gate_id,
                    ref=ref,
                )
            )
            continue
        if claimed_digest != expected_digest:
            findings.append(
                _finding(
                    "GATE_EVIDENCE_DIGEST_MISMATCH",
                    "typed evidence digest differs from resolved content",
                    gate_id=gate_id,
                    ref=ref,
                )
            )
            continue
        resolved.add((str(kind), str(ref)))
    if ("SNAPSHOT_SOURCE", str(gate_id)) not in resolved:
        findings.append(
            _finding(
                "GATE_DEFINITION_EVIDENCE_MISSING",
                "gate must cite its exact exported canonical definition",
                gate_id=gate_id,
            )
        )
    return findings, resolved


def _require_refs(
    gate_id: str,
    resolved: set[tuple[str, str]],
    requirements: Sequence[tuple[str, str]],
    findings: list[Finding],
) -> None:
    for kind, ref in requirements:
        if (kind, ref) not in resolved:
            findings.append(
                _finding(
                    "GATE_TASK_EVIDENCE_MISSING",
                    f"{gate_id} requires typed {kind} evidence for {ref}",
                    gate_id=gate_id,
                    ref=ref,
                )
            )


def _assertion_claims(gate: Mapping[str, Any]) -> frozenset[str] | None:
    assertion = _object(gate.get("assertion"))
    if assertion is None or assertion.get("status") != "CONFIRMED":
        return None
    claims = _unique_strings(assertion.get("claims"), non_empty=True)
    return frozenset(claims) if claims is not None else None


def _placeholder(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return True
    upper = value.upper()
    return any(token in upper for token in ("REPLACE_WITH", "TODO", "TBD", "UNKNOWN"))


def _assertion_integrity_findings(
    record: Mapping[str, Any],
    gate: Mapping[str, Any],
) -> list[Finding]:
    assertion = _object(gate.get("assertion"))
    if assertion is None:
        return []
    gate_id = gate.get("gate_id")
    findings: list[Finding] = []
    if assertion.get("asserted_by") != record.get("assessed_by"):
        findings.append(
            _finding(
                "GATE_ASSERTOR_MISMATCH",
                "reviewed assertion identity must equal the assessment identity",
                gate_id=gate_id,
            )
        )
    if assertion.get("asserted_at") != record.get("assessed_at"):
        findings.append(
            _finding(
                "GATE_ASSERTION_TIME_MISMATCH",
                "reviewed assertion timestamp must equal the assessment timestamp",
                gate_id=gate_id,
            )
        )
    if _placeholder(assertion.get("statement")):
        findings.append(
            _finding(
                "GATE_ASSERTION_PLACEHOLDER",
                "reviewed assertion must contain a concrete non-placeholder statement",
                gate_id=gate_id,
            )
        )
    return findings


def _gate_semantic_findings(
    task: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    assigned: Mapping[str, Mapping[str, Any]],
    peer_tasks: Sequence[Mapping[str, Any]],
    gate: Mapping[str, Any],
    resolved: set[tuple[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    immutable = _task_immutable(task)
    gate_id = str(gate.get("gate_id"))
    applicable = _unique_strings(immutable.get("applicable_dor_ids")) or []
    expected_status = "PASS" if gate_id in applicable else "NOT_APPLICABLE"
    if gate.get("status") != expected_status:
        findings.append(
            _finding(
                "GATE_STATUS_MISMATCH",
                "gate result does not match the frozen task applicability set",
                gate_id=gate_id,
                expected_status=expected_status,
            )
        )

    claims = _assertion_claims(gate)
    if expected_status == "NOT_APPLICABLE":
        if gate.get("evaluation_mode") != "REVIEWED_ASSERTION" or claims != frozenset({"NOT_APPLICABLE_FOR_TASK"}):
            findings.append(
                _finding(
                    "GATE_EXEMPTION_UNREVIEWED",
                    "non-applicability requires one explicit reviewed justification claim",
                    gate_id=gate_id,
                )
            )
        return findings

    expected_mode = (
        "HYBRID"
        if gate_id == "DOR-010"
        and claims == frozenset({"BOOTSTRAP_SYNTHETIC_SUBSTITUTE"})
        else EXPECTED_MODES[gate_id]
    )
    if gate.get("evaluation_mode") != expected_mode:
        findings.append(
            _finding("GATE_MODE_MISMATCH", f"{gate_id} requires {expected_mode}", gate_id=gate_id)
        )
    required_claims = REQUIRED_CLAIMS.get(gate_id)
    if gate_id == "DOR-004":
        valid = claims == frozenset(
            {"SYNTHETIC_FIXTURES_AVAILABLE", "REAL_DATA_NOT_REQUIRED"}
        )
        if not valid:
            findings.append(
                _finding("GATE_ASSERTION_INCOMPLETE", "DOR-004 requires fixture and real-data disposition claims", gate_id=gate_id)
            )
    elif required_claims is not None and claims != required_claims:
        findings.append(
            _finding("GATE_ASSERTION_INCOMPLETE", "reviewed assertion claims are incomplete or excessive", gate_id=gate_id)
        )
    elif (
        required_claims is None
        and gate.get("assertion") is not None
        and not (
            gate_id == "DOR-010"
            and task_scope_binding(task)[0] == "BOOTSTRAP"
            and immutable.get("work_package") == "WP-00"
            and claims == frozenset({"BOOTSTRAP_SYNTHETIC_SUBSTITUTE"})
        )
    ):
        findings.append(
            _finding("GATE_ASSERTION_UNEXPECTED", "mechanical gate may not be passed by an assertion", gate_id=gate_id)
        )

    fields = {
        field: _unique_strings(immutable.get(field))
        for field in (
            "requirement_ids",
            "acceptance_ids",
            "contract_ids",
            "control_ids",
            "depends_on",
            "inputs",
            "outputs",
            "blocking_decisions",
            "owned_paths",
            "forbidden_paths",
            "verification_commands",
            "evidence_outputs",
        )
    }
    for field, value in fields.items():
        if value is None:
            findings.append(
                _finding("TASK_READINESS_FIELD_INVALID", f"immutable.{field} must be a unique string array", gate_id=gate_id, ref=field)
            )

    if gate_id == "DOR-001":
        for field in ("requirement_ids", "acceptance_ids"):
            if not fields[field]:
                findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", f"{field} must be non-empty", gate_id=gate_id))
        _require_refs(
            gate_id,
            resolved,
            [
                ("TASK_FIELD", "immutable.requirement_ids"),
                ("TASK_FIELD", "immutable.acceptance_ids"),
            ] + [("SCOPE_OBLIGATION", identifier) for identifier in sorted(assigned)],
            findings,
        )
        for identifier in sorted((fields["requirement_ids"] or []) + (fields["acceptance_ids"] or [])):
            _require_refs(gate_id, resolved, [("SNAPSHOT_SOURCE", identifier)], findings)
    elif gate_id == "DOR-002":
        if not fields["inputs"] or not fields["outputs"]:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "inputs and outputs must be non-empty", gate_id=gate_id))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.inputs"), ("TASK_FIELD", "immutable.outputs")], findings)
    elif gate_id == "DOR-003":
        if not fields["acceptance_ids"] or not fields["verification_commands"]:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "acceptance IDs and verification commands must be non-empty", gate_id=gate_id))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.acceptance_ids"), ("TASK_FIELD", "immutable.verification_commands")], findings)
        for command in fields["verification_commands"] or []:
            _require_refs(gate_id, resolved, [("VERIFICATION_COMMAND", command)], findings)
        if task_scope_binding(task)[0] == "BOOTSTRAP":
            required_commands = {
                check.get("command")
                for obligation in assigned.values()
                for check in (
                    obligation.get("acceptance_checks")
                    if isinstance(obligation.get("acceptance_checks"), list)
                    else []
                )
                if isinstance(check, Mapping) and isinstance(check.get("command"), str)
            }
            missing_commands = sorted(required_commands - set(fields["verification_commands"] or []))
            if missing_commands:
                findings.append(
                    _finding(
                        "BOOTSTRAP_ACCEPTANCE_CHECK_MISSING",
                        "task verification commands omit compiled bootstrap acceptance checks",
                        gate_id=gate_id,
                        ids=missing_commands,
                    )
                )
    elif gate_id == "DOR-004":
        if not fields["inputs"]:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "fixture inputs must be listed in the frozen task", gate_id=gate_id))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.inputs")], findings)
    elif gate_id == "DOR-005":
        peer_ids = {
            _task_immutable(peer).get("id")
            for peer in peer_tasks
            if isinstance(_task_immutable(peer).get("id"), str)
        }
        unknown = sorted(set(fields["depends_on"] or []) - peer_ids)
        if unknown:
            findings.append(_finding("DEPENDENCY_OUTSIDE_RUN", "task dependencies are absent from the supplied run task set", gate_id=gate_id, ids=unknown))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.depends_on")], findings)
    elif gate_id == "DOR-006":
        if not fields["requirement_ids"] and not fields["control_ids"]:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "security/privacy constraints need requirement or control bindings", gate_id=gate_id))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.requirement_ids")], findings)
        source_candidates = [
            identifier
            for identifier in (fields["requirement_ids"] or []) + (fields["control_ids"] or [])
            if ("SNAPSHOT_SOURCE", identifier) in resolved
        ]
        if not source_candidates:
            findings.append(
                _finding(
                    "CONSTRAINT_SOURCE_EVIDENCE_MISSING",
                    "DOR-006 must cite at least one task-bound requirement/control source",
                    gate_id=gate_id,
                )
            )
        if task_scope_binding(task)[0] == "BOOTSTRAP":
            _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.referenced_ids")], findings)
    elif gate_id == "DOR-007":
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.requirement_ids")], findings)
    elif gate_id == "DOR-008":
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.blocking_decisions")], findings)
    elif gate_id == "DOR-009":
        baseline_inputs = [item for item in fields["inputs"] or [] if item.startswith("baseline/")]
        if not baseline_inputs:
            findings.append(_finding("BASELINE_INPUT_MISSING", "applicable DOR-009 requires a baseline input in the frozen task", gate_id=gate_id))
        if not any(kind == "BASELINE_ARTIFACT" for kind, _ in resolved):
            findings.append(_finding("BASELINE_EVIDENCE_MISSING", "DOR-009 requires an exact exported baseline artifact", gate_id=gate_id))
        for path in baseline_inputs:
            _require_refs(gate_id, resolved, [("BASELINE_ARTIFACT", path)], findings)
    elif gate_id == "DOR-010":
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.blocking_decisions")], findings)
        questions = _catalog_map(snapshot, "questions")
        decisions = _catalog_map(snapshot, "decisions")
        required_decisions: set[str] = set()
        for obligation in assigned.values():
            decision_ids = _unique_strings(obligation.get("decision_ids"))
            if decision_ids is not None:
                required_decisions.update(decision_ids)
            references = _unique_strings(obligation.get("referenced_ids"))
            if references is not None:
                required_decisions.update(item for item in references if item.startswith(("Q-", "DEC-")))
        declared = set(fields["blocking_decisions"] or [])
        missing = sorted(required_decisions - declared)
        if missing:
            findings.append(_finding("BLOCKING_DECISION_BINDING_MISSING", "task omits scope-required decisions/questions", gate_id=gate_id, ids=missing))
        unresolved: list[str] = []
        for identifier in sorted(declared):
            if identifier.startswith("DEC-"):
                if identifier not in decisions:
                    unresolved.append(identifier)
            elif identifier.startswith("Q-"):
                question = questions.get(identifier)
                if question is None or question.get("status") != "DECIDED" or question.get("decision_id") not in decisions:
                    unresolved.append(identifier)
            else:
                unresolved.append(identifier)
        for identifier in sorted(declared):
            _require_refs(gate_id, resolved, [("SNAPSHOT_SOURCE", identifier)], findings)
        if unresolved:
            scope_kind, _ = task_scope_binding(task)
            bootstrap_exception = (
                scope_kind == "BOOTSTRAP"
                and immutable.get("work_package") == "WP-00"
                and claims == frozenset({"BOOTSTRAP_SYNTHETIC_SUBSTITUTE"})
            )
            if not bootstrap_exception:
                findings.append(_finding("BLOCKING_DECISION_UNRESOLVED", "blocking decisions are not accepted in the snapshot", gate_id=gate_id, ids=unresolved))
        elif gate.get("assertion") is not None:
            findings.append(_finding("GATE_ASSERTION_UNEXPECTED", "DOR-010 assertion is allowed only for the WP-00 synthetic exception", gate_id=gate_id))
    elif gate_id == "DOR-011":
        _require_refs(
            gate_id,
            resolved,
            [
                ("TASK_FIELD", "immutable.owned_paths"),
                ("TASK_FIELD", "immutable.forbidden_paths"),
                ("ACTIVE_OWNERSHIP_SET", "active-task-ownership"),
            ],
            findings,
        )
        owned = fields["owned_paths"] or []
        forbidden = fields["forbidden_paths"] or []
        if not owned:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "owned_paths must be non-empty", gate_id=gate_id))
        invalid = sorted(path for path in owned + forbidden if _parse_scope_pattern(path) is None)
        if invalid:
            findings.append(_finding("OWNERSHIP_SCOPE_INVALID", "ownership scopes are not canonical", gate_id=gate_id, ids=invalid))
        if any(_scopes_overlap(left, right) for left in owned for right in forbidden):
            findings.append(_finding("OWNED_FORBIDDEN_OVERLAP", "task owned and forbidden paths overlap", gate_id=gate_id))
        overlaps: list[str] = []
        target_id = immutable.get("id")
        for peer in peer_tasks:
            peer_immutable = _task_immutable(peer)
            peer_execution = _task_execution(peer)
            if peer_immutable.get("id") == target_id or peer_execution.get("state") not in ACTIVE_OWNER_STATES:
                continue
            peer_owned = _unique_strings(peer_immutable.get("owned_paths")) or []
            if any(_scopes_overlap(left, right) for left in owned for right in peer_owned):
                overlaps.append(str(peer_immutable.get("id")))
        if overlaps:
            findings.append(_finding("ACTIVE_OWNERSHIP_OVERLAP", "task overlaps another active implementation owner", gate_id=gate_id, ids=sorted(set(overlaps))))
    elif gate_id == "DOR-012":
        reviewer_role = immutable.get("reviewer_role")
        if not fields["evidence_outputs"] or reviewer_role not in {"reviewer", "security-reviewer"}:
            findings.append(_finding("DOR_SEMANTIC_CHECK_FAILED", "evidence outputs and a recognized reviewer role are required", gate_id=gate_id))
        _require_refs(gate_id, resolved, [("TASK_FIELD", "immutable.evidence_outputs"), ("TASK_FIELD", "immutable.reviewer_role")], findings)
    return findings


def evaluate_readiness(
    task: object,
    snapshot: object,
    scope: object,
    record: object,
    *,
    peer_tasks: object = (),
    schema_path: Path | None = None,
    task_schema: object | None = None,
    record_schema: object | None = None,
) -> dict[str, Any]:
    """Replay one record and return a deterministic fail-closed report."""

    findings: list[Finding] = []
    task_object = _object(task)
    snapshot_object = _object(snapshot)
    scope_object = _object(scope)
    record_object = _object(record)
    if task_object is None:
        findings.append(_finding("TASK_INVALID", "task must be an object"))
    if snapshot_object is None:
        findings.append(_finding("SNAPSHOT_INVALID", "snapshot must be an object"))
    if scope_object is None:
        findings.append(_finding("SCOPE_INVALID", "scope must be an object"))
    if record_object is None:
        findings.append(_finding("READINESS_RECORD_INVALID", "readiness record must be an object"))
    if not isinstance(peer_tasks, (list, tuple)) or not all(isinstance(item, Mapping) for item in peer_tasks):
        findings.append(_finding("PEER_TASK_SET_INVALID", "peer_tasks must be an object array"))
        normalized_peers: list[Mapping[str, Any]] = []
    else:
        normalized_peers = list(peer_tasks)
    if any(value is None for value in (task_object, snapshot_object, scope_object, record_object)):
        ordered = _ordered(findings)
        return {
            "schema_version": 1,
            "kind": "readiness-validation-report",
            "status": "BLOCKED",
            "readiness_valid": False,
            "state_transition_authorized": False,
            "composite_preflight_required": True,
            "readiness_record_digest": None,
            "task_id": None,
            "findings": ordered,
        }

    assert task_object is not None and snapshot_object is not None
    assert scope_object is not None and record_object is not None
    schema_path = schema_path or ROOT / "automation/schemas/readiness-assessment.schema.json"
    findings.extend(
        _schema_findings(
            task_object,
            ROOT / "automation/schemas/task.schema.json",
            code_prefix="TASK",
            schema=task_schema,
        )
    )
    findings.extend(
        _schema_findings(record_object, schema_path, schema=record_schema)
    )
    if _placeholder(record_object.get("assessed_by")):
        findings.append(
            _finding(
                "READINESS_ASSESSOR_PLACEHOLDER",
                "assessment identity must be concrete and non-placeholder",
            )
        )
    assessed_at = record_object.get("assessed_at")
    if not isinstance(assessed_at, str):
        findings.append(_finding("READINESS_TIMESTAMP_INVALID", "assessed_at must be an RFC3339 UTC timestamp"))
    else:
        try:
            datetime.strptime(assessed_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            findings.append(_finding("READINESS_TIMESTAMP_INVALID", "assessed_at is not a real RFC3339 UTC timestamp"))
    try:
        expected_record_digest = record_digest(record_object)
        if record_object.get("readiness_record_digest") != expected_record_digest:
            findings.append(_finding("READINESS_DIGEST_MISMATCH", "readiness record digest differs from canonical content"))
    except ReadinessError as exc:
        expected_record_digest = None
        findings.append(_finding("READINESS_NOT_CANONICAL", str(exc)))

    try:
        base_findings, assigned = _base_input_findings(
            task_object, snapshot_object, scope_object, record_object
        )
        findings.extend(base_findings)
    except (ReadinessError, TypeError, ValueError) as exc:
        assigned = {}
        findings.append(_finding("READINESS_INPUT_REPLAY_FAILED", str(exc)))

    raw_gates = record_object.get("gate_results")
    gate_rows = [item for item in raw_gates if isinstance(item, Mapping)] if isinstance(raw_gates, list) else []
    gate_ids = [item.get("gate_id") for item in gate_rows]
    missing = sorted(set(DOR_IDS) - {item for item in gate_ids if isinstance(item, str)})
    duplicate = sorted({item for item in gate_ids if isinstance(item, str) and gate_ids.count(item) > 1})
    extra = sorted({item for item in gate_ids if isinstance(item, str)} - set(DOR_IDS))
    if missing:
        findings.append(_finding("DOR_GATE_MISSING", "readiness record omits gates", ids=missing))
    if duplicate:
        findings.append(_finding("DOR_GATE_DUPLICATE", "readiness record repeats gates", ids=duplicate))
    if extra:
        findings.append(_finding("DOR_GATE_UNKNOWN", "readiness record contains unknown gates", ids=extra))
    if gate_ids != list(DOR_IDS):
        findings.append(_finding("DOR_GATE_ORDER_INVALID", "gate results must be ordered DOR-001 through DOR-012"))

    applicable = _unique_strings(_task_immutable(task_object).get("applicable_dor_ids"), non_empty=True)
    if applicable is None or not set(applicable).issubset(DOR_IDS):
        findings.append(_finding("TASK_DOR_APPLICABILITY_INVALID", "task applicable_dor_ids must be a non-empty subset of the frozen catalog"))
        applicable = []
    for mandatory in ("DOR-011", "DOR-012"):
        if mandatory not in applicable:
            findings.append(_finding("TASK_DOR_SAFETY_GATE_MISSING", f"{mandatory} is mandatory for every executable task", gate_id=mandatory))
    immutable = _task_immutable(task_object)
    conditional: set[str] = set()
    dependencies = _unique_strings(immutable.get("depends_on")) or []
    inputs = _unique_strings(immutable.get("inputs")) or []
    blockers = _unique_strings(immutable.get("blocking_decisions")) or []
    if dependencies:
        conditional.add("DOR-005")
    if any(item.startswith("baseline/") for item in inputs):
        conditional.add("DOR-009")
    decision_bindings = set(blockers)
    for obligation in assigned.values():
        for key in ("decision_ids", "referenced_ids"):
            values = _unique_strings(obligation.get(key)) or []
            decision_bindings.update(
                item for item in values if item.startswith(("Q-", "DEC-"))
            )
    if decision_bindings:
        conditional.add("DOR-010")
    for mandatory in sorted(conditional - set(applicable)):
        findings.append(
            _finding(
                "TASK_DOR_CONDITIONAL_GATE_MISSING",
                f"{mandatory} is mandatory for this task's frozen inputs and scope",
                gate_id=mandatory,
            )
        )

    for gate in gate_rows:
        gate_id = gate.get("gate_id")
        if gate_id not in DOR_IDS:
            continue
        evidence_findings, resolved = _evidence_findings(
            task_object,
            snapshot_object,
            assigned,
            normalized_peers,
            gate,
        )
        findings.extend(evidence_findings)
        findings.extend(_assertion_integrity_findings(record_object, gate))
        findings.extend(
            _gate_semantic_findings(
                task_object,
                snapshot_object,
                assigned,
                normalized_peers,
                gate,
                resolved,
            )
        )

    if record_object.get("verdict") != "PASS":
        findings.append(_finding("READINESS_VERDICT_NOT_PASS", "only a PASS readiness record can authorize READY"))
    ordered = _ordered(findings)
    return {
        "schema_version": 1,
        "kind": "readiness-validation-report",
        "status": "PASS" if not ordered else "BLOCKED",
        "readiness_valid": not ordered,
        "state_transition_authorized": False,
        "composite_preflight_required": True,
        "readiness_record_digest": expected_record_digest,
        "task_id": _task_immutable(task_object).get("id"),
        "findings": ordered,
    }


def _load_json_or_markdown(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReadinessError(f"cannot read {path}: {exc}") from exc
    if text.startswith("---\n") and "\n---\n" in text[4:]:
        text, _ = text[4:].split("\n---\n", 1)
    return strict_json_loads(text, str(path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--peer-task", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    try:
        report = evaluate_readiness(
            _load_json_or_markdown(args.task),
            _load_json_or_markdown(args.snapshot),
            _load_json_or_markdown(args.scope),
            _load_json_or_markdown(args.record),
            peer_tasks=[_load_json_or_markdown(path) for path in args.peer_task],
        )
    except ReadinessError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if report["readiness_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "DOR_IDS",
    "ReadinessError",
    "active_ownership_material",
    "canonical_digest",
    "canonical_json",
    "evaluate_readiness",
    "record_digest",
    "strict_json_loads",
    "task_scope_binding",
]
