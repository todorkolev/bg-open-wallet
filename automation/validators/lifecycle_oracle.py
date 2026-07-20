#!/usr/bin/env python3
"""Pure lifecycle-transition validation and final completion oracle.

The functions in this module inspect explicit JSON-compatible objects.  They
do not read Git, the filesystem, clocks, environment variables or agent state,
and they never mutate the supplied objects.  Callers must obtain the facts
from independently validated durable records and Git checks.

This module deliberately does not implement activation.  For PLANNED to READY
it consumes the separate deterministic readiness validator and requires the
exact record digest already pinned by the immutable run manifest.  The
checked-in R0 activation lock remains authoritative.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TASK_STATES = {
    "PLANNED",
    "READY",
    "RUNNING",
    "VERIFYING",
    "REWORK",
    "BLOCKED",
    "DONE",
}
RUN_STATES = {
    "PLANNED",
    "VALIDATED",
    "ACTIVATED",
    "RUNNING",
    "FINAL_VERIFYING",
    "COMPLETE",
    "BLOCKED",
    "ABORTED",
}
TASK_TRANSITIONS = {
    "PLANNED": {"READY", "BLOCKED"},
    "READY": {"RUNNING", "BLOCKED"},
    "RUNNING": {"VERIFYING", "BLOCKED"},
    "VERIFYING": {"DONE", "REWORK", "BLOCKED"},
    "REWORK": {"RUNNING", "BLOCKED"},
    "BLOCKED": set(),
    "DONE": {"REWORK"},
}
RUN_TRANSITIONS = {
    "PLANNED": {"VALIDATED", "BLOCKED", "ABORTED"},
    "VALIDATED": {"ACTIVATED", "BLOCKED", "ABORTED"},
    "ACTIVATED": {"RUNNING", "BLOCKED", "ABORTED"},
    "RUNNING": {"FINAL_VERIFYING", "BLOCKED", "ABORTED"},
    "FINAL_VERIFYING": {"RUNNING", "COMPLETE", "BLOCKED", "ABORTED"},
    "COMPLETE": set(),
    "BLOCKED": set(),
    "ABORTED": set(),
}
# Readiness freezes semantic eligibility for the whole manifest before
# activation; dependency completion gates dispatch, not the READY label.
DEPENDENCY_READY_STATES = {"RUNNING", "VERIFYING", "REWORK", "DONE"}
WRITING_STATES = {"RUNNING"}


Finding = dict[str, Any]


def _finding(code: str, detail: str, **context: object) -> Finding:
    result: Finding = {"code": code, "detail": detail}
    result.update({key: value for key, value in context.items() if value is not None})
    return result


def _ordered(findings: list[Finding]) -> list[Finding]:
    unique = {
        json.dumps(item, sort_keys=True, separators=(",", ":")): item
        for item in findings
    }
    return sorted(
        unique.values(),
        key=lambda item: (
            str(item.get("code", "")),
            str(item.get("task_id", "")),
            str(item.get("gate_id", "")),
            str(item.get("record_id", "")),
            json.dumps(item, sort_keys=True, separators=(",", ":")),
        ),
    )


def _report(kind: str, allowed_key: str, findings: list[Finding], **extra: object) -> dict[str, Any]:
    ordered = _ordered(findings)
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": kind,
        "status": "PASS" if not ordered else "BLOCKED",
        allowed_key: not ordered,
        "state_mutation_authorized": False,
        "caller_fact_bundle_authenticated": False,
        "findings": ordered,
    }
    result.update(extra)
    return result


def _object(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _unique_strings(value: object) -> list[str] | None:
    if (
        not isinstance(value, list)
        or not all(isinstance(item, str) and item for item in value)
        or len(value) != len(set(value))
    ):
        return None
    return list(value)


def _finite_number(value: object) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
    )


def _state_parts(
    value: object,
    label: str,
    findings: list[Finding],
) -> tuple[Mapping[str, Any], Mapping[str, Any], dict[str, Mapping[str, Any]]] | None:
    snapshot = _object(value)
    if snapshot is None:
        findings.append(_finding("STATE_INVALID", f"{label} state must be an object"))
        return None
    run = _object(snapshot.get("run"))
    if run is None:
        findings.append(_finding("RUN_INVALID", f"{label}.run must be an object"))
        return None
    manifest = _object(run.get("manifest"))
    execution = _object(run.get("execution"))
    if manifest is None or execution is None:
        findings.append(
            _finding("RUN_INVALID", f"{label}.run manifest/execution must be objects")
        )
        return None
    raw_tasks = snapshot.get("tasks")
    if not isinstance(raw_tasks, list):
        findings.append(_finding("TASK_SET_INVALID", f"{label}.tasks must be an array"))
        return None
    tasks: dict[str, Mapping[str, Any]] = {}
    for index, raw_task in enumerate(raw_tasks):
        task = _object(raw_task)
        immutable = _object(task.get("immutable")) if task is not None else None
        task_execution = _object(task.get("execution")) if task is not None else None
        task_id = immutable.get("id") if immutable is not None else None
        if (
            task is None
            or immutable is None
            or task_execution is None
            or not isinstance(task_id, str)
            or not task_id
        ):
            findings.append(
                _finding(
                    "TASK_INVALID",
                    f"{label}.tasks[{index}] must contain immutable.id and execution objects",
                )
            )
            continue
        if task_id in tasks:
            findings.append(
                _finding("TASK_DUPLICATE", f"{label} contains duplicate task", task_id=task_id)
            )
            continue
        tasks[task_id] = task
    task_ids = _unique_strings(manifest.get("task_ids"))
    if task_ids is None:
        findings.append(_finding("MANIFEST_TASK_SET_INVALID", f"{label} manifest task_ids is invalid"))
    elif set(task_ids) != set(tasks):
        findings.append(
            _finding(
                "MANIFEST_TASK_SET_MISMATCH",
                f"{label} task records do not exactly equal manifest task_ids",
                missing_task_ids=sorted(set(task_ids) - set(tasks)),
                extra_task_ids=sorted(set(tasks) - set(task_ids)),
            )
        )
    return run, execution, tasks


def _execution(task: Mapping[str, Any]) -> Mapping[str, Any]:
    value = task.get("execution")
    return value if isinstance(value, Mapping) else {}


def _immutable(task: Mapping[str, Any]) -> Mapping[str, Any]:
    value = task.get("immutable")
    return value if isinstance(value, Mapping) else {}


def _fact_records(facts: Mapping[str, Any], key: str, findings: list[Finding]) -> list[Mapping[str, Any]]:
    value = facts.get(key)
    if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
        findings.append(_finding("FACT_SET_INVALID", f"facts.{key} must be an object array"))
        return []
    return list(value)


def _matching(records: Sequence[Mapping[str, Any]], **bindings: object) -> list[Mapping[str, Any]]:
    return [record for record in records if all(record.get(key) == value for key, value in bindings.items())]


def _one_exact(
    records: Sequence[Mapping[str, Any]],
    code: str,
    detail: str,
    findings: list[Finding],
    **bindings: object,
) -> Mapping[str, Any] | None:
    matches = _matching(records, **bindings)
    if len(matches) != 1:
        findings.append(_finding(code, detail, matches=len(matches), **bindings))
        return None
    return matches[0]


def _expected_attempt_id(task: Mapping[str, Any]) -> str | None:
    immutable = _immutable(task)
    execution = _execution(task)
    run_id = immutable.get("run_id")
    task_id = immutable.get("id")
    attempt = execution.get("attempt")
    if not isinstance(run_id, str) or not isinstance(task_id, str) or type(attempt) is not int:
        return None
    return f"{run_id}/{task_id}/{attempt}"


def _attempt_bindings(task: Mapping[str, Any]) -> dict[str, object]:
    """Return the provider-neutral record-v2 tuple for one current attempt."""

    immutable = _immutable(task)
    execution = _execution(task)
    scope_kind = immutable.get("scope_kind")
    scope_digest = immutable.get("scope_digest")
    if scope_kind is None and scope_digest is None:
        scope_kind = "RELEASE"
        scope_digest = immutable.get("release_scope_digest")
    return {
        "run_id": immutable.get("run_id"),
        "task_id": immutable.get("id"),
        "attempt": execution.get("attempt"),
        "attempt_id": execution.get("attempt_id"),
        "task_contract_digest": immutable.get("task_contract_digest"),
        "spec_snapshot_digest": immutable.get("spec_snapshot_digest"),
        "scope_kind": scope_kind,
        "scope_digest": scope_digest,
        "base_commit": execution.get("base_commit"),
        "candidate_commit": execution.get("candidate_commit"),
    }


def _valid_active_attempt(task: Mapping[str, Any], findings: list[Finding]) -> None:
    immutable = _immutable(task)
    execution = _execution(task)
    task_id = immutable.get("id")
    attempt = execution.get("attempt")
    max_attempts = immutable.get("max_attempts")
    expected_id = _expected_attempt_id(task)
    if (
        type(attempt) is not int
        or attempt < 1
        or type(max_attempts) is not int
        or attempt > max_attempts
    ):
        findings.append(
            _finding("TASK_ATTEMPT_INVALID", "active attempt is outside the task budget", task_id=task_id)
        )
    if expected_id is None or execution.get("attempt_id") != expected_id:
        findings.append(
            _finding(
                "ATTEMPT_ID_MISMATCH",
                "attempt_id is not derived from the exact run/task/attempt tuple",
                task_id=task_id,
                expected_attempt_id=expected_id,
            )
        )
    for field in ("base_commit", "branch"):
        if not isinstance(execution.get(field), str) or not execution.get(field):
            findings.append(
                _finding("ACTIVE_ATTEMPT_INCOMPLETE", f"active attempt requires {field}", task_id=task_id)
            )


def _task_state_shape(task: Mapping[str, Any], findings: list[Finding]) -> None:
    immutable = _immutable(task)
    execution = _execution(task)
    task_id = immutable.get("id")
    state = execution.get("state")
    for field in ("task_contract_digest", "spec_snapshot_digest"):
        value = immutable.get(field)
        if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
            findings.append(
                _finding(
                    "TASK_BINDING_INVALID",
                    f"task requires exact {field}",
                    task_id=task_id,
                )
            )
    binding_tuple = _attempt_bindings(task)
    if binding_tuple["scope_kind"] not in {"BOOTSTRAP", "RELEASE"}:
        findings.append(
            _finding("TASK_BINDING_INVALID", "task requires scope_kind", task_id=task_id)
        )
    scope_digest = binding_tuple["scope_digest"]
    if not isinstance(scope_digest, str) or not DIGEST_RE.fullmatch(scope_digest):
        findings.append(
            _finding("TASK_BINDING_INVALID", "task requires exact scope_digest", task_id=task_id)
        )
    if state not in TASK_STATES:
        findings.append(_finding("TASK_STATE_INVALID", "unknown task state", task_id=task_id, state=state))
        return
    attempt = execution.get("attempt")
    max_attempts = immutable.get("max_attempts")
    if type(attempt) is not int or attempt < 0:
        findings.append(_finding("TASK_ATTEMPT_INVALID", "attempt must be non-negative", task_id=task_id))
    elif type(max_attempts) is not int or max_attempts < 1 or attempt > max_attempts:
        findings.append(_finding("TASK_ATTEMPT_INVALID", "task attempt budget is invalid or exceeded", task_id=task_id))
    if state in {"RUNNING", "VERIFYING", "REWORK", "DONE"}:
        _valid_active_attempt(task, findings)
    if state == "BLOCKED" and type(attempt) is int and attempt > 0:
        _valid_active_attempt(task, findings)
    if state in {"VERIFYING", "REWORK", "DONE"}:
        candidate = execution.get("candidate_commit")
        if not isinstance(candidate, str) or not SHA_RE.fullmatch(candidate):
            findings.append(_finding("CANDIDATE_MISSING", f"{state} requires exact candidate commit", task_id=task_id))
    if state in {"PLANNED", "READY"}:
        inactive_fields = (
            "attempt_id",
            "base_commit",
            "branch",
            "candidate_commit",
            "review_verdict",
            "integration_commit",
        )
        if attempt != 0 or any(execution.get(field) is not None for field in inactive_fields) or execution.get("evidence"):
            findings.append(
                _finding(
                    "INACTIVE_TASK_CONTAMINATED",
                    f"{state} may not contain attempt/result state",
                    task_id=task_id,
                )
            )
    if state == "RUNNING" and any(
        execution.get(field) is not None
        for field in ("candidate_commit", "review_verdict", "integration_commit")
    ):
        findings.append(
            _finding(
                "RUNNING_TASK_CONTAMINATED",
                "RUNNING may not pre-record candidate, review or integration",
                task_id=task_id,
            )
        )
    if state == "VERIFYING" and any(
        execution.get(field) is not None
        for field in ("review_verdict", "integration_commit")
    ):
        findings.append(
            _finding(
                "VERIFYING_STATE_CONTAMINATED",
                "VERIFYING may not pre-record review or integration",
                task_id=task_id,
            )
        )
    if state == "REWORK" and execution.get("review_verdict") != "REWORK":
        findings.append(_finding("REWORK_WITHOUT_VERDICT", "REWORK requires reviewer REWORK", task_id=task_id))
    if state == "DONE":
        if execution.get("review_verdict") != "PASS":
            findings.append(_finding("DONE_WITHOUT_PASS", "DONE requires reviewer PASS", task_id=task_id))
        integration = execution.get("integration_commit")
        if not isinstance(integration, str) or not SHA_RE.fullmatch(integration):
            findings.append(_finding("INTEGRATION_MISSING", "DONE requires integration commit", task_id=task_id))
    if state == "BLOCKED" and (
        not isinstance(execution.get("failure_class"), str)
        or not execution.get("failure_class")
        or not isinstance(execution.get("failure_details"), str)
        or not execution.get("failure_details")
    ):
        findings.append(_finding("BLOCKER_UNCLASSIFIED", "BLOCKED requires failure class and details", task_id=task_id))
    if state == "BLOCKED" and execution.get("candidate_commit") is not None:
        candidate = execution.get("candidate_commit")
        if not isinstance(candidate, str) or not SHA_RE.fullmatch(candidate):
            findings.append(_finding("CANDIDATE_INVALID", "recorded blocked candidate must be an exact commit", task_id=task_id))


def _run_state_shape(run: Mapping[str, Any], findings: list[Finding]) -> None:
    manifest = _object(run.get("manifest")) or {}
    execution = _object(run.get("execution")) or {}
    state = execution.get("state")
    if state not in RUN_STATES:
        findings.append(_finding("RUN_STATE_INVALID", "unknown run state", state=state))
    attempts = execution.get("attempts_used")
    maximum = manifest.get("max_attempts_total")
    if type(attempts) is not int or attempts < 0 or type(maximum) is not int or maximum < 1:
        findings.append(_finding("RUN_ATTEMPT_BUDGET_INVALID", "run attempt budget is invalid"))
    elif attempts > maximum:
        findings.append(_finding("RUN_ATTEMPT_BUDGET_EXHAUSTED", "run attempt budget is exceeded"))
    cost = execution.get("cost_units_used")
    max_cost = manifest.get("max_cost_units")
    if not _finite_number(cost) or cost < 0 or not _finite_number(max_cost) or max_cost < 0:
        findings.append(_finding("RUN_COST_BUDGET_INVALID", "run cost budget is invalid"))
    elif cost > max_cost:
        findings.append(_finding("RUN_COST_BUDGET_EXHAUSTED", "run cost budget is exceeded"))
    if state == "COMPLETE":
        final_commit = execution.get("final_commit")
        if not isinstance(final_commit, str) or not SHA_RE.fullmatch(final_commit):
            findings.append(_finding("FINAL_COMMIT_MISSING", "COMPLETE requires an exact final commit"))
    if state in {"BLOCKED", "ABORTED"} and (
        not isinstance(execution.get("failure_class"), str) or not execution.get("failure_class")
    ):
        findings.append(_finding("RUN_FAILURE_UNCLASSIFIED", f"{state} requires failure_class"))


def _scope_parts(scope: str) -> tuple[tuple[str, ...], bool] | None:
    if not scope or scope.startswith(("/", "~")) or "\\" in scope:
        return None
    parts = scope.split("/")
    recursive = parts[-1] == "**"
    if recursive:
        parts = parts[:-1]
    if not parts or any(part in {"", ".", "..", "**"} for part in parts):
        return None
    return tuple(parts), recursive


def _scopes_overlap(left: str, right: str) -> bool:
    left_scope = _scope_parts(left)
    right_scope = _scope_parts(right)
    if left_scope is None or right_scope is None:
        return True
    left_parts, left_recursive = left_scope
    right_parts, right_recursive = right_scope
    if left_recursive and right_recursive:
        shorter = min(len(left_parts), len(right_parts))
        return left_parts[:shorter] == right_parts[:shorter]
    if left_recursive:
        return right_parts[: len(left_parts)] == left_parts
    if right_recursive:
        return left_parts[: len(right_parts)] == right_parts
    return left_parts == right_parts


def _dependency_and_overlap_findings(tasks: Mapping[str, Mapping[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for task_id in sorted(tasks):
        task = tasks[task_id]
        immutable = _immutable(task)
        state = _execution(task).get("state")
        dependencies = _unique_strings(immutable.get("depends_on"))
        if dependencies is None:
            findings.append(_finding("DEPENDENCIES_INVALID", "depends_on must be a unique string array", task_id=task_id))
            continue
        unknown = sorted(set(dependencies) - set(tasks))
        if unknown:
            findings.append(
                _finding("DEPENDENCY_OUTSIDE_RUN", "dependency is outside the manifest task set", task_id=task_id, dependency_task_ids=unknown)
            )
        if state in DEPENDENCY_READY_STATES:
            incomplete = sorted(
                dependency
                for dependency in dependencies
                if dependency in tasks and _execution(tasks[dependency]).get("state") != "DONE"
            )
            if incomplete:
                findings.append(
                    _finding("DEPENDENCY_NOT_DONE", "task is ready/active/accepted before dependencies are DONE", task_id=task_id, dependency_task_ids=incomplete)
                )

    writers = [
        (task_id, task)
        for task_id, task in sorted(tasks.items())
        if _execution(task).get("state") in WRITING_STATES
    ]
    for index, (left_id, left) in enumerate(writers):
        left_scopes = _unique_strings(_immutable(left).get("owned_paths"))
        if left_scopes is None:
            findings.append(_finding("OWNED_PATHS_INVALID", "owned_paths must be a unique string array", task_id=left_id))
            continue
        for right_id, right in writers[index + 1 :]:
            right_scopes = _unique_strings(_immutable(right).get("owned_paths"))
            if right_scopes is None:
                findings.append(_finding("OWNED_PATHS_INVALID", "owned_paths must be a unique string array", task_id=right_id))
                continue
            overlaps = sorted(
                {f"{left_scope} <> {right_scope}" for left_scope in left_scopes for right_scope in right_scopes if _scopes_overlap(left_scope, right_scope)}
            )
            if overlaps:
                findings.append(
                    _finding("ACTIVE_WRITE_SCOPE_OVERLAP", "simultaneously RUNNING tasks have overlapping write scope", task_id=left_id, other_task_id=right_id, overlaps=overlaps)
                )
    return findings


def _result_for_task(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
    findings: list[Finding],
) -> Mapping[str, Any] | None:
    immutable = _immutable(task)
    execution = _execution(task)
    results = _fact_records(facts, "results", findings)
    task_results = _matching(results, run_id=immutable.get("run_id"), task_id=immutable.get("id"))
    exact_bindings = _attempt_bindings(task)
    exact = _matching(task_results, **exact_bindings)
    stale = len(task_results) - len(exact)
    if stale and not exact:
        findings.append(
            _finding("STALE_RESULT_REJECTED", "result does not bind the current exact attempt", task_id=immutable.get("id"), stale_records=stale)
        )
    if len(exact) != 1:
        findings.append(
            _finding("CURRENT_RESULT_MISSING", "exactly one current result is required", task_id=immutable.get("id"), matches=len(exact))
        )
        return None
    return exact[0]


def _review_for_task(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
    findings: list[Finding],
) -> Mapping[str, Any] | None:
    immutable = _immutable(task)
    execution = _execution(task)
    reviews = _fact_records(facts, "reviews", findings)
    bindings = _attempt_bindings(task)
    bindings["reviewer_role"] = immutable.get("reviewer_role")
    return _one_exact(
        reviews,
        "CURRENT_REVIEW_MISSING",
        "exactly one review bound to the current candidate is required",
        findings,
        **bindings,
    )


def _verification_findings(
    task: Mapping[str, Any],
    result: Mapping[str, Any],
) -> list[Finding]:
    task_id = _immutable(task).get("id")
    required = _unique_strings(_immutable(task).get("verification_commands"))
    verification = result.get("verification")
    if required is None or not isinstance(verification, list) or not all(isinstance(item, Mapping) for item in verification):
        return [_finding("VERIFICATION_INVALID", "verification records or required commands are invalid", task_id=task_id)]
    passed = {
        item.get("command")
        for item in verification
        if isinstance(item.get("command"), str) and item.get("exit_code") == 0
    }
    missing = sorted(set(required) - passed)
    if missing:
        return [_finding("VERIFICATION_NOT_GREEN", "required commands did not all pass", task_id=task_id, commands=missing)]
    return []


def _evidence_findings(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
    result: Mapping[str, Any],
    review: Mapping[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    immutable = _immutable(task)
    execution = _execution(task)
    task_id = immutable.get("id")
    refs = _unique_strings(execution.get("evidence"))
    result_refs = _unique_strings(result.get("evidence"))
    review_refs = _unique_strings(review.get("evidence"))
    required_outputs = _unique_strings(immutable.get("evidence_outputs"))
    if refs is None or result_refs is None or review_refs is None or required_outputs is None:
        return [_finding("EVIDENCE_REFS_INVALID", "evidence references must be unique string arrays", task_id=task_id)]
    required_refs = set(result_refs) | set(review_refs)
    if not required_refs.issubset(refs):
        findings.append(
            _finding("EVIDENCE_NOT_DURABLE", "result/review evidence is not recorded on the task", task_id=task_id, evidence_ids=sorted(required_refs - set(refs)))
        )

    evidence = _fact_records(facts, "evidence", findings)
    for record_id in refs:
        record = _one_exact(
            evidence,
            "EVIDENCE_RECORD_MISSING",
            "task evidence reference must resolve exactly once",
            findings,
            record_id=record_id,
        )
        if record is None:
            continue
        bindings = _attempt_bindings(task)
        mismatches = sorted(
            key for key, expected in bindings.items() if record.get(key) != expected
        )
        if mismatches:
            findings.append(_finding("EVIDENCE_BINDING_MISMATCH", "evidence record differs from the exact current attempt tuple", task_id=task_id, record_id=record_id, fields=mismatches))
        if record.get("subject_commit") not in {execution.get("candidate_commit"), execution.get("integration_commit")}:
            findings.append(_finding("EVIDENCE_BINDING_MISMATCH", "evidence record is not bound to the accepted candidate/integration", task_id=task_id, record_id=record_id))
        if record.get("exit_code") != 0:
            findings.append(_finding("EVIDENCE_NOT_GREEN", "evidence command did not pass", task_id=task_id, record_id=record_id))

    bindings = _fact_records(facts, "evidence_bindings", findings)
    for output_id in required_outputs:
        exact_binding = _attempt_bindings(task)
        exact_binding.update({"output_id": output_id})
        binding = _one_exact(
            bindings,
            "REQUIRED_EVIDENCE_MISSING",
            "required evidence output must have one exact binding",
            findings,
            **exact_binding,
        )
        if binding is None:
            continue
        record_id = binding.get("record_id")
        if record_id not in refs or binding.get("subject_commit") not in {execution.get("candidate_commit"), execution.get("integration_commit")}:
            findings.append(_finding("REQUIRED_EVIDENCE_UNBOUND", "required output is not bound to durable accepted evidence", task_id=task_id, output_id=output_id))
        if len(_matching(evidence, record_id=record_id)) != 1:
            findings.append(_finding("REQUIRED_EVIDENCE_UNBOUND", "required output references unavailable evidence", task_id=task_id, output_id=output_id))
    return findings


def _task_done_gate_findings(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
) -> list[Finding]:
    """Require exact green evidence for every frozen task-level DoD gate."""

    findings: list[Finding] = []
    immutable = _immutable(task)
    execution = _execution(task)
    task_id = immutable.get("id")
    applicable = _unique_strings(immutable.get("applicable_dod_ids"))
    if applicable is None or not applicable:
        return [
            _finding(
                "TASK_DOD_SET_INVALID",
                "applicable_dod_ids must be a non-empty unique gate set",
                task_id=task_id,
            )
        ]

    gate_records = _fact_records(facts, "task_done_gates", findings)
    evidence_records = _fact_records(facts, "evidence", findings)
    for gate_id in applicable:
        bindings = _attempt_bindings(task)
        bindings["gate_id"] = gate_id
        gate = _one_exact(
            gate_records,
            "TASK_DOD_GATE_MISSING",
            "every applicable task-level DoD gate requires one exact result",
            findings,
            **bindings,
        )
        if gate is None:
            continue
        if gate.get("schema_version") != 1 or gate.get("kind") != "task-done-gate":
            findings.append(
                _finding(
                    "TASK_DOD_RECORD_INVALID",
                    "task-level DoD gate requires the canonical record kind and schema version",
                    task_id=task_id,
                    gate_id=gate_id,
                )
            )
        if gate.get("status") != "PASS":
            findings.append(
                _finding(
                    "TASK_DOD_GATE_NOT_GREEN",
                    "task-level DoD gate did not pass",
                    task_id=task_id,
                    gate_id=gate_id,
                )
            )
        subject_commit = gate.get("subject_commit")
        if subject_commit not in {
            execution.get("candidate_commit"),
            execution.get("integration_commit"),
        }:
            findings.append(
                _finding(
                    "TASK_DOD_SUBJECT_INVALID",
                    "task-level DoD gate is not bound to the accepted candidate or integration commit",
                    task_id=task_id,
                    gate_id=gate_id,
                )
            )
        evidence_ids = _unique_strings(gate.get("evidence_ids"))
        if evidence_ids is None or not evidence_ids:
            findings.append(
                _finding(
                    "TASK_DOD_EVIDENCE_MISSING",
                    "task-level DoD gate requires durable evidence",
                    task_id=task_id,
                    gate_id=gate_id,
                )
            )
            continue
        for record_id in evidence_ids:
            evidence = _one_exact(
                evidence_records,
                "EVIDENCE_RECORD_MISSING",
                "task-level DoD evidence must resolve exactly once",
                findings,
                record_id=record_id,
            )
            if evidence is None:
                continue
            mismatches = sorted(
                key
                for key, expected in _attempt_bindings(task).items()
                if evidence.get(key) != expected
            )
            if (
                mismatches
                or evidence.get("subject_commit") != subject_commit
                or evidence.get("exit_code") != 0
            ):
                findings.append(
                    _finding(
                        "TASK_DOD_EVIDENCE_INVALID",
                        "task-level DoD evidence must be green and bound to the exact attempt and subject commit",
                        task_id=task_id,
                        gate_id=gate_id,
                        record_id=record_id,
                        fields=mismatches,
                    )
                )
    return findings


def _task_closure_findings(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
    *,
    final_commit: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    immutable = _immutable(task)
    execution = _execution(task)
    task_id = immutable.get("id")
    result = _result_for_task(task, facts, findings)
    review = _review_for_task(task, facts, findings)
    if result is not None:
        if result.get("requested_outcome") != "READY_FOR_REVIEW":
            findings.append(_finding("RESULT_NOT_REVIEWABLE", "accepted task result must request review", task_id=task_id))
        findings.extend(_verification_findings(task, result))
    if review is not None and review.get("verdict") != "PASS":
        findings.append(_finding("REVIEW_NOT_PASS", "accepted task requires exact reviewer PASS", task_id=task_id, verdict=review.get("verdict")))

    integrations = _fact_records(facts, "integrations", findings)
    integration_binding = _attempt_bindings(task)
    integration_binding["integration_commit"] = execution.get("integration_commit")
    integration = _one_exact(
        integrations,
        "INTEGRATION_BINDING_MISSING",
        "accepted candidate must have one exact integration binding",
        findings,
        **integration_binding,
    )
    if final_commit is not None and integration is not None:
        ancestors = _unique_strings(facts.get("final_commit_ancestors"))
        if ancestors is None:
            findings.append(_finding("FINAL_ANCESTRY_INVALID", "final_commit_ancestors must be a unique commit list"))
        elif execution.get("integration_commit") not in ancestors and execution.get("integration_commit") != final_commit:
            findings.append(_finding("INTEGRATION_NOT_IN_FINAL", "task integration is not included in final commit", task_id=task_id))
    if result is not None and review is not None:
        findings.extend(_evidence_findings(task, facts, result, review))
    findings.extend(_task_done_gate_findings(task, facts))
    return findings


def _recovery_actions(tasks: Mapping[str, Mapping[str, Any]], facts: Mapping[str, Any]) -> list[dict[str, str]]:
    results = facts.get("results") if isinstance(facts.get("results"), list) else []
    reviews = facts.get("reviews") if isinstance(facts.get("reviews"), list) else []
    actions: list[dict[str, str]] = []
    for task_id, task in sorted(tasks.items()):
        state = _execution(task).get("state")
        if state == "RUNNING":
            current = [
                item
                for item in results
                if isinstance(item, Mapping)
                and item.get("run_id") == _immutable(task).get("run_id")
                and item.get("task_id") == task_id
                and item.get("attempt_id") == _execution(task).get("attempt_id")
            ]
            action = "RECONCILE_CURRENT_RESULT" if current else "RESUME_OR_RETRY_WORKER"
            actions.append({"task_id": task_id, "action": action})
        elif state == "VERIFYING":
            current = [
                item
                for item in reviews
                if isinstance(item, Mapping)
                and item.get("run_id") == _immutable(task).get("run_id")
                and item.get("task_id") == task_id
                and item.get("attempt_id") == _execution(task).get("attempt_id")
                and item.get("candidate_commit") == _execution(task).get("candidate_commit")
            ]
            action = "RECONCILE_CURRENT_REVIEW" if current else "RESUME_OR_RETRY_REVIEWER"
            actions.append({"task_id": task_id, "action": action})
    return actions


def _task_transition_findings(
    previous: Mapping[str, Any],
    proposed: Mapping[str, Any],
    facts: Mapping[str, Any],
    *,
    readiness_record_digest: object = None,
    peer_tasks: Sequence[Mapping[str, Any]] = (),
) -> list[Finding]:
    findings: list[Finding] = []
    immutable = _immutable(proposed)
    task_id = immutable.get("id")
    old = _execution(previous)
    new = _execution(proposed)
    old_state = old.get("state")
    new_state = new.get("state")
    if old_state == new_state:
        if old != new:
            findings.append(_finding("TASK_SELF_TRANSITION_MUTATES", "same-state checkpoint may not mutate execution state", task_id=task_id))
        return findings
    if old_state not in TASK_TRANSITIONS or new_state not in TASK_TRANSITIONS.get(str(old_state), set()):
        findings.append(_finding("TASK_TRANSITION_ILLEGAL", "task state transition is not legal", task_id=task_id, previous_state=old_state, proposed_state=new_state))
        return findings

    if old.get("readiness_record_digest") != new.get("readiness_record_digest"):
        findings.append(
            _finding(
                "READINESS_BINDING_MUTATED",
                "manifest-pinned readiness digest is immutable across task transitions",
                task_id=task_id,
            )
        )
    if (old_state, new_state) == ("PLANNED", "READY"):
        if (
            not isinstance(readiness_record_digest, str)
            or not DIGEST_RE.fullmatch(readiness_record_digest)
        ):
            findings.append(
                _finding(
                    "READINESS_MANIFEST_BINDING_MISSING",
                    "run manifest must pin one readiness record digest for the task",
                    task_id=task_id,
                )
            )
        elif new.get("readiness_record_digest") != readiness_record_digest:
            findings.append(
                _finding(
                    "READINESS_TASK_BINDING_MISMATCH",
                    "task execution does not reference its manifest-pinned readiness record",
                    task_id=task_id,
                )
            )
        else:
            findings.extend(
                _planned_to_ready_findings(
                    proposed,
                    facts,
                    readiness_record_digest,
                    peer_tasks,
                )
            )

    old_attempt = old.get("attempt")
    new_attempt = new.get("attempt")
    starts_attempt = (old_state, new_state) in {("READY", "RUNNING"), ("REWORK", "RUNNING")}
    if starts_attempt:
        if type(old_attempt) is not int or type(new_attempt) is not int or new_attempt != old_attempt + 1:
            findings.append(_finding("ATTEMPT_NOT_MONOTONIC", "dispatch must increment attempt exactly once", task_id=task_id))
        for field in ("candidate_commit", "review_verdict", "integration_commit"):
            if new.get(field) is not None:
                findings.append(_finding("NEW_ATTEMPT_NOT_CLEAN", f"new attempt must clear {field}", task_id=task_id))
        if new.get("evidence") != []:
            findings.append(_finding("NEW_ATTEMPT_NOT_CLEAN", "new attempt must clear evidence refs", task_id=task_id))
    elif old_attempt != new_attempt:
        findings.append(_finding("ATTEMPT_CHANGED_OUTSIDE_DISPATCH", "attempt may change only when entering RUNNING", task_id=task_id))
    if not starts_attempt:
        for field in ("attempt_id", "base_commit", "branch"):
            if old.get(field) != new.get(field):
                findings.append(
                    _finding(
                        "ATTEMPT_BINDING_MUTATED",
                        f"{field} changed outside new-attempt dispatch",
                        task_id=task_id,
                    )
                )
        candidate_change_allowed = (old_state, new_state) == ("RUNNING", "VERIFYING")
        if not candidate_change_allowed and old.get("candidate_commit") != new.get("candidate_commit"):
            findings.append(
                _finding(
                    "CANDIDATE_BINDING_MUTATED",
                    "candidate changed outside RUNNING to VERIFYING",
                    task_id=task_id,
                )
            )

    if (old_state, new_state) == ("RUNNING", "VERIFYING"):
        if old.get("candidate_commit") is not None:
            findings.append(
                _finding(
                    "CANDIDATE_ALREADY_PRESENT",
                    "RUNNING checkpoint must not already contain a candidate",
                    task_id=task_id,
                )
            )
        if new.get("review_verdict") is not None or new.get("integration_commit") is not None:
            findings.append(
                _finding(
                    "VERIFYING_STATE_CONTAMINATED",
                    "VERIFYING may not pre-record review or integration",
                    task_id=task_id,
                )
            )
        result = _result_for_task(proposed, facts, findings)
        if result is not None and result.get("requested_outcome") != "READY_FOR_REVIEW":
            findings.append(_finding("RESULT_NOT_REVIEWABLE", "VERIFYING requires READY_FOR_REVIEW result", task_id=task_id))
    if old_state == "VERIFYING" and new_state in {"DONE", "REWORK", "BLOCKED"}:
        review = _review_for_task(proposed, facts, findings)
        expected = {"DONE": "PASS", "REWORK": "REWORK", "BLOCKED": "BLOCKED"}[str(new_state)]
        if review is not None and review.get("verdict") != expected:
            findings.append(_finding("REVIEW_VERDICT_MISMATCH", "review verdict does not authorize proposed state", task_id=task_id, expected_verdict=expected, observed_verdict=review.get("verdict")))
        if new.get("review_verdict") != expected:
            findings.append(_finding("RECORDED_VERDICT_MISMATCH", "task execution verdict does not match transition", task_id=task_id, expected_verdict=expected))
    if (old_state, new_state) == ("DONE", "REWORK"):
        review = _review_for_task(proposed, facts, findings)
        if review is not None and review.get("verdict") != "REWORK":
            findings.append(_finding("REVIEW_VERDICT_MISMATCH", "final verification must explicitly authorize REWORK", task_id=task_id, expected_verdict="REWORK", observed_verdict=review.get("verdict")))
    if new_state == "DONE":
        findings.extend(_task_closure_findings(proposed, facts))
    if new_state == "BLOCKED" and old_state == "RUNNING":
        results = _fact_records(facts, "results", findings)
        blocker = _one_exact(
            results,
            "BLOCKING_RESULT_MISSING",
            "worker BLOCKED transition requires one exact current blocking result",
            findings,
            run_id=immutable.get("run_id"),
            task_id=task_id,
            attempt=old.get("attempt"),
            attempt_id=old.get("attempt_id"),
            base_commit=old.get("base_commit"),
            requested_outcome="BLOCKED",
        )
        if blocker is not None and not isinstance(blocker.get("blocker"), Mapping):
            findings.append(_finding("BLOCKING_RESULT_INVALID", "blocking result requires blocker details", task_id=task_id))
    return findings


def _planned_to_ready_findings(
    task: Mapping[str, Any],
    facts: Mapping[str, Any],
    expected_digest: str,
    peer_tasks: Sequence[Mapping[str, Any]],
) -> list[Finding]:
    """Require one exact, fully replayed manifest-pinned readiness record."""

    findings: list[Finding] = []
    immutable = _immutable(task)
    scope_kind, scope_digest = (
        (immutable.get("scope_kind"), immutable.get("scope_digest"))
        if "scope_kind" in immutable or "scope_digest" in immutable
        else ("RELEASE", immutable.get("release_scope_digest"))
    )
    raw_records = _fact_records(facts, "readiness_records", findings)
    matches = [
        record
        for record in raw_records
        if record.get("readiness_record_digest") == expected_digest
        and record.get("run_id") == immutable.get("run_id")
        and record.get("task_id") == immutable.get("id")
        and record.get("task_contract_digest") == immutable.get("task_contract_digest")
        and record.get("spec_snapshot_digest") == immutable.get("spec_snapshot_digest")
        and record.get("scope_kind") == scope_kind
        and record.get("scope_digest") == scope_digest
    ]
    if len(matches) != 1:
        findings.append(
            _finding(
                "READINESS_RECORD_MISSING" if not matches else "READINESS_RECORD_NOT_UNIQUE",
                "PLANNED to READY requires exactly one record with the manifest-pinned binding tuple",
                task_id=immutable.get("id"),
                matches=len(matches),
                readiness_record_digest=expected_digest,
            )
        )
        return findings

    snapshots = _fact_records(facts, "spec_snapshots", findings)
    snapshot_matches = [
        snapshot
        for snapshot in snapshots
        if snapshot.get("snapshot_digest") == immutable.get("spec_snapshot_digest")
    ]
    scopes = _fact_records(facts, "scopes", findings)
    scope_matches = [
        scope
        for scope in scopes
        if (
            scope.get("bootstrap_scope_digest")
            if scope_kind == "BOOTSTRAP"
            else scope.get("release_scope_digest")
        )
        == scope_digest
    ]
    if len(snapshot_matches) != 1:
        findings.append(
            _finding(
                "READINESS_SNAPSHOT_NOT_UNIQUE",
                "readiness replay requires exactly one exact exported snapshot",
                task_id=immutable.get("id"),
                matches=len(snapshot_matches),
            )
        )
    if len(scope_matches) != 1:
        findings.append(
            _finding(
                "READINESS_SCOPE_NOT_UNIQUE",
                "readiness replay requires exactly one exact compiled scope",
                task_id=immutable.get("id"),
                matches=len(scope_matches),
            )
        )
    if len(snapshot_matches) != 1 or len(scope_matches) != 1:
        return findings

    try:
        try:
            from . import readiness as readiness_validator
        except ImportError:
            import readiness as readiness_validator  # type: ignore[no-redef]
        report = readiness_validator.evaluate_readiness(
            task,
            snapshot_matches[0],
            scope_matches[0],
            matches[0],
            peer_tasks=list(peer_tasks),
        )
    except (ImportError, RuntimeError, TypeError, ValueError) as exc:
        findings.append(
            _finding(
                "READINESS_REPLAY_FAILED",
                f"deterministic readiness replay failed closed: {exc}",
                task_id=immutable.get("id"),
            )
        )
        return findings
    if not report.get("readiness_valid") or report.get("status") != "PASS":
        for item in report.get("findings", []):
            if isinstance(item, Mapping):
                finding = dict(item)
                finding.setdefault("task_id", immutable.get("id"))
                finding["code"] = "READINESS_" + str(finding.get("code", "INVALID"))
                findings.append(finding)
        if not report.get("findings"):
            findings.append(
                _finding(
                    "READINESS_NOT_PASS",
                    "deterministic readiness replay did not return PASS",
                    task_id=immutable.get("id"),
                )
            )
    return findings


def _run_transition_findings(
    previous_run: Mapping[str, Any],
    proposed_run: Mapping[str, Any],
    proposed_tasks: Mapping[str, Mapping[str, Any]],
) -> list[Finding]:
    findings: list[Finding] = []
    old = _object(previous_run.get("execution")) or {}
    new = _object(proposed_run.get("execution")) or {}
    old_state = old.get("state")
    new_state = new.get("state")
    if old_state != new_state:
        findings.append(
            _finding(
                "R0_RUN_TRANSITION_LOCKED",
                "R0 exposes lifecycle evaluation read-only but implements no run state-transition authority",
                previous_state=old_state,
                proposed_state=new_state,
            )
        )
    if old_state != new_state and (
        old_state not in RUN_TRANSITIONS
        or new_state not in RUN_TRANSITIONS.get(str(old_state), set())
    ):
        findings.append(_finding("RUN_TRANSITION_ILLEGAL", "run state transition is not legal", previous_state=old_state, proposed_state=new_state))

    task_states = {task_id: _execution(task).get("state") for task_id, task in proposed_tasks.items()}
    if new_state in {"VALIDATED", "ACTIVATED"}:
        non_ready = sorted(task_id for task_id, state in task_states.items() if state != "READY")
        if non_ready:
            findings.append(_finding("RUN_TASKS_NOT_READY", f"{new_state} requires every task READY", task_ids=non_ready))
    if new_state in {"FINAL_VERIFYING", "COMPLETE"}:
        non_done = sorted(task_id for task_id, state in task_states.items() if state != "DONE")
        if non_done:
            findings.append(_finding("RUN_TASKS_NOT_DONE", f"{new_state} requires every task DONE", task_ids=non_done))
    if new_state in {"BLOCKED", "ABORTED"}:
        residual = _unique_strings(new.get("residual_tasks"))
        if residual is None or (new_state == "BLOCKED" and not residual):
            findings.append(_finding("RUN_RESIDUAL_INVALID", f"{new_state} requires an exact residual task list"))
        elif not set(residual).issubset(proposed_tasks):
            findings.append(_finding("RUN_RESIDUAL_INVALID", "residual_tasks contains tasks outside the manifest"))
    return findings


def evaluate_completion(state: object, facts: object) -> dict[str, Any]:
    """Return whether one exact FINAL_VERIFYING/COMPLETE state may be COMPLETE."""

    findings: list[Finding] = []
    parts = _state_parts(state, "candidate", findings)
    fact_object = _object(facts)
    if fact_object is None:
        findings.append(_finding("FACTS_INVALID", "facts must be an object"))
        fact_object = {}
    if parts is None:
        return _report("completion-oracle-report", "completion_allowed", findings)
    run, run_execution, tasks = parts
    _run_state_shape(run, findings)
    for task in tasks.values():
        _task_state_shape(task, findings)
    findings.extend(_dependency_and_overlap_findings(tasks))

    if run_execution.get("state") not in {"FINAL_VERIFYING", "COMPLETE"}:
        findings.append(_finding("RUN_NOT_FINAL_VERIFYING", "completion may be assessed only from FINAL_VERIFYING/COMPLETE"))
    final_commit = run_execution.get("final_commit")
    if not isinstance(final_commit, str) or not SHA_RE.fullmatch(final_commit):
        findings.append(_finding("FINAL_COMMIT_MISSING", "completion requires exact final commit"))
        final_commit = None

    non_done = sorted(task_id for task_id, task in tasks.items() if _execution(task).get("state") != "DONE")
    if non_done:
        findings.append(_finding("TASK_CLOSURE_INCOMPLETE", "100% of manifest tasks must be DONE", task_ids=non_done))

    manifest_obligations = _unique_strings(fact_object.get("manifest_obligation_ids"))
    if manifest_obligations is None:
        findings.append(_finding("MANIFEST_OBLIGATIONS_INVALID", "facts must contain the exact unique manifest obligation IDs"))
        manifest_obligations = []
    assigned: list[str] = []
    for task_id, task in sorted(tasks.items()):
        obligations = _unique_strings(_immutable(task).get("obligation_ids"))
        if obligations is None:
            findings.append(_finding("TASK_OBLIGATIONS_INVALID", "task obligation_ids must be unique strings", task_id=task_id))
        else:
            assigned.extend(obligations)
    duplicates = sorted({item for item in assigned if assigned.count(item) > 1})
    missing = sorted(set(manifest_obligations) - set(assigned))
    extra = sorted(set(assigned) - set(manifest_obligations))
    if duplicates or missing or extra:
        findings.append(_finding("OBLIGATION_CLOSURE_INCOMPLETE", "manifest obligations must be owned exactly once by DONE tasks", duplicate_obligation_ids=duplicates, missing_obligation_ids=missing, extra_obligation_ids=extra))

    if final_commit is not None:
        for task in tasks.values():
            if _execution(task).get("state") == "DONE":
                findings.extend(_task_closure_findings(task, fact_object, final_commit=final_commit))

    task_gate_ids: set[str] = set()
    for task_id, task in sorted(tasks.items()):
        values = _unique_strings(_immutable(task).get("whole_release_gate_ids"))
        if values is None:
            findings.append(_finding("TASK_GATE_IDS_INVALID", "whole_release_gate_ids must be unique strings", task_id=task_id))
        else:
            task_gate_ids.update(values)
    required_gates = _unique_strings(fact_object.get("required_whole_system_gate_ids"))
    if required_gates is None:
        findings.append(_finding("REQUIRED_GATES_INVALID", "facts must contain exact required whole-system gate IDs"))
        required_gates = []
    if task_gate_ids != set(required_gates):
        findings.append(_finding("WHOLE_SYSTEM_GATE_SET_MISMATCH", "task whole-release gates must exactly equal the asserted policy gate set", missing_gate_ids=sorted(set(required_gates) - task_gate_ids), extra_gate_ids=sorted(task_gate_ids - set(required_gates))))
    gates = _fact_records(fact_object, "whole_system_gates", findings)
    evidence = _fact_records(fact_object, "evidence", findings)
    for gate_id in sorted(required_gates):
        gate = _one_exact(gates, "WHOLE_SYSTEM_GATE_MISSING", "required whole-system gate must have one result", findings, gate_id=gate_id, subject_commit=final_commit)
        if gate is None:
            continue
        if gate.get("status") != "PASS":
            findings.append(_finding("WHOLE_SYSTEM_GATE_NOT_GREEN", "required whole-system gate did not pass", gate_id=gate_id))
        refs = _unique_strings(gate.get("evidence_ids"))
        if refs is None or not refs:
            findings.append(_finding("WHOLE_SYSTEM_GATE_EVIDENCE_MISSING", "gate requires durable evidence", gate_id=gate_id))
        else:
            for record_id in refs:
                record = _one_exact(evidence, "EVIDENCE_RECORD_MISSING", "gate evidence must resolve exactly once", findings, record_id=record_id)
                if record is not None and (record.get("subject_commit") != final_commit or record.get("exit_code") != 0):
                    findings.append(_finding("WHOLE_SYSTEM_GATE_EVIDENCE_INVALID", "gate evidence must be green and bound to final commit", gate_id=gate_id, record_id=record_id))

    residual = _object(fact_object.get("residual_manifest"))
    if residual is None:
        findings.append(_finding("RESIDUAL_MANIFEST_MISSING", "an explicit residual manifest is required"))
    else:
        for field in ("task_ids", "obligation_ids", "blockers"):
            values = _unique_strings(residual.get(field))
            if values is None:
                findings.append(_finding("RESIDUAL_MANIFEST_INVALID", f"residual_manifest.{field} must be a unique string array"))
            elif values:
                findings.append(_finding("RESIDUAL_SCOPE_PRESENT", "COMPLETE is forbidden while residual scope exists", residual_kind=field, residual_ids=sorted(values)))
    run_residual = _unique_strings(run_execution.get("residual_tasks"))
    if run_residual is None or run_residual:
        findings.append(_finding("RUN_RESIDUAL_PRESENT", "COMPLETE requires an empty valid run residual_tasks list"))

    manifest = _object(run.get("manifest")) or {}
    budget = _object(fact_object.get("budget"))
    wall_used = budget.get("wall_time_minutes_used") if budget is not None else None
    wall_max = manifest.get("max_wall_time_minutes")
    if not _finite_number(wall_used) or wall_used < 0 or type(wall_max) is not int or wall_max < 1:
        findings.append(_finding("WALL_TIME_BUDGET_INVALID", "exact wall-time usage and budget are required"))
    elif wall_used > wall_max:
        findings.append(_finding("WALL_TIME_BUDGET_EXHAUSTED", "wall-time budget is exceeded"))

    qualification = _object(fact_object.get("qualification"))
    if qualification is None:
        findings.append(_finding("QUALIFICATION_BINDING_MISSING", "completion requires exact qualification/runtime binding"))
    else:
        expected = {
            "level": manifest.get("required_qualification"),
            "environment_qualification_digest": manifest.get("environment_qualification_digest"),
            "runtime_selection_digest": manifest.get("runtime_selection_digest"),
            "status": "PASS",
        }
        if any(qualification.get(key) != value for key, value in expected.items()):
            findings.append(_finding("QUALIFICATION_BINDING_MISMATCH", "qualification/runtime facts do not match the manifest"))

    replay = _object(fact_object.get("clean_replay"))
    if replay is None or replay.get("subject_commit") != final_commit or replay.get("status") != "PASS":
        findings.append(_finding("CLEAN_REPLAY_NOT_GREEN", "clean replay must pass on the exact final commit"))
    else:
        refs = _unique_strings(replay.get("evidence_ids"))
        if refs is None or not refs:
            findings.append(_finding("CLEAN_REPLAY_EVIDENCE_MISSING", "clean replay requires durable evidence"))
        else:
            for record_id in refs:
                record = _one_exact(evidence, "EVIDENCE_RECORD_MISSING", "clean replay evidence must resolve exactly once", findings, record_id=record_id)
                if record is not None and (record.get("subject_commit") != final_commit or record.get("exit_code") != 0):
                    findings.append(_finding("CLEAN_REPLAY_EVIDENCE_INVALID", "clean replay evidence must be green and final-commit bound", record_id=record_id))

    return _report(
        "completion-oracle-report",
        "completion_allowed",
        findings,
        final_commit=final_commit,
        task_count=len(tasks),
        obligation_count=len(manifest_obligations),
        gate_count=len(required_gates),
    )


def validate_transition(previous: object, proposed: object, facts: object) -> dict[str, Any]:
    """Validate one exact, read-only campaign state transition."""

    findings: list[Finding] = []
    previous_parts = _state_parts(previous, "previous", findings)
    proposed_parts = _state_parts(proposed, "proposed", findings)
    fact_object = _object(facts)
    if fact_object is None:
        findings.append(_finding("FACTS_INVALID", "facts must be an object"))
        fact_object = {}
    if previous_parts is None or proposed_parts is None:
        return _report("lifecycle-transition-report", "transition_allowed", findings, recovery_actions=[])

    previous_run, previous_execution, previous_tasks = previous_parts
    proposed_run, proposed_execution, proposed_tasks = proposed_parts
    if previous_run.get("manifest") != proposed_run.get("manifest"):
        findings.append(_finding("RUN_MANIFEST_MUTATED", "run manifest is immutable across transitions"))
    if set(previous_tasks) != set(proposed_tasks):
        findings.append(_finding("TASK_SET_MUTATED", "manifest task set is immutable across transitions"))
    for task_id in sorted(set(previous_tasks) & set(proposed_tasks)):
        if _immutable(previous_tasks[task_id]) != _immutable(proposed_tasks[task_id]):
            findings.append(_finding("TASK_CONTRACT_MUTATED", "task immutable contract changed", task_id=task_id))

    _run_state_shape(previous_run, findings)
    _run_state_shape(proposed_run, findings)
    for task in previous_tasks.values():
        _task_state_shape(task, findings)
    for task in proposed_tasks.values():
        _task_state_shape(task, findings)

    findings.extend(_run_transition_findings(previous_run, proposed_run, proposed_tasks))
    proposed_manifest = _object(proposed_run.get("manifest")) or {}
    readiness_digest_map = proposed_manifest.get("readiness_record_digests")
    if not isinstance(readiness_digest_map, Mapping):
        readiness_digest_map = {}
    for task_id in sorted(set(previous_tasks) & set(proposed_tasks)):
        findings.extend(
            _task_transition_findings(
                previous_tasks[task_id],
                proposed_tasks[task_id],
                fact_object,
                readiness_record_digest=readiness_digest_map.get(task_id),
                peer_tasks=list(proposed_tasks.values()),
            )
        )

    previous_attempts = previous_execution.get("attempts_used")
    proposed_attempts = proposed_execution.get("attempts_used")
    previous_sum = sum(
        value
        for value in (_execution(task).get("attempt") for task in previous_tasks.values())
        if type(value) is int
    )
    proposed_sum = sum(
        value
        for value in (_execution(task).get("attempt") for task in proposed_tasks.values())
        if type(value) is int
    )
    if previous_attempts != previous_sum or proposed_attempts != proposed_sum:
        findings.append(_finding("RUN_ATTEMPT_COUNT_MISMATCH", "run attempts_used must equal the exact sum of task attempts", previous_sum=previous_sum, proposed_sum=proposed_sum))
    if type(previous_attempts) is int and type(proposed_attempts) is int and proposed_attempts < previous_attempts:
        findings.append(_finding("RUN_ATTEMPT_COUNT_DECREASED", "run attempts_used is monotonic"))
    old_cost = previous_execution.get("cost_units_used")
    new_cost = proposed_execution.get("cost_units_used")
    if _finite_number(old_cost) and _finite_number(new_cost) and new_cost < old_cost:
        findings.append(_finding("RUN_COST_DECREASED", "run cost_units_used is monotonic"))

    findings.extend(_dependency_and_overlap_findings(proposed_tasks))
    manifest = _object(proposed_run.get("manifest")) or {}
    max_parallelism = manifest.get("max_parallelism")
    running_count = sum(
        _execution(task).get("state") == "RUNNING"
        for task in proposed_tasks.values()
    )
    if type(max_parallelism) is not int or max_parallelism < 1:
        findings.append(_finding("PARALLELISM_BUDGET_INVALID", "max_parallelism must be positive"))
    elif running_count > max_parallelism:
        findings.append(
            _finding(
                "PARALLELISM_BUDGET_EXHAUSTED",
                "simultaneously RUNNING tasks exceed max_parallelism",
                running_tasks=running_count,
                max_parallelism=max_parallelism,
            )
        )
    if proposed_execution.get("state") == "COMPLETE":
        oracle = evaluate_completion(proposed, fact_object)
        findings.extend(oracle["findings"])

    return _report(
        "lifecycle-transition-report",
        "transition_allowed",
        findings,
        recovery_actions=_recovery_actions(proposed_tasks, fact_object),
    )


__all__ = ["evaluate_completion", "validate_transition"]
