#!/usr/bin/env python3
"""Validate exact task coverage of a compiled release-scope obligation set.

This module is deliberately side-effect free.  ``validate_automation.py`` can
call :func:`validate_scope_coverage` after it has parsed one run's Markdown
tasks.  Direct ``obligation_ids`` in the immutable task contract are the
authoritative assignment.  Every scope-derived task field is checked for exact
equality with the union of its assigned obligations, so a planner cannot obtain
closure with an unrelated, missing or surplus semantic binding.  Task-authored
execution fields such as owned paths, outputs and commands are outside this
validator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


IMPLEMENT_CONTROL = "IMPLEMENT_CONTROL"
VERIFY_ACCEPTANCE = "VERIFY_ACCEPTANCE"
ENFORCE_DISABLED = "ENFORCE_DISABLED"
WHOLE_RELEASE_GATE = "WHOLE_RELEASE_GATE"
KNOWN_KINDS = {
    IMPLEMENT_CONTROL,
    VERIFY_ACCEPTANCE,
    ENFORCE_DISABLED,
    WHOLE_RELEASE_GATE,
}


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _error(
    code: str,
    detail: str,
    *,
    task_id: str | None = None,
    obligation_id: str | None = None,
) -> dict[str, str]:
    result = {"code": code, "detail": detail}
    if task_id is not None:
        result["task_id"] = task_id
    if obligation_id is not None:
        result["obligation_id"] = obligation_id
    return result


def _string_list(value: object, *, non_empty: bool = False) -> list[str] | None:
    if not isinstance(value, list):
        return None
    if not all(isinstance(item, str) and item for item in value):
        return None
    if len(value) != len(set(value)) or (non_empty and not value):
        return None
    return sorted(value)


def _normalize_tasks(tasks: object) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    normalized: list[dict[str, Any]] = []
    if isinstance(tasks, Mapping):
        source: Iterable[tuple[object | None, object]] = tasks.items()
    elif isinstance(tasks, list):
        source = ((None, item) for item in tasks)
    else:
        return [], [_error("TASK_COLLECTION_INVALID", "tasks must be an array or ID-keyed object")]

    for index, (key, item) in enumerate(source):
        if not isinstance(item, Mapping):
            errors.append(_error("TASK_INVALID", f"task at index {index} must be an object"))
            continue
        if isinstance(item.get("immutable"), Mapping):
            immutable = dict(item["immutable"])
            execution = item.get("execution")
        else:
            immutable = dict(item)
            execution = None
        if key is not None:
            if not isinstance(key, str) or not key:
                errors.append(_error("TASK_KEY_INVALID", f"task key at index {index} is invalid"))
                continue
            if "id" in immutable and immutable["id"] != key:
                errors.append(
                    _error(
                        "TASK_ID_MISMATCH",
                        f"task key {key!r} differs from immutable id {immutable['id']!r}",
                        task_id=key,
                    )
                )
                continue
            immutable.setdefault("id", key)
        normalized.append({"immutable": immutable, "execution": execution})

    ids = [task["immutable"].get("id") for task in normalized]
    valid = [task_id for task_id in ids if isinstance(task_id, str)]
    for duplicate in sorted({task_id for task_id in valid if valid.count(task_id) > 1}):
        errors.append(_error("TASK_ID_DUPLICATE", "task ID occurs more than once", task_id=duplicate))
    return sorted(normalized, key=lambda task: str(task["immutable"].get("id", ""))), errors


def _semantic_assignment_errors(
    task: Mapping[str, Any],
    obligation: Mapping[str, Any],
    task_id: str,
) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    obligation_id = str(obligation.get("id"))
    kind = obligation.get("kind")
    if kind not in KNOWN_KINDS:
        return [
            _error(
                "OBLIGATION_KIND_UNKNOWN",
                f"unknown obligation kind {kind!r}",
                task_id=task_id,
                obligation_id=obligation_id,
            )
        ]

    component_id = obligation.get("component_id")
    if component_id is not None and task.get("component_id") != component_id:
        errors.append(
            _error(
                "TASK_COMPONENT_MISMATCH",
                f"task component {task.get('component_id')!r} differs from {component_id!r}",
                task_id=task_id,
                obligation_id=obligation_id,
            )
        )
    work_package = obligation.get("work_package")
    if work_package is not None and task.get("work_package") != work_package:
        errors.append(
            _error(
                "TASK_WORK_PACKAGE_MISMATCH",
                f"task work package {task.get('work_package')!r} differs from {work_package!r}",
                task_id=task_id,
                obligation_id=obligation_id,
            )
        )

    if kind == IMPLEMENT_CONTROL:
        semantic_ids = _string_list(task.get("control_ids"))
        expected = obligation.get("control_id")
        if semantic_ids is None or expected not in semantic_ids:
            errors.append(
                _error(
                    "TASK_CONTROL_BINDING_MISSING",
                    f"control_ids does not contain {expected!r}",
                    task_id=task_id,
                    obligation_id=obligation_id,
                )
            )
    elif kind in {VERIFY_ACCEPTANCE, ENFORCE_DISABLED}:
        semantic_ids = _string_list(task.get("acceptance_ids"))
        expected = obligation.get("acceptance_id")
        if semantic_ids is None or expected not in semantic_ids:
            errors.append(
                _error(
                    "TASK_ACCEPTANCE_BINDING_MISSING",
                    f"acceptance_ids does not contain {expected!r}",
                    task_id=task_id,
                    obligation_id=obligation_id,
                )
            )
        if kind == ENFORCE_DISABLED:
            disabled = task.get("enforced_disabled_capability_ids")
            if disabled is None:
                disabled = task.get("disabled_capability_ids")
            disabled_ids = _string_list(disabled)
            capability_id = obligation.get("capability_id")
            if disabled_ids is None or capability_id not in disabled_ids:
                errors.append(
                    _error(
                        "TASK_DISABLED_BINDING_MISSING",
                        f"task does not explicitly enforce disabled capability {capability_id!r}",
                        task_id=task_id,
                        obligation_id=obligation_id,
                    )
                )
    elif kind == WHOLE_RELEASE_GATE:
        gate_ids = _string_list(task.get("whole_release_gate_ids"))
        expected = obligation.get("gate_id")
        if gate_ids is None or expected not in gate_ids:
            errors.append(
                _error(
                    "TASK_WHOLE_GATE_BINDING_MISSING",
                    f"whole_release_gate_ids does not contain {expected!r}",
                    task_id=task_id,
                    obligation_id=obligation_id,
                )
            )
    return errors


def _unbound_semantic_errors(
    task: Mapping[str, Any],
    assigned: list[Mapping[str, Any]],
    task_id: str,
) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    scalar_bindings = {
        "control_ids": {
            item.get("control_id") for item in assigned if item.get("kind") == IMPLEMENT_CONTROL
        },
        "acceptance_ids": {
            item.get("acceptance_id")
            for item in assigned
            if item.get("kind") in {VERIFY_ACCEPTANCE, ENFORCE_DISABLED}
        },
        "whole_release_gate_ids": {
            item.get("gate_id") for item in assigned if item.get("kind") == WHOLE_RELEASE_GATE
        },
        "enforced_disabled_capability_ids": {
            item.get("capability_id") for item in assigned if item.get("kind") == ENFORCE_DISABLED
        },
    }
    bindings: dict[str, set[object]] = {
        key: {value for value in values if isinstance(value, str) and value}
        for key, values in scalar_bindings.items()
    }
    for task_field, obligation_field in (
        ("requirement_ids", "requirement_ids"),
        ("contract_ids", "contract_ids"),
    ):
        expected: set[object] = set()
        for obligation in assigned:
            obligation_id = str(obligation.get("id"))
            values = _string_list(obligation.get(obligation_field))
            if values is None:
                errors.append(
                    _error(
                        "OBLIGATION_SEMANTIC_FIELD_INVALID",
                        f"{obligation_field} must be a unique string array",
                        task_id=task_id,
                        obligation_id=obligation_id,
                    )
                )
                continue
            expected.update(values)
        bindings[task_field] = expected

    aliases = {
        "enforced_disabled_capability_ids": (
            "enforced_disabled_capability_ids",
            "disabled_capability_ids",
        )
    }
    for field, expected in bindings.items():
        value: object = task.get(field)
        if field in aliases and value is None:
            value = task.get(aliases[field][1])
        actual = _string_list(value)
        if actual is None:
            errors.append(
                _error(
                    "TASK_SEMANTIC_FIELD_INVALID",
                    f"{field} must be a unique string array",
                    task_id=task_id,
                )
            )
            continue
        missing = sorted(expected - set(actual))
        if missing:
            errors.append(
                _error(
                    "TASK_SEMANTIC_SCOPE_MISSING",
                    f"{field} omits assigned obligation values: {', '.join(missing)}",
                    task_id=task_id,
                )
            )
        extras = sorted(set(actual) - expected)
        if extras:
            errors.append(
                _error(
                    "TASK_SEMANTIC_SCOPE_UNBOUND",
                    f"{field} contains values without assigned obligations: {', '.join(extras)}",
                    task_id=task_id,
                )
            )

    expected_baseline_inputs: set[str] = set()
    for obligation in assigned:
        obligation_id = str(obligation.get("id"))
        values = _string_list(obligation.get("baseline_inputs"))
        if values is None:
            errors.append(
                _error(
                    "OBLIGATION_SEMANTIC_FIELD_INVALID",
                    "baseline_inputs must be a unique string array",
                    task_id=task_id,
                    obligation_id=obligation_id,
                )
            )
            continue
        expected_baseline_inputs.update(values)
    inputs = _string_list(task.get("inputs"))
    if inputs is None:
        errors.append(
            _error(
                "TASK_SEMANTIC_FIELD_INVALID",
                "inputs must be a unique string array",
                task_id=task_id,
            )
        )
    else:
        actual_baseline_inputs = {
            item for item in inputs if item.startswith("baseline/")
        }
        missing = sorted(expected_baseline_inputs - actual_baseline_inputs)
        if missing:
            errors.append(
                _error(
                    "TASK_SEMANTIC_SCOPE_MISSING",
                    "inputs omits assigned baseline_inputs: " + ", ".join(missing),
                    task_id=task_id,
                )
            )
        extras = sorted(actual_baseline_inputs - expected_baseline_inputs)
        if extras:
            errors.append(
                _error(
                    "TASK_SEMANTIC_SCOPE_UNBOUND",
                    "inputs contains baseline paths without assigned obligations: "
                    + ", ".join(extras),
                    task_id=task_id,
                )
            )
    return errors


def _dependency_errors(tasks: list[dict[str, Any]]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    by_id = {
        task["immutable"]["id"]: task["immutable"]
        for task in tasks
        if isinstance(task["immutable"].get("id"), str)
    }
    graph: dict[str, list[str]] = {}
    for task_id, task in by_id.items():
        depends_on = _string_list(task.get("depends_on", []))
        if depends_on is None:
            errors.append(_error("TASK_DEPENDENCIES_INVALID", "depends_on must be a unique string array", task_id=task_id))
            depends_on = []
        unknown = sorted(set(depends_on) - set(by_id))
        if unknown:
            errors.append(
                _error(
                    "TASK_DEPENDENCY_OUTSIDE_RUN",
                    "dependencies are outside the exact task set: " + ", ".join(unknown),
                    task_id=task_id,
                )
            )
        graph[task_id] = [dependency for dependency in depends_on if dependency in by_id]

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str, path: list[str]) -> None:
        if task_id in visited:
            return
        if task_id in visiting:
            cycle = path[path.index(task_id) :] + [task_id]
            errors.append(
                _error(
                    "TASK_DEPENDENCY_CYCLE",
                    "dependency cycle: " + " -> ".join(cycle),
                    task_id=task_id,
                )
            )
            return
        visiting.add(task_id)
        for dependency in graph.get(task_id, []):
            visit(dependency, path + [dependency])
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(graph):
        visit(task_id, [task_id])
    return errors


def validate_scope_coverage(
    scope: object,
    tasks: object,
    *,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Return a fail-closed coverage report for one exact task set."""

    errors: list[dict[str, str]] = []
    if not isinstance(scope, Mapping):
        scope = {}
        errors.append(_error("SCOPE_INVALID", "scope must be an object"))
    if scope.get("schema_version") != 1 or scope.get("kind") != "release-scope":
        errors.append(_error("SCOPE_VERSION_UNSUPPORTED", "expected release-scope schema version 1"))
    if scope.get("status") != "READY":
        errors.append(_error("SCOPE_NOT_READY", "a blocked release scope cannot have valid task coverage"))
    scope_digest = scope.get("release_scope_digest")
    snapshot_digest = scope.get("spec_snapshot_digest")

    raw_obligations = scope.get("obligations")
    if not isinstance(raw_obligations, list):
        raw_obligations = []
        errors.append(_error("OBLIGATIONS_INVALID", "scope obligations must be an array"))
    obligations: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw_obligations):
        if not isinstance(item, Mapping):
            errors.append(_error("OBLIGATION_INVALID", f"obligation at index {index} must be an object"))
            continue
        identifier = item.get("id")
        if not isinstance(identifier, str) or not identifier:
            errors.append(_error("OBLIGATION_ID_INVALID", f"obligation at index {index} has no ID"))
            continue
        if identifier in obligations:
            errors.append(_error("OBLIGATION_ID_DUPLICATE", "obligation ID occurs more than once", obligation_id=identifier))
            continue
        obligations[identifier] = dict(item)

    normalized_tasks, task_errors = _normalize_tasks(tasks)
    errors.extend(task_errors)
    assignments: dict[str, list[str]] = {identifier: [] for identifier in obligations}
    task_ids: set[str] = set()
    run_ids: set[str] = set()
    for wrapped in normalized_tasks:
        task = wrapped["immutable"]
        execution = wrapped.get("execution")
        task_id = task.get("id")
        if not isinstance(task_id, str) or not task_id:
            errors.append(_error("TASK_ID_INVALID", "task immutable contract has no ID"))
            continue
        task_ids.add(task_id)
        run_id = task.get("run_id")
        if isinstance(run_id, str) and run_id:
            run_ids.add(run_id)
        else:
            errors.append(_error("TASK_RUN_ID_INVALID", "task has no run_id", task_id=task_id))
        if expected_run_id is not None and run_id != expected_run_id:
            errors.append(
                _error(
                    "TASK_RUN_ID_MISMATCH",
                    f"task run_id {run_id!r} differs from {expected_run_id!r}",
                    task_id=task_id,
                )
            )
        if task.get("spec_snapshot_digest") != snapshot_digest:
            errors.append(_error("TASK_SNAPSHOT_MISMATCH", "task snapshot digest differs from scope", task_id=task_id))
        if task.get("release_scope_digest") != scope_digest:
            errors.append(_error("TASK_SCOPE_MISMATCH", "task release_scope_digest differs from scope", task_id=task_id))
        if isinstance(execution, Mapping) and execution.get("state") not in {"PLANNED", "READY"}:
            errors.append(
                _error(
                    "TASK_STATE_NOT_PLANNABLE",
                    f"coverage task state is {execution.get('state')!r}",
                    task_id=task_id,
                )
            )

        obligation_ids = _string_list(task.get("obligation_ids"), non_empty=True)
        if obligation_ids is None:
            errors.append(
                _error(
                    "TASK_OBLIGATIONS_INVALID",
                    "obligation_ids must be a non-empty unique string array",
                    task_id=task_id,
                )
            )
            continue
        assigned: list[Mapping[str, Any]] = []
        for obligation_id in obligation_ids:
            obligation = obligations.get(obligation_id)
            if obligation is None:
                errors.append(
                    _error(
                        "TASK_OBLIGATION_UNKNOWN",
                        "task references an obligation outside the release scope",
                        task_id=task_id,
                        obligation_id=obligation_id,
                    )
                )
                continue
            assignments[obligation_id].append(task_id)
            assigned.append(obligation)
            errors.extend(_semantic_assignment_errors(task, obligation, task_id))
        errors.extend(_unbound_semantic_errors(task, assigned, task_id))

    if expected_run_id is None and len(run_ids) > 1:
        errors.append(_error("TASK_RUN_SET_MIXED", "coverage task set contains multiple run IDs"))
    errors.extend(_dependency_errors(normalized_tasks))

    uncovered = sorted(identifier for identifier, owners in assignments.items() if not owners)
    duplicates = {
        identifier: sorted(owners)
        for identifier, owners in assignments.items()
        if len(owners) > 1
    }
    for obligation_id in uncovered:
        errors.append(
            _error(
                "OBLIGATION_UNCOVERED",
                "scope obligation has no owning task",
                obligation_id=obligation_id,
            )
        )
    for obligation_id, owners in sorted(duplicates.items()):
        errors.append(
            _error(
                "OBLIGATION_MULTIPLE_OWNERS",
                "scope obligation has multiple owning tasks: " + ", ".join(owners),
                obligation_id=obligation_id,
            )
        )

    canonical_assignments = [
        {"obligation_id": identifier, "task_id": owners[0]}
        for identifier, owners in sorted(assignments.items())
        if len(owners) == 1
    ]
    unique_errors = {canonical_json(error): error for error in errors}
    normalized_errors = sorted(
        unique_errors.values(),
        key=lambda item: (
            item["code"],
            item.get("task_id", ""),
            item.get("obligation_id", ""),
            item["detail"],
        ),
    )
    status = "BLOCKED" if normalized_errors else "READY"
    coverage_material = {
        "schema_version": 1,
        "release_scope_digest": scope_digest,
        "spec_snapshot_digest": snapshot_digest,
        "assignments": canonical_assignments,
    }
    return {
        "schema_version": 1,
        "kind": "scope-coverage",
        "status": status,
        "release_scope_digest": scope_digest,
        "spec_snapshot_digest": snapshot_digest,
        "coverage_digest": canonical_digest(coverage_material) if status == "READY" else None,
        "assignments": canonical_assignments,
        "uncovered_obligation_ids": uncovered,
        "multiply_owned_obligations": duplicates,
        "task_ids": sorted(task_ids),
        "errors": normalized_errors,
    }


def _load_json(path: Path) -> object:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    return json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_constant)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path)
    parser.add_argument("tasks", type=Path, help="JSON array or ID-keyed object of parsed tasks")
    parser.add_argument("--run-id")
    args = parser.parse_args(argv)
    try:
        report = validate_scope_coverage(
            _load_json(args.scope),
            _load_json(args.tasks),
            expected_run_id=args.run_id,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"scope-coverage: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
    return 0 if report["status"] == "READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
