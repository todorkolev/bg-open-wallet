#!/usr/bin/env python3
"""Validate exact task coverage of one READY bootstrap preparation scope.

The validator is deliberately pure and side-effect free.  A BOOTSTRAP task
may own one or more obligations, but every obligation must have exactly one
owner and every task field derived from those obligations must be exact.  The
resulting digest binds the canonical obligation-to-task assignment; the run
manifest separately binds the exact task-contract digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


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
    value = {"code": code, "detail": detail}
    if task_id is not None:
        value["task_id"] = task_id
    if obligation_id is not None:
        value["obligation_id"] = obligation_id
    return value


def _string_list(value: object, *, non_empty: bool = False) -> list[str] | None:
    if (
        not isinstance(value, list)
        or not all(isinstance(item, str) and item for item in value)
        or len(value) != len(set(value))
        or (non_empty and not value)
    ):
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
        immutable_source = item.get("immutable")
        if isinstance(immutable_source, Mapping):
            immutable = dict(immutable_source)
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

    identifiers = [row["immutable"].get("id") for row in normalized]
    valid_ids = [identifier for identifier in identifiers if isinstance(identifier, str)]
    for duplicate in sorted({identifier for identifier in valid_ids if valid_ids.count(identifier) > 1}):
        errors.append(_error("TASK_ID_DUPLICATE", "task ID occurs more than once", task_id=duplicate))
    return sorted(normalized, key=lambda row: str(row["immutable"].get("id", ""))), errors


def _normalized_owned_roots(value: object, task_id: str) -> tuple[list[str], list[dict[str, str]]]:
    paths = _string_list(value, non_empty=True)
    if paths is None:
        return [], [_error("TASK_OWNED_PATHS_INVALID", "owned_paths must be a non-empty unique string array", task_id=task_id)]
    roots: list[str] = []
    errors: list[dict[str, str]] = []
    for path in paths:
        root = path[:-3] if path.endswith("/**") else path
        if not root or root.endswith("/"):
            errors.append(
                _error(
                    "TASK_OWNED_PATH_INVALID",
                    f"owned path {path!r} is not an exact bootstrap ownership root or root/**",
                    task_id=task_id,
                )
            )
            continue
        roots.append(root)
    if len(roots) != len(set(roots)):
        errors.append(
            _error(
                "TASK_OWNED_PATH_REDUNDANT",
                "owned_paths contains both exact and recursive forms for one bootstrap root",
                task_id=task_id,
            )
        )
    return sorted(set(roots)), errors


def _dependency_errors(
    normalized_tasks: list[dict[str, Any]],
    assignments: Mapping[str, list[str]],
    obligations: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    for wrapped in normalized_tasks:
        task = wrapped["immutable"]
        task_id = task.get("id")
        if not isinstance(task_id, str):
            continue
        assigned_ids = _string_list(task.get("obligation_ids"), non_empty=True)
        if assigned_ids is None:
            continue
        expected_dependencies: set[str] = set()
        for obligation_id in assigned_ids:
            obligation = obligations.get(obligation_id)
            if obligation is None:
                continue
            obligation_dependencies = _string_list(obligation.get("depends_on"))
            if obligation_dependencies is None:
                errors.append(
                    _error(
                        "OBLIGATION_DEPENDENCIES_INVALID",
                        "depends_on must be a unique string array",
                        task_id=task_id,
                        obligation_id=obligation_id,
                    )
                )
                continue
            for dependency in obligation_dependencies:
                owners = assignments.get(dependency, [])
                if len(owners) == 1 and owners[0] != task_id:
                    expected_dependencies.add(owners[0])
        actual = _string_list(task.get("depends_on"))
        if actual is None:
            errors.append(
                _error(
                    "TASK_DEPENDENCIES_INVALID",
                    "depends_on must be a unique string array",
                    task_id=task_id,
                )
            )
        elif set(actual) != expected_dependencies:
            errors.append(
                _error(
                    "TASK_DEPENDENCIES_MISMATCH",
                    "depends_on differs from obligation-owner dependencies; "
                    f"expected {sorted(expected_dependencies)!r}, got {actual!r}",
                    task_id=task_id,
                )
            )
    return errors


def validate_bootstrap_coverage(
    scope: object,
    tasks: object,
    *,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Return a deterministic READY/BLOCKED coverage report."""

    errors: list[dict[str, str]] = []
    if not isinstance(scope, Mapping):
        scope = {}
        errors.append(_error("SCOPE_INVALID", "scope must be an object"))
    if scope.get("schema_version") != 1 or scope.get("kind") != "bootstrap-scope":
        errors.append(_error("SCOPE_VERSION_UNSUPPORTED", "expected bootstrap-scope schema version 1"))
    if scope.get("status") != "READY" or scope.get("blockers") != []:
        errors.append(_error("SCOPE_NOT_READY", "only a blocker-free READY bootstrap scope can have task coverage"))
    if scope.get("scope_class") != "PREPARATION_ONLY" or scope.get("authorizes_release") is not False:
        errors.append(_error("SCOPE_AUTHORITY_INVALID", "bootstrap scope must be preparation-only and must not authorize release"))

    scope_digest = scope.get("bootstrap_scope_digest")
    snapshot_digest = scope.get("spec_snapshot_digest")
    raw_obligations = scope.get("obligations")
    if not isinstance(raw_obligations, list):
        raw_obligations = []
        errors.append(_error("OBLIGATIONS_INVALID", "scope obligations must be an array"))
    obligations: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(raw_obligations):
        if not isinstance(raw, Mapping):
            errors.append(_error("OBLIGATION_INVALID", f"obligation at index {index} must be an object"))
            continue
        identifier = raw.get("id")
        if not isinstance(identifier, str) or not identifier:
            errors.append(_error("OBLIGATION_ID_INVALID", f"obligation at index {index} has no ID"))
            continue
        if identifier in obligations:
            errors.append(_error("OBLIGATION_ID_DUPLICATE", "obligation ID occurs more than once", obligation_id=identifier))
            continue
        obligations[identifier] = dict(raw)

    normalized_tasks, task_errors = _normalize_tasks(tasks)
    errors.extend(task_errors)
    assignments: dict[str, list[str]] = {identifier: [] for identifier in obligations}
    task_ids: set[str] = set()
    run_ids: set[str] = set()

    for wrapped in normalized_tasks:
        task = wrapped["immutable"]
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
        if task.get("scope_kind") != "BOOTSTRAP":
            errors.append(_error("TASK_SCOPE_KIND_MISMATCH", "task scope_kind must be BOOTSTRAP", task_id=task_id))
        if task.get("scope_digest") != scope_digest:
            errors.append(_error("TASK_SCOPE_MISMATCH", "task scope_digest differs from bootstrap scope", task_id=task_id))
        if task.get("spec_snapshot_digest") != snapshot_digest:
            errors.append(_error("TASK_SNAPSHOT_MISMATCH", "task snapshot digest differs from scope", task_id=task_id))
        assigned_ids = _string_list(task.get("obligation_ids"), non_empty=True)
        if assigned_ids is None:
            errors.append(
                _error(
                    "TASK_OBLIGATIONS_INVALID",
                    "obligation_ids must be a non-empty unique string array",
                    task_id=task_id,
                )
            )
            continue
        assigned: list[dict[str, Any]] = []
        for obligation_id in assigned_ids:
            obligation = obligations.get(obligation_id)
            if obligation is None:
                errors.append(
                    _error(
                        "TASK_OBLIGATION_UNKNOWN",
                        "task references an obligation outside the bootstrap scope",
                        task_id=task_id,
                        obligation_id=obligation_id,
                    )
                )
                continue
            assignments[obligation_id].append(task_id)
            assigned.append(obligation)

        components = {row.get("component_id") for row in assigned}
        work_packages = {row.get("work_package_id") for row in assigned}
        if len(components) != 1 or task.get("component_id") not in components:
            errors.append(
                _error(
                    "TASK_COMPONENT_MISMATCH",
                    f"component_id does not equal the single assigned component: {sorted(str(item) for item in components)!r}",
                    task_id=task_id,
                )
            )
        if len(work_packages) != 1 or task.get("work_package") not in work_packages:
            errors.append(
                _error(
                    "TASK_WORK_PACKAGE_MISMATCH",
                    f"work_package does not equal the single assigned work package: {sorted(str(item) for item in work_packages)!r}",
                    task_id=task_id,
                )
            )

        expected_references = {
            item
            for row in assigned
            for item in row.get("referenced_ids", [])
            if isinstance(item, str)
        }
        actual_references = _string_list(task.get("referenced_ids"))
        if actual_references is None or set(actual_references) != expected_references:
            errors.append(
                _error(
                    "TASK_REFERENCED_IDS_MISMATCH",
                    f"referenced_ids must exactly equal assigned references: {sorted(expected_references)!r}",
                    task_id=task_id,
                )
            )

        derived_patterns = {
            "requirement_ids": re.compile(r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}$"),
            "acceptance_ids": re.compile(r"^ACC-[0-9]{3}$"),
            "contract_ids": re.compile(r"^CTR-[0-9]{3}$"),
            "control_ids": re.compile(r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2,3}$"),
            "blocking_decisions": re.compile(r"^(?:Q-[0-9]{2}|DEC-[0-9]{3})$"),
        }
        for field, pattern in derived_patterns.items():
            expected_values = {
                reference
                for reference in expected_references
                if pattern.fullmatch(reference)
            }
            actual_values = _string_list(task.get(field))
            if actual_values is None or set(actual_values) != expected_values:
                errors.append(
                    _error(
                        "TASK_DERIVED_IDS_MISMATCH",
                        f"{field} must exactly equal prefix-derived assigned references: "
                        f"{sorted(expected_values)!r}",
                        task_id=task_id,
                    )
                )
        for field in ("whole_release_gate_ids", "enforced_disabled_capability_ids"):
            actual_values = _string_list(task.get(field))
            if actual_values != []:
                errors.append(
                    _error(
                        "TASK_RELEASE_AUTHORITY_FIELD_FORBIDDEN",
                        f"{field} must be empty for preparation-only BOOTSTRAP coverage",
                        task_id=task_id,
                    )
                )

        expected_roots = {
            item
            for row in assigned
            for item in row.get("ownership_roots", [])
            if isinstance(item, str)
        }
        actual_roots, root_errors = _normalized_owned_roots(task.get("owned_paths"), task_id)
        errors.extend(root_errors)
        if set(actual_roots) != expected_roots:
            errors.append(
                _error(
                    "TASK_OWNED_PATHS_MISMATCH",
                    f"owned_paths must exactly cover assigned ownership roots: {sorted(expected_roots)!r}",
                    task_id=task_id,
                )
            )

        expected_commands = {
            check.get("command")
            for row in assigned
            for check in row.get("acceptance_checks", [])
            if isinstance(check, Mapping) and isinstance(check.get("command"), str)
        }
        actual_commands = _string_list(task.get("verification_commands"), non_empty=True)
        if actual_commands is None or set(actual_commands) != expected_commands:
            errors.append(
                _error(
                    "TASK_VERIFICATIONS_MISMATCH",
                    f"verification_commands must exactly equal assigned acceptance checks: {sorted(expected_commands)!r}",
                    task_id=task_id,
                )
            )

    if expected_run_id is None and len(run_ids) > 1:
        errors.append(_error("TASK_RUN_SET_MIXED", "coverage task set contains multiple run IDs"))

    uncovered = sorted(identifier for identifier, owners in assignments.items() if not owners)
    duplicates = {
        identifier: sorted(owners)
        for identifier, owners in assignments.items()
        if len(owners) > 1
    }
    for obligation_id in uncovered:
        errors.append(_error("OBLIGATION_UNCOVERED", "scope obligation has no owning task", obligation_id=obligation_id))
    for obligation_id, owners in sorted(duplicates.items()):
        errors.append(
            _error(
                "OBLIGATION_MULTIPLE_OWNERS",
                "scope obligation has multiple owning tasks: " + ", ".join(owners),
                obligation_id=obligation_id,
            )
        )
    errors.extend(_dependency_errors(normalized_tasks, assignments, obligations))

    canonical_assignments = [
        {"obligation_id": identifier, "task_id": owners[0]}
        for identifier, owners in sorted(assignments.items())
        if len(owners) == 1
    ]
    unique_errors = {canonical_json(item): item for item in errors}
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
        "scope_kind": "BOOTSTRAP",
        "scope_digest": scope_digest,
        "spec_snapshot_digest": snapshot_digest,
        "assignments": canonical_assignments,
    }
    return {
        "schema_version": 1,
        "kind": "bootstrap-coverage",
        "status": status,
        "scope_kind": "BOOTSTRAP",
        "scope_digest": scope_digest,
        "spec_snapshot_digest": snapshot_digest,
        "coverage_digest": canonical_digest(coverage_material) if status == "READY" else None,
        "assignments": canonical_assignments,
        "uncovered_obligation_ids": uncovered,
        "multiply_owned_obligations": duplicates,
        "task_ids": sorted(task_ids),
        "errors": normalized_errors,
    }


def _load_json(path: Path) -> object:
    def reject_constant(token: str) -> object:
        raise ValueError(f"non-finite JSON number is forbidden: {token}")

    return json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_constant)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path)
    parser.add_argument("tasks", type=Path, help="JSON array or ID-keyed object of parsed tasks")
    parser.add_argument("--run-id")
    args = parser.parse_args(argv)
    try:
        report = validate_bootstrap_coverage(
            _load_json(args.scope),
            _load_json(args.tasks),
            expected_run_id=args.run_id,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"bootstrap-coverage: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
    return 0 if report["status"] == "READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
