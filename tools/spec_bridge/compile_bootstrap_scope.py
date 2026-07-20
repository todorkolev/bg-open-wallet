#!/usr/bin/env python3
"""Compile and replay a reviewed, preparation-only bootstrap scope.

The bootstrap boundary is deliberately separate from release scope.  It may
select only component preparation owned by WP-00 or WP-10, and its public
envelope always records that it does not authorize or prove release
completion.  Durable export requires both a Git-replayed specification
snapshot and a content-addressed, human-review-attested plan.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime
from functools import lru_cache
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIRECTORY = ROOT / "tools"
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import json_schema as checked_json_schema  # noqa: E402
from tools.spec_bridge import export_spec_snapshot as snapshot_exporter  # noqa: E402


SNAPSHOT_DIRECTORY = ROOT / "backlog/snapshots"
BOOTSTRAP_PLAN_DIRECTORY = ROOT / "backlog/bootstrap-plans"
BOOTSTRAP_SCOPE_DIRECTORY = ROOT / "backlog/bootstrap-scopes"
PLAN_SCHEMA_PATH = ROOT / "backlog/schemas/bootstrap-plan.schema.json"
SCOPE_SCHEMA_PATH = ROOT / "backlog/schemas/bootstrap-scope.schema.json"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
BOOTSTRAP_ID_RE = re.compile(r"^BOOT-[0-9]{3}$")
TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:[0-2][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$"
)
ALLOWED_WORK_PACKAGES = ("WP-00", "WP-10")
PLAN_KEYS = {
    "schema_version",
    "kind",
    "scope_class",
    "authorizes_release",
    "spec_snapshot_digest",
    "allowed_work_packages",
    "obligations",
    "plan_content_digest",
    "review",
    "bootstrap_plan_digest",
}
SCOPE_KEYS = {
    "schema_version",
    "kind",
    "status",
    "scope_class",
    "authorizes_release",
    "bootstrap_scope_digest",
    "bootstrap_plan_digest",
    "spec_snapshot_digest",
    "allowed_work_packages",
    "obligations",
    "blockers",
}
OBLIGATION_KEYS = {
    "id",
    "kind",
    "component_id",
    "work_package_id",
    "objective",
    "ownership_roots",
    "referenced_ids",
    "depends_on",
    "acceptance_checks",
}
PLACEHOLDER_REVIEWERS = {"TBD", "TODO", "UNKNOWN", "N/A", "NONE"}


def canonical_json(value: object) -> str:
    """Return the canonical JSON representation used by every digest."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def serialized_document(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
        allow_nan=False,
    ) + "\n"


def strict_json_loads(text: str) -> object:
    """Decode durable JSON without duplicate keys or non-finite numbers."""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key: {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    return json.loads(
        text,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )


def _load_json(path: Path) -> object:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"canonical JSON input must be a regular file: {path}")
    absolute = path.absolute()
    try:
        relative = absolute.relative_to(ROOT.absolute())
    except ValueError:
        relative = None
    if relative is not None:
        cursor = ROOT.absolute()
        for part in relative.parts:
            cursor /= part
            if cursor.is_symlink():
                raise ValueError(f"canonical JSON input traverses a symlink: {path}")
    return strict_json_loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _checked_schema(path: Path) -> object:
    try:
        schema = strict_json_loads(path.read_text(encoding="utf-8"))
        checked_json_schema.check_schema(schema)
    except (OSError, ValueError, checked_json_schema.SchemaError) as exc:
        raise ValueError(f"checked-in schema {path.relative_to(ROOT)} is invalid: {exc}") from exc
    return schema


def _schema_issues(
    value: object,
    path: Path,
) -> list[checked_json_schema.ValidationIssue]:
    try:
        return checked_json_schema.validate(value, _checked_schema(path))
    except checked_json_schema.SchemaError as exc:
        raise ValueError(f"checked-in schema {path.relative_to(ROOT)} is invalid: {exc}") from exc


def _raise_schema_issues(value: object, path: Path, label: str) -> None:
    issues = _schema_issues(value, path)
    if issues:
        raise ValueError(
            f"{label} does not satisfy checked-in schema: "
            + "; ".join(str(issue) for issue in issues)
        )


def _canonical_obligation(value: Mapping[str, Any]) -> dict[str, Any]:
    """Create the canonical obligation representation before human review."""

    result = copy.deepcopy(dict(value))
    for key in ("ownership_roots", "referenced_ids", "depends_on"):
        if isinstance(result.get(key), list):
            result[key] = sorted(result[key])
    checks = result.get("acceptance_checks")
    if isinstance(checks, list):
        result["acceptance_checks"] = sorted(
            (copy.deepcopy(item) for item in checks),
            key=lambda item: str(item.get("id", "")) if isinstance(item, Mapping) else "",
        )
    return result


def _plan_content_material(plan: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": plan.get("schema_version"),
        "kind": plan.get("kind"),
        "scope_class": plan.get("scope_class"),
        "authorizes_release": plan.get("authorizes_release"),
        "spec_snapshot_digest": plan.get("spec_snapshot_digest"),
        "allowed_work_packages": plan.get("allowed_work_packages"),
        "obligations": plan.get("obligations"),
    }


def _plan_digest_material(plan: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_plan_content_material(plan),
        "plan_content_digest": plan.get("plan_content_digest"),
        "review": plan.get("review"),
    }


def build_reviewed_plan(
    *,
    spec_snapshot_digest: str,
    obligations: Iterable[Mapping[str, Any]],
    reviewer: str,
    reviewed_at: str,
) -> dict[str, Any]:
    """Build a canonical plan whose review attestation binds its exact content.

    The function records an attestation; it cannot authenticate that ``reviewer``
    is a human.  Authentication remains an activation-policy concern.
    """

    canonical_obligations = sorted(
        (_canonical_obligation(value) for value in obligations),
        key=lambda value: str(value.get("id", "")),
    )
    content: dict[str, Any] = {
        "schema_version": 1,
        "kind": "bootstrap-plan",
        "scope_class": "PREPARATION_ONLY",
        "authorizes_release": False,
        "spec_snapshot_digest": spec_snapshot_digest,
        "allowed_work_packages": list(ALLOWED_WORK_PACKAGES),
        "obligations": canonical_obligations,
    }
    content_digest = canonical_digest(content)
    plan: dict[str, Any] = {
        **content,
        "plan_content_digest": content_digest,
        "review": {
            "status": "APPROVED",
            "reviewer": reviewer,
            "reviewed_at": reviewed_at,
            "reviewed_content_digest": content_digest,
        },
    }
    plan["bootstrap_plan_digest"] = canonical_digest(_plan_digest_material(plan))
    return validate_reviewed_plan(plan)


def _require_sorted_unique_strings(value: object, label: str) -> list[str]:
    if (
        not isinstance(value, list)
        or not all(isinstance(item, str) for item in value)
        or value != sorted(value)
        or len(value) != len(set(value))
    ):
        raise ValueError(f"{label} must be a sorted unique string array")
    return value


def validate_reviewed_plan(
    value: object,
    path: Path | None = None,
) -> dict[str, Any]:
    """Validate the strict plan envelope, canonical ordering and both digests."""

    _raise_schema_issues(value, PLAN_SCHEMA_PATH, "bootstrap plan")
    if not isinstance(value, dict) or set(value) != PLAN_KEYS:
        raise ValueError("bootstrap plan has missing or unexpected top-level keys")

    obligations = value.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        raise ValueError("bootstrap plan obligations must be non-empty")
    obligation_ids: list[str] = []
    for obligation in obligations:
        if not isinstance(obligation, dict) or set(obligation) != OBLIGATION_KEYS:
            raise ValueError("bootstrap plan obligation is malformed")
        identifier = obligation.get("id")
        if not isinstance(identifier, str) or not BOOTSTRAP_ID_RE.fullmatch(identifier):
            raise ValueError("bootstrap plan obligation has an invalid ID")
        obligation_ids.append(identifier)
        _require_sorted_unique_strings(
            obligation.get("ownership_roots"), f"{identifier}.ownership_roots"
        )
        _require_sorted_unique_strings(
            obligation.get("referenced_ids"), f"{identifier}.referenced_ids"
        )
        _require_sorted_unique_strings(
            obligation.get("depends_on"), f"{identifier}.depends_on"
        )
        objective = obligation.get("objective")
        if (
            not isinstance(objective, str)
            or not objective.strip()
            or objective != objective.strip()
            or any(ord(character) < 32 or ord(character) == 127 for character in objective)
        ):
            raise ValueError(f"{identifier}.objective must be non-blank and trimmed")
        checks = obligation.get("acceptance_checks")
        if not isinstance(checks, list) or not checks:
            raise ValueError(f"{identifier}.acceptance_checks must be non-empty")
        check_ids: list[str] = []
        for check in checks:
            if not isinstance(check, dict):
                raise ValueError(f"{identifier}.acceptance_checks contains a malformed check")
            check_id = check.get("id")
            command = check.get("command")
            if not isinstance(check_id, str):
                raise ValueError(f"{identifier}.acceptance_checks contains an invalid ID")
            if (
                not isinstance(command, str)
                or not command.strip()
                or command != command.strip()
                or any(ord(character) < 32 or ord(character) == 127 for character in command)
            ):
                raise ValueError(f"{identifier}.{check_id}.command must be non-blank and trimmed")
            check_ids.append(check_id)
        if check_ids != sorted(check_ids) or len(check_ids) != len(set(check_ids)):
            raise ValueError(f"{identifier}.acceptance_checks must be sorted by unique ID")
    if obligation_ids != sorted(obligation_ids) or len(obligation_ids) != len(set(obligation_ids)):
        raise ValueError("bootstrap plan obligations must be sorted by unique ID")

    review = value.get("review")
    if not isinstance(review, dict):
        raise ValueError("bootstrap plan review is malformed")
    reviewer = review.get("reviewer")
    if (
        not isinstance(reviewer, str)
        or not reviewer.strip()
        or reviewer != reviewer.strip()
        or reviewer.upper() in PLACEHOLDER_REVIEWERS
        or any(ord(character) < 32 or ord(character) == 127 for character in reviewer)
    ):
        raise ValueError("bootstrap plan reviewer must be a non-placeholder identity")
    reviewed_at = review.get("reviewed_at")
    if not isinstance(reviewed_at, str) or not TIMESTAMP_RE.fullmatch(reviewed_at):
        raise ValueError("bootstrap plan reviewed_at must be a canonical UTC timestamp")
    try:
        datetime.strptime(reviewed_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("bootstrap plan reviewed_at is not a real UTC timestamp") from exc

    expected_content_digest = canonical_digest(_plan_content_material(value))
    if value.get("plan_content_digest") != expected_content_digest:
        raise ValueError("plan_content_digest does not match canonical plan content")
    if review.get("reviewed_content_digest") != expected_content_digest:
        raise ValueError("review does not bind the canonical plan content digest")
    expected_plan_digest = canonical_digest(_plan_digest_material(value))
    if value.get("bootstrap_plan_digest") != expected_plan_digest:
        raise ValueError("bootstrap_plan_digest does not match canonical reviewed plan")
    if path is not None and path.stem != expected_plan_digest.removeprefix("sha256:"):
        raise ValueError("bootstrap plan filename does not match its digest")
    return value


def validate_plan_file(path: Path) -> dict[str, Any]:
    plan = validate_reviewed_plan(_load_json(path), path)
    if path.read_text(encoding="utf-8") != serialized_document(plan):
        raise ValueError("stored bootstrap plan bytes are not canonical")
    return plan


def _blocker(
    code: str,
    scope: str,
    detail: str,
    ids: Iterable[str] = (),
) -> dict[str, Any]:
    value: dict[str, Any] = {"code": code, "scope": scope, "detail": detail}
    normalized_ids = sorted(set(ids))
    if normalized_ids:
        value["ids"] = normalized_ids
    return value


def _catalog_ids(snapshot: Mapping[str, Any]) -> set[str]:
    catalogs = snapshot["catalogs"]
    assert isinstance(catalogs, Mapping)
    result: set[str] = set()
    for value in catalogs.values():
        if not isinstance(value, list):
            continue
        for row in value:
            if isinstance(row, str):
                result.add(row)
            elif isinstance(row, Mapping) and isinstance(row.get("id"), str):
                result.add(str(row["id"]))
    quality = snapshot.get("quality_gates")
    if isinstance(quality, Mapping):
        for key in ("definition_of_ready", "definition_of_done"):
            group = quality.get(key)
            if isinstance(group, Mapping) and isinstance(group.get("ids"), list):
                result.update(item for item in group["ids"] if isinstance(item, str))
    return result


def _component_map(snapshot: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    catalogs = snapshot["catalogs"]
    assert isinstance(catalogs, Mapping)
    components = catalogs.get("components")
    assert isinstance(components, list)
    return {
        str(row["id"]): dict(row)
        for row in components
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }


def _dependency_cycle_ids(obligations: list[dict[str, Any]]) -> list[str]:
    edges = {
        str(row["id"]): [str(item) for item in row["depends_on"]]
        for row in obligations
    }
    visiting: set[str] = set()
    visited: set[str] = set()
    stack: list[str] = []
    cycle_ids: set[str] = set()

    def visit(identifier: str) -> None:
        if identifier in visited:
            return
        if identifier in visiting:
            cycle_ids.update(stack[stack.index(identifier) :])
            return
        visiting.add(identifier)
        stack.append(identifier)
        for dependency in edges.get(identifier, []):
            if dependency in edges:
                visit(dependency)
        stack.pop()
        visiting.remove(identifier)
        visited.add(identifier)

    for identifier in sorted(edges):
        visit(identifier)
    return sorted(cycle_ids)


def _roots_overlap(left: str, right: str) -> bool:
    return left == right or left.startswith(right + "/") or right.startswith(left + "/")


def _path_is_at_or_below(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def _transitively_depends(
    edges: Mapping[str, list[str]],
    identifier: str,
    dependency: str,
) -> bool:
    """Return whether ``identifier`` is ordered after ``dependency``."""

    if identifier == dependency:
        return False
    pending = list(edges.get(identifier, []))
    visited: set[str] = set()
    while pending:
        candidate = pending.pop()
        if candidate == dependency:
            return True
        if candidate in visited:
            continue
        visited.add(candidate)
        pending.extend(edges.get(candidate, []))
    return False


def compile_bootstrap_scope(snapshot: object, plan: object) -> dict[str, Any]:
    """Compile an exact reviewed plan into READY or deterministic BLOCKED scope."""

    if not isinstance(snapshot, dict):
        raise ValueError("spec snapshot must be an object")
    snapshot_exporter.validate_snapshot(snapshot)
    reviewed_plan = validate_reviewed_plan(plan)

    blockers: list[dict[str, Any]] = []
    snapshot_digest = str(snapshot["snapshot_digest"])
    plan_snapshot_digest = str(reviewed_plan["spec_snapshot_digest"])
    if plan_snapshot_digest != snapshot_digest:
        blockers.append(
            _blocker(
                "SNAPSHOT_BINDING_MISMATCH",
                "bootstrap-plan",
                "plan is not reviewed against the supplied specification snapshot",
                [plan_snapshot_digest, snapshot_digest],
            )
        )

    catalogs = snapshot["catalogs"]
    assert isinstance(catalogs, Mapping)
    catalog_ids = _catalog_ids(snapshot)
    source_ids = set(snapshot["sources"])
    components = _component_map(snapshot)
    work_packages = set(catalogs["work_packages"])

    for work_package in ALLOWED_WORK_PACKAGES:
        if work_package not in work_packages:
            blockers.append(
                _blocker(
                    "BOOTSTRAP_WORK_PACKAGE_UNKNOWN",
                    "bootstrap-policy",
                    "allowed preparation work package is absent from the snapshot catalog",
                    [work_package],
                )
            )
        if work_package not in source_ids:
            blockers.append(
                _blocker(
                    "BOOTSTRAP_WORK_PACKAGE_SOURCE_MISSING",
                    "bootstrap-policy",
                    "allowed preparation work package has no exported source locator",
                    [work_package],
                )
            )

    obligations = copy.deepcopy(reviewed_plan["obligations"])
    assert isinstance(obligations, list)
    known_obligation_ids = {str(row["id"]) for row in obligations}
    declared_roots: list[tuple[str, str]] = []

    for obligation in obligations:
        assert isinstance(obligation, dict)
        identifier = str(obligation["id"])
        component_id = str(obligation["component_id"])
        work_package_id = str(obligation["work_package_id"])
        references = [str(item) for item in obligation["referenced_ids"]]
        roots = [str(item) for item in obligation["ownership_roots"]]
        dependencies = [str(item) for item in obligation["depends_on"]]

        component = components.get(component_id)
        if component is None:
            blockers.append(
                _blocker(
                    "BOOTSTRAP_COMPONENT_UNKNOWN",
                    identifier,
                    "obligation component is absent from the snapshot catalog",
                    [component_id],
                )
            )
        else:
            actual_work_package = component.get("work_package")
            if actual_work_package != work_package_id:
                blockers.append(
                    _blocker(
                        "COMPONENT_WORK_PACKAGE_MISMATCH",
                        identifier,
                        "declared work package differs from the component catalog",
                        [component_id, work_package_id, str(actual_work_package)],
                    )
                )
            component_root = str(component["target_path"])
            outside_roots = sorted(
                root for root in roots if not _path_is_at_or_below(root, component_root)
            )
            if outside_roots:
                blockers.append(
                    _blocker(
                        "OWNERSHIP_ROOT_OUTSIDE_COMPONENT",
                        identifier,
                        "each ownership root must be the component target_path or a descendant",
                        sorted(set(outside_roots + [component_root])),
                    )
                )

        if component_id not in source_ids:
            blockers.append(
                _blocker(
                    "COMPONENT_SOURCE_MISSING",
                    identifier,
                    "component has no exported source locator",
                    [component_id],
                )
            )
        if work_package_id not in work_packages:
            blockers.append(
                _blocker(
                    "WORK_PACKAGE_UNKNOWN",
                    identifier,
                    "work package is absent from the snapshot catalog",
                    [work_package_id],
                )
            )
        if work_package_id not in source_ids:
            blockers.append(
                _blocker(
                    "WORK_PACKAGE_SOURCE_MISSING",
                    identifier,
                    "work package has no exported source locator",
                    [work_package_id],
                )
            )

        mandatory_references = {component_id, work_package_id}
        missing_mandatory = sorted(mandatory_references - set(references))
        if missing_mandatory:
            blockers.append(
                _blocker(
                    "OBLIGATION_PROVENANCE_INCOMPLETE",
                    identifier,
                    "referenced_ids must bind the component and work package sources",
                    missing_mandatory,
                )
            )
        unknown_catalog = sorted(set(references) - catalog_ids)
        if unknown_catalog:
            blockers.append(
                _blocker(
                    "REFERENCED_ID_UNKNOWN",
                    identifier,
                    "referenced IDs are absent from normalized snapshot catalogs",
                    unknown_catalog,
                )
            )
        missing_sources = sorted(set(references) - source_ids)
        if missing_sources:
            blockers.append(
                _blocker(
                    "REFERENCED_SOURCE_MISSING",
                    identifier,
                    "referenced IDs have no exported source locator",
                    missing_sources,
                )
            )
        release_gates = sorted(item for item in references if item.startswith("DOD-"))
        if release_gates:
            blockers.append(
                _blocker(
                    "RELEASE_GATE_REFERENCE_FORBIDDEN",
                    identifier,
                    "preparation-only obligations must not claim whole-release gates",
                    release_gates,
                )
            )

        unknown_dependencies = sorted(set(dependencies) - known_obligation_ids)
        if unknown_dependencies:
            blockers.append(
                _blocker(
                    "DEPENDENCY_UNKNOWN",
                    identifier,
                    "depends_on references unknown bootstrap obligations",
                    unknown_dependencies,
                )
            )
        if identifier in dependencies:
            blockers.append(
                _blocker(
                    "DEPENDENCY_SELF_REFERENCE",
                    identifier,
                    "obligation depends on itself",
                    [identifier],
                )
            )

        for root in roots:
            declared_roots.append((identifier, root))

    cycle_ids = _dependency_cycle_ids(obligations)
    if cycle_ids:
        blockers.append(
            _blocker(
                "DEPENDENCY_CYCLE",
                "bootstrap-plan",
                "bootstrap obligation dependency graph contains a cycle",
                cycle_ids,
            )
        )

    dependency_edges = {
        str(row["id"]): [str(item) for item in row["depends_on"]]
        for row in obligations
    }
    for index, (left_id, left_root) in enumerate(declared_roots):
        for right_id, right_root in declared_roots[index + 1 :]:
            # Multiple declared roots within one task share one execution
            # boundary and therefore cannot race each other.
            if left_id == right_id:
                continue
            if not _roots_overlap(left_root, right_root):
                continue
            ordered = _transitively_depends(
                dependency_edges, left_id, right_id
            ) or _transitively_depends(dependency_edges, right_id, left_id)
            if not ordered:
                blockers.append(
                    _blocker(
                        "OWNERSHIP_OVERLAP_UNORDERED",
                        f"{left_id}:{right_id}",
                        "overlapping ownership roots require transitive dependency ordering",
                        [left_id, right_id, left_root, right_root],
                    )
                )

    unique_blockers = {canonical_json(blocker): blocker for blocker in blockers}
    normalized_blockers = sorted(
        unique_blockers.values(),
        key=lambda item: (
            item["code"],
            item["scope"],
            item["detail"],
            tuple(item.get("ids", [])),
        ),
    )
    scope_material = {
        "schema_version": 1,
        "kind": "bootstrap-scope",
        "scope_class": "PREPARATION_ONLY",
        "authorizes_release": False,
        "bootstrap_plan_digest": reviewed_plan["bootstrap_plan_digest"],
        "spec_snapshot_digest": snapshot_digest,
        "allowed_work_packages": list(ALLOWED_WORK_PACKAGES),
        "obligations": obligations,
    }
    result = {
        **scope_material,
        "status": "BLOCKED" if normalized_blockers else "READY",
        "bootstrap_scope_digest": canonical_digest(scope_material),
        "blockers": normalized_blockers,
    }
    return validate_compiled_scope(result)


def _scope_digest_material(scope: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": scope.get("schema_version"),
        "kind": scope.get("kind"),
        "scope_class": scope.get("scope_class"),
        "authorizes_release": scope.get("authorizes_release"),
        "bootstrap_plan_digest": scope.get("bootstrap_plan_digest"),
        "spec_snapshot_digest": scope.get("spec_snapshot_digest"),
        "allowed_work_packages": scope.get("allowed_work_packages"),
        "obligations": scope.get("obligations"),
    }


def validate_compiled_scope(
    value: object,
    path: Path | None = None,
) -> dict[str, Any]:
    """Validate a READY or diagnostic BLOCKED compiled bootstrap scope."""

    _raise_schema_issues(value, SCOPE_SCHEMA_PATH, "bootstrap scope")
    if not isinstance(value, dict) or set(value) != SCOPE_KEYS:
        raise ValueError("bootstrap scope has missing or unexpected top-level keys")
    obligations = value.get("obligations")
    if not isinstance(obligations, list):
        raise ValueError("bootstrap scope obligations must be an array")
    obligation_ids = [row.get("id") for row in obligations if isinstance(row, dict)]
    if obligation_ids != sorted(obligation_ids) or len(obligation_ids) != len(set(obligation_ids)):
        raise ValueError("bootstrap scope obligations must be sorted by unique ID")
    for obligation in obligations:
        if not isinstance(obligation, dict) or set(obligation) != OBLIGATION_KEYS:
            raise ValueError("bootstrap scope obligation is malformed")
        identifier = str(obligation["id"])
        _require_sorted_unique_strings(
            obligation.get("ownership_roots"), f"{identifier}.ownership_roots"
        )
        _require_sorted_unique_strings(
            obligation.get("referenced_ids"), f"{identifier}.referenced_ids"
        )
        _require_sorted_unique_strings(
            obligation.get("depends_on"), f"{identifier}.depends_on"
        )
        checks = obligation.get("acceptance_checks")
        assert isinstance(checks, list)
        check_ids = [row.get("id") for row in checks if isinstance(row, dict)]
        if check_ids != sorted(check_ids) or len(check_ids) != len(set(check_ids)):
            raise ValueError(f"{identifier}.acceptance_checks must be sorted by unique ID")

    blockers = value.get("blockers")
    if not isinstance(blockers, list):
        raise ValueError("bootstrap scope blockers must be an array")
    expected_status = "BLOCKED" if blockers else "READY"
    if value.get("status") != expected_status:
        raise ValueError("bootstrap scope status does not match blockers")
    normalized_blockers = sorted(
        blockers,
        key=lambda item: (
            item["code"],
            item["scope"],
            item["detail"],
            tuple(item.get("ids", [])),
        ),
    )
    if blockers != normalized_blockers or len({canonical_json(row) for row in blockers}) != len(blockers):
        raise ValueError("bootstrap scope blockers must be canonical and unique")
    for blocker in blockers:
        if "ids" in blocker:
            _require_sorted_unique_strings(blocker["ids"], "blocker.ids")

    expected_digest = canonical_digest(_scope_digest_material(value))
    if value.get("bootstrap_scope_digest") != expected_digest:
        raise ValueError("bootstrap_scope_digest does not match canonical scope content")
    if path is not None and path.stem != expected_digest.removeprefix("sha256:"):
        raise ValueError("bootstrap scope filename does not match its digest")
    return value


def validate_ready_scope(
    value: object,
    path: Path | None = None,
) -> dict[str, Any]:
    scope = validate_compiled_scope(value, path)
    if scope["status"] != "READY" or scope["blockers"] != []:
        raise ValueError("only blocker-free READY bootstrap scopes may be stored")
    return scope


def _safe_output_directory(output_directory: Path, label: str) -> None:
    absolute_output = output_directory.absolute()
    try:
        relative = absolute_output.relative_to(ROOT.absolute())
    except ValueError:
        relative = None
    if relative is not None:
        cursor = ROOT.absolute()
        for part in relative.parts:
            cursor /= part
            if cursor.is_symlink():
                raise ValueError(f"{label} output path must not traverse a symlink: {cursor}")
    if output_directory.is_symlink():
        raise ValueError(f"{label} output directory must not be a symlink: {output_directory}")


def _write_content_addressed(
    value: dict[str, Any],
    *,
    digest_field: str,
    output_directory: Path,
    label: str,
) -> Path:
    _safe_output_directory(output_directory, label)
    output_directory.mkdir(parents=True, exist_ok=True)
    _safe_output_directory(output_directory, label)
    filename = str(value[digest_field]).removeprefix("sha256:") + ".json"
    path = output_directory / filename
    serialized = serialized_document(value).encode("utf-8")

    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_flags |= getattr(os, "O_NOFOLLOW", 0)
    directory_fd = os.open(output_directory, directory_flags)
    temporary_name: str | None = None

    def require_identical_existing() -> None:
        try:
            metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise ValueError(f"{label} artifact disappeared during collision check: {path}") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"refusing to replace non-identical {label} artifact: {path}")
        descriptor = os.open(
            filename,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=directory_fd,
        )
        try:
            chunks: list[bytes] = []
            while True:
                chunk = os.read(descriptor, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(descriptor)
        if b"".join(chunks) != serialized:
            raise ValueError(f"refusing to replace non-identical {label} artifact: {path}")

    try:
        try:
            os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            require_identical_existing()
            return path

        temporary_name = f".{filename}.{secrets.token_hex(8)}.tmp"
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o644,
            dir_fd=directory_fd,
        )
        try:
            offset = 0
            while offset < len(serialized):
                offset += os.write(descriptor, serialized[offset:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.link(
                temporary_name,
                filename,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
                follow_symlinks=False,
            )
        except FileExistsError:
            require_identical_existing()
        else:
            os.fsync(directory_fd)

        opened_directory = os.fstat(directory_fd)
        current_directory = os.stat(output_directory, follow_symlinks=False)
        if (
            opened_directory.st_dev != current_directory.st_dev
            or opened_directory.st_ino != current_directory.st_ino
        ):
            raise ValueError(f"{label} output directory changed during atomic write")
        return path
    finally:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
        os.close(directory_fd)


def write_reviewed_plan(
    value: object,
    output_directory: Path = BOOTSTRAP_PLAN_DIRECTORY,
) -> Path:
    plan = validate_reviewed_plan(value)
    return _write_content_addressed(
        plan,
        digest_field="bootstrap_plan_digest",
        output_directory=output_directory,
        label="bootstrap plan",
    )


def write_ready_scope(
    value: object,
    output_directory: Path = BOOTSTRAP_SCOPE_DIRECTORY,
) -> Path:
    scope = validate_ready_scope(value)
    return _write_content_addressed(
        scope,
        digest_field="bootstrap_scope_digest",
        output_directory=output_directory,
        label="bootstrap scope",
    )


def validate_scope_file(
    path: Path,
    *,
    snapshot_directory: Path = SNAPSHOT_DIRECTORY,
    plan_directory: Path = BOOTSTRAP_PLAN_DIRECTORY,
    snapshot_reader: object | None = None,
) -> dict[str, Any]:
    """Replay one stored READY scope from its exact stored plan and snapshot."""

    stored = validate_ready_scope(_load_json(path), path)
    plan_digest = str(stored["bootstrap_plan_digest"])
    plan_path = plan_directory / (plan_digest.removeprefix("sha256:") + ".json")
    plan = validate_plan_file(plan_path)
    snapshot_digest = str(stored["spec_snapshot_digest"])
    snapshot_path = snapshot_directory / (snapshot_digest.removeprefix("sha256:") + ".json")
    if snapshot_reader is None:
        snapshot_reader = snapshot_exporter.GitReader(ROOT)
    snapshot = snapshot_exporter.validate_snapshot_file(snapshot_path, snapshot_reader)
    replayed = compile_bootstrap_scope(snapshot, plan)
    if replayed.get("status") != "READY":
        raise ValueError("stored bootstrap scope no longer replays as READY")
    if replayed != stored:
        raise ValueError("stored bootstrap scope does not match deterministic replay")
    if path.read_text(encoding="utf-8") != serialized_document(stored):
        raise ValueError("stored bootstrap scope bytes are not canonical")
    return stored


def _require_canonical_parent(path: Path, directory: Path, label: str) -> None:
    if path.absolute().parent != directory.absolute():
        raise ValueError(f"{label} requires a canonical artifact under {directory.relative_to(ROOT)}")


def load_canonical_export_plan(path: Path) -> dict[str, Any]:
    _require_canonical_parent(path, BOOTSTRAP_PLAN_DIRECTORY, "bootstrap scope export")
    return validate_plan_file(path.absolute())


def load_canonical_export_snapshot(path: Path) -> dict[str, Any]:
    _require_canonical_parent(path, SNAPSHOT_DIRECTORY, "bootstrap scope export")
    # Validate the path boundary before invoking the stronger Git replay.
    _load_json(path.absolute())
    return snapshot_exporter.validate_snapshot_file(
        path.absolute(),
        snapshot_exporter.GitReader(ROOT),
    )


def validate_plan_snapshot(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Git-replay the exact canonical snapshot named by a reviewed plan."""

    snapshot_digest = str(plan["spec_snapshot_digest"])
    snapshot_path = SNAPSHOT_DIRECTORY / (
        snapshot_digest.removeprefix("sha256:") + ".json"
    )
    snapshot = snapshot_exporter.validate_snapshot_file(
        snapshot_path,
        snapshot_exporter.GitReader(ROOT),
    )
    if snapshot.get("snapshot_digest") != snapshot_digest:
        raise ValueError("bootstrap plan is bound to a different specification snapshot")
    return snapshot


def _digest_or_path(value: str, directory: Path) -> Path:
    if DIGEST_RE.fullmatch(value):
        return directory / (value.removeprefix("sha256:") + ".json")
    return Path(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("compile", "export"):
        command_parser = subparsers.add_parser(command)
        command_parser.add_argument("snapshot", type=Path)
        command_parser.add_argument("plan", type=Path)
    build_plan_parser = subparsers.add_parser("build-plan")
    build_plan_parser.add_argument("draft", type=Path)
    build_plan_parser.add_argument("--reviewer", required=True)
    build_plan_parser.add_argument("--reviewed-at", required=True)
    store_plan_parser = subparsers.add_parser("store-plan")
    store_plan_parser.add_argument("plan", type=Path)
    verify_plan_parser = subparsers.add_parser("verify-plan")
    verify_plan_parser.add_argument("plan")
    verify_scope_parser = subparsers.add_parser("verify")
    verify_scope_parser.add_argument("scope")
    args = parser.parse_args(argv)

    try:
        if args.command == "build-plan":
            draft = _load_json(args.draft)
            if not isinstance(draft, dict) or set(draft) != {
                "spec_snapshot_digest",
                "obligations",
            }:
                raise ValueError(
                    "foundation plan draft must contain only spec_snapshot_digest and obligations"
                )
            plan = build_reviewed_plan(
                spec_snapshot_digest=draft["spec_snapshot_digest"],
                obligations=draft["obligations"],
                reviewer=args.reviewer,
                reviewed_at=args.reviewed_at,
            )
            print(serialized_document(plan), end="")
            return 0
        if args.command == "store-plan":
            plan = validate_reviewed_plan(_load_json(args.plan))
            validate_plan_snapshot(plan)
            print(write_reviewed_plan(plan))
            return 0
        if args.command == "verify-plan":
            path = _digest_or_path(args.plan, BOOTSTRAP_PLAN_DIRECTORY)
            plan = validate_plan_file(path)
            validate_plan_snapshot(plan)
            print(plan["bootstrap_plan_digest"])
            return 0
        if args.command == "verify":
            path = _digest_or_path(args.scope, BOOTSTRAP_SCOPE_DIRECTORY)
            scope = validate_scope_file(path)
            print(scope["bootstrap_scope_digest"])
            return 0
        if args.command == "export":
            snapshot = load_canonical_export_snapshot(args.snapshot)
            plan = load_canonical_export_plan(args.plan)
        else:
            snapshot = _load_json(args.snapshot)
            plan = _load_json(args.plan)
        result = compile_bootstrap_scope(snapshot, plan)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"compile-bootstrap-scope: {exc}", file=sys.stderr)
        return 2

    print(serialized_document(result), end="")
    if result["status"] != "READY":
        return 1
    if args.command == "export":
        try:
            print(write_ready_scope(result))
        except (OSError, ValueError) as exc:
            print(f"compile-bootstrap-scope: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
