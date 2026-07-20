"""Compose lifecycle facts only from one exact committed repository state.

The lifecycle oracle intentionally accepts caller-owned dictionaries.  This
module is the narrower trust boundary that prepares those dictionaries for a
manager: every durable input is read from one resolved Git commit, immutable
digests are replayed, current-attempt records are selected without accepting
stale records, and Git relationships are queried directly.

Composition is read-only.  It neither authenticates record producers or
recorded command execution nor grants activation or state-mutation authority.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS = PROJECT_ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import json_schema as checked_json_schema  # noqa: E402

from automation.manager import repository as repository_io  # noqa: E402
from automation.validators import bootstrap_coverage, scope_coverage  # noqa: E402
from automation.validators import execution_facts, readiness  # noqa: E402


RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

ATTEMPT_BINDING_FIELDS = (
    "run_id",
    "task_id",
    "attempt",
    "attempt_id",
    "task_contract_digest",
    "spec_snapshot_digest",
    "scope_kind",
    "scope_digest",
    "base_commit",
    "candidate_commit",
)


class FactCompositionError(ValueError):
    """A committed fact set is missing, ambiguous, stale, or inconsistent."""

    def __init__(self, findings: str | Sequence[str]) -> None:
        if isinstance(findings, str):
            normalized = (findings,)
        else:
            normalized = tuple(findings)
        self.findings = normalized
        super().__init__("\n".join(normalized))


def _strict_json_loads(content: bytes, label: str) -> dict[str, Any]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FactCompositionError(f"{label}: input is not UTF-8") from exc

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise FactCompositionError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> object:
        raise FactCompositionError(
            f"{label}: non-finite JSON number {token!r} is forbidden"
        )

    try:
        value = json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise FactCompositionError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise FactCompositionError(f"{label}: top-level value must be an object")
    return value


def _front_matter(content: bytes, label: str) -> tuple[dict[str, Any], str]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FactCompositionError(f"{label}: input is not UTF-8") from exc
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise FactCompositionError(f"{label}: invalid JSON front matter")
    encoded, body = text[4:].split("\n---\n", 1)
    value = _strict_json_loads(encoded.encode("utf-8"), f"{label} front matter")
    return value, body


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FactCompositionError(f"value is not finite canonical JSON: {exc}") from exc


def _canonical_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def _bytes_digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _schema_validate(
    name: str,
    value: object,
    label: str,
    *,
    repo: Path,
    commit: str,
    inputs: dict[str, bytes],
) -> None:
    schema_path = f"automation/schemas/{name}.schema.json"
    _schema_validate_path(
        schema_path,
        value,
        label,
        schema_label=name,
        repo=repo,
        commit=commit,
        inputs=inputs,
    )


def _schema_validate_path(
    schema_path: str,
    value: object,
    label: str,
    *,
    schema_label: str,
    repo: Path,
    commit: str,
    inputs: dict[str, bytes],
) -> None:
    try:
        content = _read(repo, commit, schema_path)
        inputs[schema_path] = content
        schema = _strict_json_loads(content, schema_path)
        checked_json_schema.check_schema(schema)
        issues = checked_json_schema.validate(value, schema)
    except (OSError, checked_json_schema.SchemaError) as exc:
        raise FactCompositionError(
            f"{label}: checked-in {schema_label} schema is unavailable or unsupported: {exc}"
        ) from exc
    if issues:
        raise FactCompositionError(
            [f"{label}: schema {schema_label}: {issue}" for issue in issues]
        )


def _read(repo: Path, commit: str, path: str) -> bytes:
    try:
        return repository_io.read_commit_file(repo, commit, path)
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(f"{path}: committed input is unavailable: {exc}") from exc


def _paths(repo: Path, commit: str, prefix: str) -> tuple[str, ...]:
    try:
        values = tuple(repository_io.list_commit_files(repo, commit, prefix))
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(
            f"{prefix}: cannot enumerate exact committed inputs: {exc}"
        ) from exc
    if values != tuple(sorted(values)) or len(values) != len(set(values)):
        raise FactCompositionError(
            f"{prefix}: Git file enumeration is not sorted and unique"
        )
    return values


def _blob_id(repo: Path, commit: str, path: str) -> str:
    try:
        kind = repository_io.git(repo, ["cat-file", "-t", f"{commit}:{path}"])
        if kind.stdout.strip() != b"blob":
            raise FactCompositionError(f"{path}: committed input is not a blob")
        result = repository_io.git(repo, ["rev-parse", "--verify", f"{commit}:{path}"])
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(f"{path}: cannot resolve exact Git blob: {exc}") from exc
    try:
        value = result.stdout.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise FactCompositionError(f"{path}: Git returned a non-ASCII blob ID") from exc
    if re.fullmatch(r"[0-9a-f]{40,64}", value) is None:
        raise FactCompositionError(f"{path}: Git returned an invalid blob ID {value!r}")
    return value


def _provenance(repo: Path, commit: str, inputs: Mapping[str, bytes]) -> list[dict[str, str]]:
    return [
        {
            "path": path,
            "blob_id": _blob_id(repo, commit, path),
            "content_digest": _bytes_digest(inputs[path]),
        }
        for path in sorted(inputs)
    ]


def _manifest_digest(manifest: Mapping[str, Any]) -> str:
    return _canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_digest"}
    )


def _task_digest(task: Mapping[str, Any], body: str) -> str:
    immutable = task.get("immutable")
    if not isinstance(immutable, Mapping):
        raise FactCompositionError("task: immutable must be an object")
    material = {
        "immutable": {
            key: value
            for key, value in immutable.items()
            if key not in {"task_contract_digest", "manifest_digest"}
        },
        "body": body.replace("\r\n", "\n").strip() + "\n",
    }
    return _canonical_digest(material)


def _scope_digest(scope: Mapping[str, Any]) -> tuple[str, str]:
    kind = scope.get("kind")
    if kind == "release-scope":
        material = {
            "schema_version": scope.get("schema_version"),
            "spec_snapshot_digest": scope.get("spec_snapshot_digest"),
            "release_profile_id": scope.get("release_profile_id"),
            "capability_dispositions": scope.get("capability_dispositions"),
            "obligations": scope.get("obligations"),
        }
        return "RELEASE", _canonical_digest(material)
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
        return "BOOTSTRAP", _canonical_digest(material)
    raise FactCompositionError("scope: expected release-scope or bootstrap-scope")


def _validate_bootstrap_plan(
    *,
    repo: Path,
    commit: str,
    inputs: dict[str, bytes],
    scope: Mapping[str, Any],
) -> dict[str, Any]:
    """Replay the exact reviewed plan referenced by a BOOTSTRAP scope.

    This verifies the recorded attestation and content bindings.  It does not
    authenticate that the named reviewer is a human or was authorized.
    """

    plan_digest = scope.get("bootstrap_plan_digest")
    if not isinstance(plan_digest, str) or DIGEST_RE.fullmatch(plan_digest) is None:
        raise FactCompositionError("bootstrap plan: scope has an invalid plan digest")
    plan_path = f"backlog/bootstrap-plans/{plan_digest.removeprefix('sha256:')}.json"
    inputs[plan_path] = _read(repo, commit, plan_path)
    plan = _strict_json_loads(inputs[plan_path], plan_path)

    schema_path = "backlog/schemas/bootstrap-plan.schema.json"
    inputs[schema_path] = _read(repo, commit, schema_path)
    schema = _strict_json_loads(inputs[schema_path], schema_path)
    try:
        checked_json_schema.check_schema(schema)
        issues = checked_json_schema.validate(plan, schema)
    except checked_json_schema.SchemaError as exc:
        raise FactCompositionError(
            f"bootstrap plan: checked-in schema is unavailable or unsupported: {exc}"
        ) from exc
    if issues:
        raise FactCompositionError(
            [f"bootstrap plan: schema: {issue}" for issue in issues]
        )

    content = {
        "schema_version": plan.get("schema_version"),
        "kind": plan.get("kind"),
        "scope_class": plan.get("scope_class"),
        "authorizes_release": plan.get("authorizes_release"),
        "spec_snapshot_digest": plan.get("spec_snapshot_digest"),
        "allowed_work_packages": plan.get("allowed_work_packages"),
        "obligations": plan.get("obligations"),
    }
    content_digest = _canonical_digest(content)
    review = plan.get("review")
    if not isinstance(review, Mapping):
        raise FactCompositionError("bootstrap plan: review attestation is malformed")
    if (
        plan.get("plan_content_digest") != content_digest
        or review.get("status") != "APPROVED"
        or review.get("reviewed_content_digest") != content_digest
    ):
        raise FactCompositionError(
            "bootstrap plan: exact content/review attestation replay failed"
        )
    digest_material = {**content, "plan_content_digest": content_digest, "review": review}
    if (
        plan.get("bootstrap_plan_digest") != _canonical_digest(digest_material)
        or plan.get("bootstrap_plan_digest") != plan_digest
    ):
        raise FactCompositionError("bootstrap plan: reviewed plan digest replay failed")
    for field in (
        "scope_class",
        "authorizes_release",
        "spec_snapshot_digest",
        "allowed_work_packages",
        "obligations",
    ):
        if plan.get(field) != scope.get(field):
            raise FactCompositionError(
                f"bootstrap plan: compiled scope differs for {field}"
            )
    return plan


def _classify_record(value: Mapping[str, Any], path: str) -> str:
    kind = value.get("kind")
    if kind == "readiness-assessment":
        if "requested_outcome" in value or "record_id" in value:
            raise FactCompositionError(
                f"{path}: readiness record contains a conflicting record marker"
            )
        return "readiness-assessment"
    if kind == "task-done-gate":
        if any(marker in value for marker in ("requested_outcome", "verdict", "record_id")):
            raise FactCompositionError(
                f"{path}: task DoD record contains a conflicting record marker"
            )
        return "task-done-gate"
    matches: list[str] = []
    for name, marker in (
        ("result", "requested_outcome"),
        ("review", "verdict"),
        ("evidence", "record_id"),
    ):
        if marker in value:
            matches.append(name)
    if len(matches) != 1:
        raise FactCompositionError(
            f"{path}: record classification is ambiguous or unknown: {sorted(matches)!r}"
        )
    return matches[0]


def _attempt_binding(task: Mapping[str, Any]) -> dict[str, object]:
    immutable = task["immutable"]
    execution = task["execution"]
    return {
        "run_id": immutable.get("run_id"),
        "task_id": immutable.get("id"),
        "attempt": execution.get("attempt"),
        "attempt_id": execution.get("attempt_id"),
        "task_contract_digest": immutable.get("task_contract_digest"),
        "spec_snapshot_digest": immutable.get("spec_snapshot_digest"),
        "scope_kind": immutable.get("scope_kind"),
        "scope_digest": immutable.get("scope_digest"),
        "base_commit": execution.get("base_commit"),
        "candidate_commit": execution.get("candidate_commit"),
    }


def _record_is_current(record: Mapping[str, Any], binding: Mapping[str, object]) -> bool:
    return all(record.get(field) == binding[field] for field in ATTEMPT_BINDING_FIELDS)


def _stale_description(path: str, record_type: str, value: Mapping[str, Any]) -> dict[str, object]:
    return {
        "path": path,
        "record_type": record_type,
        "reason": "STALE_ATTEMPT_REJECTED",
        "task_id": value.get("task_id"),
        "attempt": value.get("attempt"),
        "attempt_id": value.get("attempt_id"),
        "candidate_commit": value.get("candidate_commit"),
    }


def _require_commit(repo: Path, sha: object, label: str) -> str:
    if not isinstance(sha, str) or COMMIT_RE.fullmatch(sha) is None:
        raise FactCompositionError(f"{label}: expected a full lowercase commit SHA")
    try:
        result = repository_io.git(
            repo,
            ["cat-file", "-e", f"{sha}^{{commit}}"],
            allowed={0, 1, 128},
        )
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(f"{label}: Git lookup is unavailable: {exc}") from exc
    if result.returncode != 0:
        raise FactCompositionError(f"{label}: commit object {sha} is unavailable")
    return sha


def _is_ancestor(repo: Path, ancestor: str, descendant: str, label: str) -> bool:
    _require_commit(repo, ancestor, f"{label} ancestor")
    _require_commit(repo, descendant, f"{label} descendant")
    try:
        result = repository_io.git(
            repo,
            ["merge-base", "--is-ancestor", ancestor, descendant],
            allowed={0, 1},
        )
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(f"{label}: Git ancestry query is unavailable: {exc}") from exc
    return result.returncode == 0


def _validate_run_and_tasks(
    repo: Path,
    commit: str,
    inputs: dict[str, bytes],
    run_id: str,
    run: dict[str, Any],
    run_body: str,
    tasks: Mapping[str, dict[str, Any]],
    task_bodies: Mapping[str, str],
) -> None:
    del run_body  # Run Markdown is descriptive and is not part of manifest_digest.
    _schema_validate(
        "run", run, f"run {run_id}", repo=repo, commit=commit, inputs=inputs
    )
    if run.get("schema_version") != 4 or run.get("kind") != "run":
        raise FactCompositionError(f"run {run_id}: expected schema-version 4 run")
    manifest = run.get("manifest")
    if not isinstance(manifest, dict) or manifest.get("run_id") != run_id:
        raise FactCompositionError(f"run {run_id}: exact run tuple is inconsistent")
    if manifest.get("manifest_digest") != _manifest_digest(manifest):
        raise FactCompositionError(f"run {run_id}: manifest_digest replay failed")

    task_ids = manifest.get("task_ids")
    if not isinstance(task_ids, list) or set(task_ids) != set(tasks):
        raise FactCompositionError(
            f"run {run_id}: committed task set does not exactly equal manifest task_ids"
        )
    digest_map = manifest.get("task_contract_digests")
    readiness_map = manifest.get("readiness_record_digests")
    if not isinstance(digest_map, dict) or set(digest_map) != set(task_ids):
        raise FactCompositionError(
            f"run {run_id}: task_contract_digests does not exactly cover task_ids"
        )
    if not isinstance(readiness_map, dict) or set(readiness_map) != set(task_ids):
        raise FactCompositionError(
            f"run {run_id}: readiness_record_digests does not exactly cover task_ids"
        )

    tuple_fields = (
        "run_id",
        "campaign_branch",
        "manifest_digest",
        "spec_snapshot_digest",
        "scope_kind",
        "scope_digest",
    )
    for task_id in task_ids:
        task = tasks[task_id]
        _schema_validate(
            "task",
            task,
            f"task {task_id}",
            repo=repo,
            commit=commit,
            inputs=inputs,
        )
        if task.get("schema_version") != 4 or task.get("kind") != "task":
            raise FactCompositionError(f"task {task_id}: expected schema-version 4 task")
        immutable = task.get("immutable")
        execution = task.get("execution")
        if not isinstance(immutable, dict) or not isinstance(execution, dict):
            raise FactCompositionError(f"task {task_id}: malformed envelope")
        if immutable.get("id") != task_id:
            raise FactCompositionError(f"task {task_id}: filename and immutable.id differ")
        mismatches = [
            field
            for field in tuple_fields
            if immutable.get(field)
            != (run_id if field == "run_id" else manifest.get(field))
        ]
        if mismatches:
            raise FactCompositionError(
                f"task {task_id}: immutable run tuple differs: {', '.join(mismatches)}"
            )
        expected_task_digest = _task_digest(task, task_bodies[task_id])
        if immutable.get("task_contract_digest") != expected_task_digest:
            raise FactCompositionError(
                f"task {task_id}: task_contract_digest replay failed"
            )
        if digest_map.get(task_id) != expected_task_digest:
            raise FactCompositionError(f"task {task_id}: manifest task digest differs")
        if readiness_map.get(task_id) != execution.get("readiness_record_digest"):
            raise FactCompositionError(f"task {task_id}: readiness digest tuple differs")
        dependencies = immutable.get("depends_on")
        if not isinstance(dependencies, list) or not set(dependencies).issubset(tasks):
            raise FactCompositionError(
                f"task {task_id}: dependency escapes the exact manifest task set"
            )


def _validate_global_backlog(
    *,
    repo: Path,
    commit: str,
    inputs: dict[str, bytes],
    runs: Mapping[str, dict[str, Any]],
    tasks: Mapping[str, dict[str, Any]],
    task_bodies: Mapping[str, str],
) -> None:
    """Reject cross-run ambiguity in the exact committed backlog."""

    references: dict[str, list[str]] = {}
    active_runs: list[str] = []
    for run_id, run in sorted(runs.items()):
        _schema_validate(
            "run", run, f"run {run_id}", repo=repo, commit=commit, inputs=inputs
        )
        manifest = run.get("manifest")
        execution = run.get("execution")
        if (
            run.get("schema_version") != 4
            or run.get("kind") != "run"
            or not isinstance(manifest, Mapping)
            or not isinstance(execution, Mapping)
            or manifest.get("run_id") != run_id
        ):
            raise FactCompositionError(f"run {run_id}: malformed global run envelope")
        if manifest.get("manifest_digest") != _manifest_digest(manifest):
            raise FactCompositionError(f"run {run_id}: global manifest digest replay failed")
        task_ids = manifest.get("task_ids")
        if (
            not isinstance(task_ids, list)
            or any(not isinstance(item, str) for item in task_ids)
            or len(task_ids) != len(set(task_ids))
        ):
            raise FactCompositionError(f"run {run_id}: global task_ids are invalid")
        for task_id in task_ids:
            references.setdefault(task_id, []).append(run_id)
        if execution.get("state") in {"ACTIVATED", "RUNNING", "FINAL_VERIFYING"}:
            active_runs.append(run_id)
    if len(active_runs) > 1:
        raise FactCompositionError(
            "backlog: more than one exact committed active run: "
            + ", ".join(sorted(active_runs))
        )

    for task_id, task in sorted(tasks.items()):
        _schema_validate(
            "task", task, f"task {task_id}", repo=repo, commit=commit, inputs=inputs
        )
        immutable = task.get("immutable")
        if (
            task.get("schema_version") != 4
            or task.get("kind") != "task"
            or not isinstance(immutable, Mapping)
            or immutable.get("id") != task_id
        ):
            raise FactCompositionError(f"task {task_id}: malformed global task envelope")
        if immutable.get("task_contract_digest") != _task_digest(
            task, task_bodies[task_id]
        ):
            raise FactCompositionError(
                f"task {task_id}: global task contract digest replay failed"
            )
        bound_runs = references.get(task_id, [])
        if len(bound_runs) != 1:
            raise FactCompositionError(
                f"task {task_id}: must be present in exactly one committed run manifest"
            )
        if immutable.get("run_id") != bound_runs[0]:
            raise FactCompositionError(
                f"task {task_id}: immutable run binding differs from global manifest"
            )
    missing_tasks = sorted(set(references) - set(tasks))
    if missing_tasks:
        raise FactCompositionError(
            "backlog: run manifest references missing task(s): "
            + ", ".join(missing_tasks)
        )


def _validate_record_references(
    *,
    records: Sequence[tuple[str, str, dict[str, Any]]],
    runs: Mapping[str, Mapping[str, Any]],
    tasks: Mapping[str, Mapping[str, Any]],
) -> None:
    """Reject every durable record that has no exact run/task owner."""

    for path, _record_type, value in records:
        run_id = value.get("run_id")
        task_id = value.get("task_id")
        if run_id not in runs:
            raise FactCompositionError(
                f"{path}: durable record references unavailable run {run_id!r}"
            )
        if task_id not in tasks:
            raise FactCompositionError(
                f"{path}: durable record references unavailable task {task_id!r}"
            )
        task_immutable = tasks[str(task_id)].get("immutable", {})
        manifest = runs[str(run_id)].get("manifest", {})
        if (
            not isinstance(task_immutable, Mapping)
            or task_immutable.get("run_id") != run_id
            or not isinstance(manifest, Mapping)
            or task_id not in manifest.get("task_ids", [])
        ):
            raise FactCompositionError(
                f"{path}: durable record run/task binding is not in one exact manifest"
            )


def _validate_snapshot_and_scope(
    manifest: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    scope: Mapping[str, Any],
    tasks: Mapping[str, dict[str, Any]],
) -> tuple[list[str], list[str], dict[str, Any]]:
    snapshot_digest = manifest.get("spec_snapshot_digest")
    if (
        snapshot.get("schema_version") != 2
        or snapshot.get("kind") != "spec-snapshot"
        or snapshot.get("snapshot_digest") != snapshot_digest
    ):
        raise FactCompositionError("snapshot: exact manifest binding is invalid")
    expected_snapshot_digest = _canonical_digest(
        {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    )
    if expected_snapshot_digest != snapshot_digest:
        raise FactCompositionError("snapshot: snapshot_digest replay failed")

    scope_kind, computed_scope_digest = _scope_digest(scope)
    claimed_scope_digest = (
        scope.get("bootstrap_scope_digest")
        if scope_kind == "BOOTSTRAP"
        else scope.get("release_scope_digest")
    )
    if (
        manifest.get("scope_kind") != scope_kind
        or manifest.get("scope_digest") != computed_scope_digest
        or claimed_scope_digest != computed_scope_digest
        or scope.get("spec_snapshot_digest") != snapshot_digest
    ):
        raise FactCompositionError("scope: exact kind/digest/snapshot tuple is invalid")
    if scope.get("status") != "READY":
        raise FactCompositionError("scope: only exact READY scope can compose run facts")
    if scope_kind == "BOOTSTRAP" and (
        scope.get("scope_class") != "PREPARATION_ONLY"
        or scope.get("authorizes_release") is not False
    ):
        raise FactCompositionError(
            "scope: BOOTSTRAP must remain preparation-only and non-authorizing"
        )
    if scope_kind == "RELEASE" and (
        scope.get("release_profile_id") != manifest.get("release_profile_id")
    ):
        raise FactCompositionError("scope: release profile differs from manifest")

    obligations = scope.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        raise FactCompositionError("scope: obligations must be a non-empty array")
    obligation_ids = [
        item.get("id") if isinstance(item, Mapping) else None for item in obligations
    ]
    if (
        any(not isinstance(item, str) or not item for item in obligation_ids)
        or len(obligation_ids) != len(set(obligation_ids))
    ):
        raise FactCompositionError("scope: obligation IDs must be unique strings")

    if scope_kind == "BOOTSTRAP":
        coverage = bootstrap_coverage.validate_bootstrap_coverage(
            scope, tasks, expected_run_id=str(manifest["run_id"])
        )
    else:
        compatibility_tasks = {
            task_id: {
                **task,
                "immutable": {
                    **task["immutable"],
                    "release_scope_digest": task["immutable"].get("scope_digest"),
                },
            }
            for task_id, task in tasks.items()
        }
        coverage = scope_coverage.validate_scope_coverage(
            scope, compatibility_tasks, expected_run_id=str(manifest["run_id"])
        )
    if coverage.get("status") != "READY":
        raise FactCompositionError(
            "scope: exact task coverage replay failed: "
            + _canonical_json(coverage.get("errors", [])).decode("utf-8")
        )
    if coverage.get("coverage_digest") != manifest.get("coverage_digest"):
        raise FactCompositionError("scope: coverage_digest replay failed")
    if coverage.get("task_ids") != sorted(tasks):
        raise FactCompositionError("scope: coverage task set differs from manifest")

    gate_ids = sorted(
        {
            str(item["gate_id"])
            for item in obligations
            if isinstance(item, Mapping)
            and item.get("kind") == "WHOLE_RELEASE_GATE"
            and isinstance(item.get("gate_id"), str)
        }
    )
    return sorted(str(item) for item in obligation_ids), gate_ids, coverage


def _select_records(
    *,
    repo: Path,
    run_id: str,
    tasks: Mapping[str, dict[str, Any]],
    records: Sequence[tuple[str, str, dict[str, Any]]],
    readiness_digests: Mapping[str, str],
    execution_schemas: Mapping[str, object],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, object]], list[dict[str, Any]]]:
    selected: dict[str, list[dict[str, Any]]] = {
        "results": [],
        "reviews": [],
        "evidence": [],
        "task_done_gates": [],
        "readiness": [],
    }
    stale: list[dict[str, object]] = []
    selected_paths: dict[int, str] = {}

    # These identifiers/tuples are repository-wide, not merely unique inside
    # the target run.  Check before filtering so another run cannot reuse an
    # evidence ID or duplicate one exact attempt record invisibly.
    global_counters: dict[str, Counter[object]] = {
        "result": Counter(),
        "review": Counter(),
        "evidence record_id": Counter(),
        "task DoD gate": Counter(),
    }
    for _path, record_type, value in records:
        if record_type == "result":
            key: object = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
            )
            global_counters["result"][key] += 1
        elif record_type == "review":
            key = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
                value.get("reviewer_role"),
            )
            global_counters["review"][key] += 1
        elif record_type == "evidence":
            global_counters["evidence record_id"][value.get("record_id")] += 1
        elif record_type == "task-done-gate":
            key = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
                value.get("gate_id"),
            )
            global_counters["task DoD gate"][key] += 1
    for label, counter in global_counters.items():
        duplicates = [key for key, count in counter.items() if count > 1]
        if duplicates:
            raise FactCompositionError(
                f"records: duplicate repository-wide {label} tuple(s): {duplicates!r}"
            )

    bindings = {task_id: _attempt_binding(task) for task_id, task in tasks.items()}
    for task_id, task in sorted(tasks.items()):
        if task["execution"].get("state") != "RUNNING":
            continue
        base_binding = bindings[task_id]
        pending_results = [
            value
            for _path, record_type, value in records
            if record_type == "result"
            and value.get("run_id") == run_id
            and value.get("task_id") == task_id
            and all(
                value.get(field) == expected
                for field, expected in base_binding.items()
                if field != "candidate_commit"
            )
        ]
        if len(pending_results) > 1:
            raise FactCompositionError(
                f"task {task_id}: pending worker result selection is ambiguous"
            )
        if pending_results:
            candidate = pending_results[0].get("candidate_commit")
            if not isinstance(candidate, str) or COMMIT_RE.fullmatch(candidate) is None:
                raise FactCompositionError(
                    f"task {task_id}: pending result has an invalid candidate_commit"
                )
            bindings[task_id] = {**base_binding, "candidate_commit": candidate}

    for path, record_type, value in records:
        if value.get("run_id") != run_id:
            continue
        task_id = value.get("task_id")
        if not isinstance(task_id, str) or task_id not in tasks:
            raise FactCompositionError(
                f"{path}: record for exact run references task outside its manifest"
            )
        if record_type == "readiness-assessment":
            expected = readiness_digests[task_id]
            actual = value.get("readiness_record_digest")
            if actual != expected:
                stale.append(
                    {
                        "path": path,
                        "record_type": record_type,
                        "reason": "STALE_READINESS_REJECTED",
                        "task_id": task_id,
                        "readiness_record_digest": actual,
                    }
                )
                continue
            immutable = tasks[task_id]["immutable"]
            expected_readiness = {
                "run_id": immutable.get("run_id"),
                "task_id": immutable.get("id"),
                "task_contract_digest": immutable.get("task_contract_digest"),
                "spec_snapshot_digest": immutable.get("spec_snapshot_digest"),
                "scope_kind": immutable.get("scope_kind"),
                "scope_digest": immutable.get("scope_digest"),
            }
            mismatches = sorted(
                field
                for field, expected_value in expected_readiness.items()
                if value.get(field) != expected_value
            )
            if mismatches:
                raise FactCompositionError(
                    f"{path}: manifest-pinned readiness tuple differs: "
                    + ", ".join(mismatches)
                )
            selected["readiness"].append(value)
            selected_paths[id(value)] = path
            continue

        binding = bindings[task_id]
        if not _record_is_current(value, binding):
            stale.append(_stale_description(path, record_type, value))
            continue
        key = {
            "result": "results",
            "review": "reviews",
            "evidence": "evidence",
            "task-done-gate": "task_done_gates",
        }[record_type]
        selected[key].append(value)
        selected_paths[id(value)] = path

    readiness_counts = Counter(
        (item.get("task_id"), item.get("readiness_record_digest"))
        for item in selected["readiness"]
    )
    duplicate_readiness = [key for key, count in readiness_counts.items() if count > 1]
    if duplicate_readiness:
        raise FactCompositionError(
            f"records: duplicate exact readiness tuple(s): {duplicate_readiness!r}"
        )
    missing_readiness = sorted(
        task_id
        for task_id, digest in readiness_digests.items()
        if readiness_counts[(task_id, digest)] != 1
    )
    if missing_readiness:
        raise FactCompositionError(
            "records: missing exact readiness record(s): " + ", ".join(missing_readiness)
        )

    validation: list[dict[str, Any]] = []
    for task_id, task in sorted(tasks.items()):
        result_matches = [
            item for item in selected["results"] if item.get("task_id") == task_id
        ]
        review_matches = [
            item for item in selected["reviews"] if item.get("task_id") == task_id
        ]
        gate_matches = [
            item
            for item in selected["task_done_gates"]
            if item.get("task_id") == task_id
        ]
        if len(result_matches) > 1 or len(review_matches) > 1:
            raise FactCompositionError(
                f"task {task_id}: current result/review selection is ambiguous"
            )
        if review_matches and not result_matches:
            raise FactCompositionError(
                f"task {task_id}: current review exists without exact current result"
            )
        task_state = task["execution"].get("state")
        if task_state in {"VERIFYING", "REWORK", "DONE"} and not result_matches:
            raise FactCompositionError(
                f"task {task_id}: {task_state} requires one exact current worker result"
            )
        if task_state in {"REWORK", "DONE"} and not review_matches:
            raise FactCompositionError(
                f"task {task_id}: {task_state} requires one exact current independent review"
            )
        if task_state == "RUNNING" and review_matches:
            raise FactCompositionError(
                f"task {task_id}: RUNNING cannot accept an independent review"
            )
        if gate_matches and task_state != "DONE":
            raise FactCompositionError(
                f"task {task_id}: task DoD records are valid only for DONE"
            )
        if task_state == "REWORK" and review_matches[0].get("verdict") != "REWORK":
            raise FactCompositionError(
                f"task {task_id}: REWORK requires an exact REWORK review"
            )
        if task_state == "DONE" and review_matches[0].get("verdict") != "PASS":
            raise FactCompositionError(
                f"task {task_id}: DONE requires an exact PASS review"
            )
        if task_state == "DONE":
            applicable = task["immutable"].get("applicable_dod_ids")
            gate_ids = [item.get("gate_id") for item in gate_matches]
            if not isinstance(applicable, list) or sorted(gate_ids) != sorted(applicable):
                raise FactCompositionError(
                    f"task {task_id}: DONE requires exact current task DoD gate records"
                )
        result = result_matches[0] if result_matches else None
        result_refs = result.get("evidence") if result is not None else []
        if not isinstance(result_refs, list):
            raise FactCompositionError(f"task {task_id}: result evidence list is invalid")
        review_refs: list[object] = []
        if review_matches:
            raw_review_refs = review_matches[0].get("evidence")
            if not isinstance(raw_review_refs, list):
                raise FactCompositionError(f"task {task_id}: review evidence list is invalid")
            review_refs = raw_review_refs
        gate_refs: set[object] = set()
        accepted_subjects = {
            task["execution"].get("candidate_commit"),
            task["execution"].get("integration_commit"),
        } - {None}
        for gate in gate_matches:
            raw_gate_refs = gate.get("evidence_ids")
            if not isinstance(raw_gate_refs, list) or not raw_gate_refs:
                raise FactCompositionError(
                    f"task {task_id}: task DoD gate requires durable evidence"
                )
            gate_refs.update(raw_gate_refs)
            if gate.get("status") != "PASS":
                raise FactCompositionError(
                    f"task {task_id}: task DoD gate {gate.get('gate_id')} is not PASS"
                )
            if gate.get("subject_commit") not in accepted_subjects:
                raise FactCompositionError(
                    f"task {task_id}: task DoD gate subject is not the accepted candidate/integration"
                )
        required_ids = set(result_refs) | set(review_refs) | gate_refs
        evidence_matches = [
            item
            for item in selected["evidence"]
            if item.get("task_id") == task_id
        ]
        found_ids = {item.get("record_id") for item in evidence_matches}
        missing = sorted(str(item) for item in required_ids - found_ids)
        if missing:
            raise FactCompositionError(
                f"task {task_id}: missing exact current evidence: {', '.join(missing)}"
            )
        evidence_by_id = {item.get("record_id"): item for item in evidence_matches}
        for gate in gate_matches:
            subject = gate.get("subject_commit")
            for record_id in gate.get("evidence_ids", []):
                evidence_record = evidence_by_id[record_id]
                if (
                    evidence_record.get("subject_commit") != subject
                    or evidence_record.get("exit_code") != 0
                    or not _record_is_current(evidence_record, bindings[task_id])
                ):
                    raise FactCompositionError(
                        f"task {task_id}: task DoD evidence {record_id} is not green and exact"
                    )
        all_current_ids = set(evidence_by_id)
        unreferenced = sorted(str(item) for item in all_current_ids - required_ids)
        if unreferenced:
            raise FactCompositionError(
                f"task {task_id}: unreferenced exact current evidence: "
                + ", ".join(unreferenced)
            )
        if gate_matches:
            gate_evidence = [
                item
                for item in evidence_matches
                if item.get("record_id") in gate_refs
            ]
            try:
                gate_summary = execution_facts.validate_task_dod_facts(
                    repo=repo,
                    task=task,
                    gates=gate_matches,
                    evidence=gate_evidence,
                    schemas=execution_schemas,
                )
            except execution_facts.ExecutionFactsError as exc:
                raise FactCompositionError(
                    [f"task {task_id}: task DoD facts: {item}" for item in exc.findings]
                ) from exc
            validation.append(gate_summary)
        if result is None:
            continue

        execution_ids = set(result_refs) | set(review_refs)
        execution_evidence = [
            item
            for item in evidence_matches
            if item.get("record_id") in execution_ids
        ]
        validation_task = copy.deepcopy(task)
        if task_state != "DONE":
            validation_task["execution"]["state"] = "VERIFYING"
        validation_task["execution"]["candidate_commit"] = result.get(
            "candidate_commit"
        )
        try:
            if result.get("requested_outcome") == "BLOCKED":
                if task_state != "RUNNING":
                    raise FactCompositionError(
                        f"task {task_id}: blocking worker result is valid only from RUNNING"
                    )
                summary = execution_facts.validate_blocking_result_facts(
                    repo=repo,
                    task=validation_task,
                    result=result,
                    evidence=execution_evidence,
                    schemas=execution_schemas,
                )
            elif review_matches:
                summary = execution_facts.validate_execution_facts(
                    repo=repo,
                    task=validation_task,
                    result=result,
                    review=review_matches[0],
                    evidence=execution_evidence,
                    schemas=execution_schemas,
                )
            else:
                summary = execution_facts.validate_worker_result_facts(
                    repo=repo,
                    task=validation_task,
                    result=result,
                    evidence=execution_evidence,
                    schemas=execution_schemas,
                )
        except execution_facts.ExecutionFactsError as exc:
            raise FactCompositionError(
                [f"task {task_id}: execution facts: {item}" for item in exc.findings]
            ) from exc
        validation.append(summary)

    for key in selected:
        selected[key] = sorted(
            selected[key],
            key=lambda item: (
                str(item.get("task_id", "")),
                int(item.get("attempt", 0))
                if type(item.get("attempt")) is int
                else -1,
                str(item.get("record_id", "")),
                str(item.get("gate_id", "")),
                str(item.get("reviewed_at", "")),
                str(item.get("created_at", "")),
                selected_paths.get(id(item), ""),
            ),
        )
    return selected, sorted(stale, key=lambda item: str(item["path"])), validation


def _integration_facts(
    repo: Path,
    source_commit: str,
    run: Mapping[str, Any],
    tasks: Mapping[str, dict[str, Any]],
) -> tuple[list[dict[str, object]], list[str]]:
    integrations: list[dict[str, object]] = []
    integration_commits: list[str] = []
    for task_id, task in sorted(tasks.items()):
        execution = task["execution"]
        if execution.get("state") != "DONE":
            continue
        binding = _attempt_binding(task)
        candidate = _require_commit(
            repo, execution.get("candidate_commit"), f"task {task_id} candidate"
        )
        integration = _require_commit(
            repo, execution.get("integration_commit"), f"task {task_id} integration"
        )
        if not _is_ancestor(
            repo, candidate, integration, f"task {task_id} candidate/integration"
        ):
            raise FactCompositionError(
                f"task {task_id}: integration commit does not descend from candidate"
            )
        if not _is_ancestor(
            repo, integration, source_commit, f"task {task_id} integration/state"
        ):
            raise FactCompositionError(
                f"task {task_id}: committed state does not descend from integration commit"
            )
        integrations.append({**binding, "integration_commit": integration})
        integration_commits.append(integration)

    run_execution = run["execution"]
    final = run_execution.get("final_commit")
    final_ancestors: list[str] = []
    if final is not None:
        final_sha = _require_commit(repo, final, "run final_commit")
        if not _is_ancestor(repo, final_sha, source_commit, "final/state"):
            raise FactCompositionError(
                "run final_commit is not an ancestor of the committed state"
            )
        for integration in integration_commits:
            if _is_ancestor(repo, integration, final_sha, "integration/final"):
                final_ancestors.append(integration)
        if run_execution.get("state") in {"FINAL_VERIFYING", "COMPLETE"} and len(
            final_ancestors
        ) != len(set(integration_commits)):
            raise FactCompositionError(
                "run final_commit does not contain every exact task integration commit"
            )
    elif run_execution.get("state") in {"FINAL_VERIFYING", "COMPLETE"}:
        raise FactCompositionError(
            f"run {run_execution.get('state')}: exact final_commit is unavailable"
        )
    return integrations, sorted(set(final_ancestors))


def _r0_policy_findings(
    *,
    runs: Mapping[str, Mapping[str, Any]],
    tasks: Mapping[str, dict[str, Any]],
    environment: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Replay the checked-in R0 lock/environment/state invariants."""

    findings: list[dict[str, str]] = []
    qualification = environment.get("qualification", {})
    runtime = environment.get("runtime_selection", {})
    lock = environment.get("activation_lock", {})
    qualification_keys = {
        "schema_version",
        "status",
        "level",
        "environment_ref",
        "qualified_at",
        "evidence",
        "reason",
    }
    runtime_keys = {
        "schema_version",
        "status",
        "provider",
        "client_version",
        "model_policy_ref",
        "invocation_policy_ref",
        "reason",
    }
    lock_keys = {"schema_version", "status", "unlock_implementation", "reason"}
    if (
        set(qualification) != qualification_keys
        or qualification.get("schema_version") != 1
        or not isinstance(qualification.get("reason"), str)
        or not qualification.get("reason", "").strip()
        or qualification.get("reason") != qualification.get("reason", "").strip()
    ):
        findings.append(
            {
                "code": "R0_ENVIRONMENT_RECORD_MALFORMED",
                "detail": "qualification record shape/reason is not the exact R0 contract",
            }
        )
    if qualification.get("status") != "UNQUALIFIED" or any(
        qualification.get(field) not in (None, [])
        for field in ("level", "environment_ref", "qualified_at", "evidence")
    ):
        findings.append(
            {
                "code": "R0_ENVIRONMENT_STATE_INVALID",
                "detail": "R0 permits only an empty UNQUALIFIED environment record",
            }
        )
    if (
        set(runtime) != runtime_keys
        or runtime.get("schema_version") != 1
        or not isinstance(runtime.get("reason"), str)
        or not runtime.get("reason", "").strip()
        or runtime.get("reason") != runtime.get("reason", "").strip()
    ):
        findings.append(
            {
                "code": "R0_RUNTIME_RECORD_MALFORMED",
                "detail": "runtime record shape/reason is not the exact R0 contract",
            }
        )
    if runtime.get("status") != "UNSELECTED" or any(
        runtime.get(field) is not None
        for field in (
            "provider",
            "client_version",
            "model_policy_ref",
            "invocation_policy_ref",
        )
    ):
        findings.append(
            {
                "code": "R0_RUNTIME_STATE_INVALID",
                "detail": "R0 permits only an empty UNSELECTED runtime record",
            }
        )
    if (
        set(lock) != lock_keys
        or lock.get("schema_version") != 1
        or not isinstance(lock.get("reason"), str)
        or not lock.get("reason", "").strip()
        or lock.get("reason") != lock.get("reason", "").strip()
    ):
        findings.append(
            {
                "code": "R0_ACTIVATION_LOCK_RECORD_MALFORMED",
                "detail": "activation-lock record shape/reason is not the exact R0 contract",
            }
        )
    if (
        lock.get("status") != "LOCKED"
        or lock.get("unlock_implementation") != "NOT_IMPLEMENTED"
    ):
        findings.append(
            {
                "code": "R0_ACTIVATION_LOCK_INVALID",
                "detail": "R0 requires LOCKED / NOT_IMPLEMENTED",
            }
        )
    for run_id, run in sorted(runs.items()):
        run_execution = run.get("execution", {})
        run_state = run_execution.get("state")
        if run_state != "PLANNED":
            findings.append(
                {
                    "code": "R0_RUN_STATE_FORBIDDEN",
                    "detail": (
                        f"R0 permits only PLANNED runs; {run_id} is {run_state!r}"
                    ),
                }
            )
        elif (
            any(
                run_execution.get(field) is not None
                for field in (
                    "activated_by",
                    "activated_at",
                    "started_at",
                    "finished_at",
                    "final_commit",
                    "failure_class",
                    "failure_details",
                )
            )
            or run_execution.get("attempts_used") != 0
            or run_execution.get("cost_units_used") != 0
            or bool(run_execution.get("residual_tasks"))
        ):
            findings.append(
                {
                    "code": "R0_PLANNED_RUN_CONTAMINATED",
                    "detail": f"PLANNED run {run_id} contains lifecycle/result/budget state",
                }
            )
    for task_id, task in sorted(tasks.items()):
        task_execution = task.get("execution", {})
        task_state = task_execution.get("state")
        if task_state not in {"PLANNED", "BLOCKED"}:
            findings.append(
                {
                    "code": "R0_TASK_STATE_FORBIDDEN",
                    "detail": (
                        f"R0 permits only PLANNED/BLOCKED tasks; {task_id} is "
                        f"{task_state!r}"
                    ),
                }
            )
            continue
        result_fields = (
            "attempt_id",
            "base_commit",
            "branch",
            "candidate_commit",
            "review_verdict",
            "integration_commit",
        )
        if (
            task_execution.get("attempt") != 0
            or any(task_execution.get(field) is not None for field in result_fields)
            or bool(task_execution.get("evidence"))
        ):
            findings.append(
                {
                    "code": "R0_INACTIVE_TASK_CONTAMINATED",
                    "detail": f"inactive task {task_id} contains attempt/result state",
                }
            )
        if task_state == "PLANNED" and any(
            task_execution.get(field) is not None
            for field in ("failure_class", "failure_details")
        ):
            findings.append(
                {
                    "code": "R0_PLANNED_TASK_FAILURE_CONTAMINATED",
                    "detail": f"PLANNED task {task_id} contains failure state",
                }
            )
        if task_state == "BLOCKED" and (
            not isinstance(task_execution.get("failure_class"), str)
            or not task_execution.get("failure_class", "").strip()
            or task_execution.get("failure_class")
            != task_execution.get("failure_class", "").strip()
            or not isinstance(task_execution.get("failure_details"), str)
            or not task_execution.get("failure_details", "").strip()
            or task_execution.get("failure_details")
            != task_execution.get("failure_details", "").strip()
        ):
            findings.append(
                {
                    "code": "R0_BLOCKED_TASK_FAILURE_MISSING",
                    "detail": f"BLOCKED task {task_id} lacks classified failure details",
                }
            )
    return sorted(findings, key=lambda item: (item["code"], item["detail"]))


def _operational_findings(
    runs: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Return implementation limitations, never invented governance policy."""

    if len(runs) == 1:
        return []
    return [
        {
            "code": "MULTI_RUN_SEMANTIC_REPLAY_UNAVAILABLE",
            "detail": (
                "multiple planned/historical runs are canonically valid, but target "
                "reconciliation is blocked until every run's snapshot/scope/readiness "
                "tuple can be replayed"
            ),
        }
    ]


def compose_committed_facts(
    repo: Path | str,
    run_id: str,
    commit: str = "HEAD",
) -> dict[str, Any]:
    """Compose an exact, deterministic, non-authorizing fact bundle.

    The intentionally small signature accepts no caller-supplied facts.  The
    optional ``commit`` is resolved once and all subsequent file reads are
    made against that immutable commit object, never the working tree.
    """

    if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
        raise FactCompositionError(f"invalid exact run_id: {run_id!r}")
    try:
        root = repository_io.validate_repository_root(Path(repo))
        if commit == "HEAD":
            resolved = repository_io.git(
                root, ["rev-parse", "--verify", "HEAD^{commit}"]
            ).stdout.decode("ascii").strip()
            source_commit = repository_io.current_commit(root, resolved)
        else:
            source_commit = repository_io.current_commit(root, commit)
    except UnicodeDecodeError as exc:
        raise FactCompositionError("repository: HEAD did not resolve to ASCII") from exc
    except repository_io.RepositoryError as exc:
        raise FactCompositionError(f"repository: {exc}") from exc

    inputs: dict[str, bytes] = {}
    run_path = f"backlog/runs/{run_id}.md"
    inputs[run_path] = _read(root, source_commit, run_path)
    run, run_body = _front_matter(inputs[run_path], run_path)
    manifest = run.get("manifest")
    if not isinstance(manifest, dict):
        raise FactCompositionError(f"{run_path}: manifest must be an object")

    task_paths = _paths(root, source_commit, "backlog/tasks")
    all_tasks: dict[str, dict[str, Any]] = {}
    all_run_tasks: dict[str, dict[str, Any]] = {}
    task_bodies: dict[str, str] = {}
    for path in task_paths:
        if path == "backlog/tasks/.gitkeep":
            inputs[path] = _read(root, source_commit, path)
            if inputs[path]:
                raise FactCompositionError(f"{path}: .gitkeep must be empty")
            continue
        if Path(path).parent.as_posix() != "backlog/tasks" or not path.endswith(".md"):
            raise FactCompositionError(f"{path}: unexpected durable task-state file")
        content = _read(root, source_commit, path)
        inputs[path] = content
        task, body = _front_matter(content, path)
        immutable = task.get("immutable")
        if not isinstance(immutable, Mapping):
            raise FactCompositionError(f"{path}: task immutable must be an object")
        task_id = immutable.get("id")
        if not isinstance(task_id, str) or TASK_ID_RE.fullmatch(task_id) is None:
            raise FactCompositionError(f"{path}: invalid task ID")
        if Path(path).stem != task_id:
            raise FactCompositionError(f"{path}: filename differs from immutable task ID")
        if task_id in all_tasks:
            raise FactCompositionError(f"{path}: duplicate exact task {task_id}")
        all_tasks[task_id] = task
        task_bodies[task_id] = body
        if immutable.get("run_id") == run_id:
            all_run_tasks[task_id] = task

    all_runs: dict[str, dict[str, Any]] = {}
    run_bodies: dict[str, str] = {}
    for path in _paths(root, source_commit, "backlog/runs"):
        if path == "backlog/runs/.gitkeep":
            inputs[path] = _read(root, source_commit, path)
            if inputs[path]:
                raise FactCompositionError(f"{path}: .gitkeep must be empty")
            continue
        if Path(path).parent.as_posix() != "backlog/runs" or not path.endswith(".md"):
            raise FactCompositionError(f"{path}: unexpected durable run-state file")
        if path == run_path:
            other_run = run
            other_body = run_body
        else:
            inputs[path] = _read(root, source_commit, path)
            other_run, other_body = _front_matter(inputs[path], path)
        other_manifest = other_run.get("manifest")
        other_run_id = (
            other_manifest.get("run_id")
            if isinstance(other_manifest, Mapping)
            else None
        )
        if (
            not isinstance(other_run_id, str)
            or RUN_ID_RE.fullmatch(other_run_id) is None
            or Path(path).stem != other_run_id
        ):
            raise FactCompositionError(f"{path}: filename differs from exact run ID")
        if other_run_id in all_runs:
            raise FactCompositionError(f"{path}: duplicate exact run {other_run_id}")
        all_runs[other_run_id] = other_run
        run_bodies[other_run_id] = other_body

    _validate_global_backlog(
        repo=root,
        commit=source_commit,
        inputs=inputs,
        runs=all_runs,
        tasks=all_tasks,
        task_bodies=task_bodies,
    )

    for exact_run_id, exact_run in sorted(all_runs.items()):
        exact_tasks = {
            task_id: task
            for task_id, task in all_tasks.items()
            if task.get("immutable", {}).get("run_id") == exact_run_id
        }
        _validate_run_and_tasks(
            root,
            source_commit,
            inputs,
            exact_run_id,
            exact_run,
            run_bodies[exact_run_id],
            exact_tasks,
            task_bodies,
        )

    snapshot_digest = manifest["spec_snapshot_digest"]
    snapshot_path = (
        "backlog/snapshots/" + str(snapshot_digest).removeprefix("sha256:") + ".json"
    )
    inputs[snapshot_path] = _read(root, source_commit, snapshot_path)
    snapshot = _strict_json_loads(inputs[snapshot_path], snapshot_path)
    _schema_validate_path(
        "backlog/schemas/spec-snapshot.schema.json",
        snapshot,
        snapshot_path,
        schema_label="spec-snapshot",
        repo=root,
        commit=source_commit,
        inputs=inputs,
    )

    scope_kind = manifest["scope_kind"]
    scope_digest = manifest["scope_digest"]
    scope_directory = "bootstrap-scopes" if scope_kind == "BOOTSTRAP" else "scopes"
    scope_path = (
        f"backlog/{scope_directory}/"
        + str(scope_digest).removeprefix("sha256:")
        + ".json"
    )
    inputs[scope_path] = _read(root, source_commit, scope_path)
    scope = _strict_json_loads(inputs[scope_path], scope_path)
    scope_schema_name = (
        "bootstrap-scope" if scope_kind == "BOOTSTRAP" else "release-scope"
    )
    _schema_validate_path(
        f"backlog/schemas/{scope_schema_name}.schema.json",
        scope,
        scope_path,
        schema_label=scope_schema_name,
        repo=root,
        commit=source_commit,
        inputs=inputs,
    )
    obligation_ids, whole_gate_ids, coverage = _validate_snapshot_and_scope(
        manifest, snapshot, scope, all_run_tasks
    )
    bootstrap_plan: dict[str, Any] | None = None
    if scope_kind == "BOOTSTRAP":
        bootstrap_plan = _validate_bootstrap_plan(
            repo=root,
            commit=source_commit,
            inputs=inputs,
            scope=scope,
        )

    environment_paths = {
        "qualification": "automation/environment/qualification.json",
        "runtime_selection": "automation/environment/runtime-selection.json",
        "activation_lock": "automation/environment/activation-lock.json",
    }
    environment: dict[str, dict[str, Any]] = {}
    for key, path in environment_paths.items():
        inputs[path] = _read(root, source_commit, path)
        environment[key] = _strict_json_loads(inputs[path], path)
        if environment[key].get("schema_version") != 1:
            raise FactCompositionError(f"{path}: expected schema_version 1")
    environment_digests = {
        "environment_qualification_digest": _canonical_digest(
            environment["qualification"]
        ),
        "runtime_selection_digest": _canonical_digest(
            environment["runtime_selection"]
        ),
    }
    for field, value in environment_digests.items():
        if manifest.get(field) != value:
            raise FactCompositionError(
                f"run {run_id}: {field} differs from exact committed environment"
            )
    policy_findings = _r0_policy_findings(
        runs=all_runs,
        tasks=all_tasks,
        environment=environment,
    )
    operational_findings = _operational_findings(all_runs)

    record_paths = _paths(root, source_commit, "backlog/records")
    records: list[tuple[str, str, dict[str, Any]]] = []
    for path in record_paths:
        if path == "backlog/records/.gitkeep":
            inputs[path] = _read(root, source_commit, path)
            if inputs[path]:
                raise FactCompositionError(f"{path}: .gitkeep must be empty")
            continue
        if Path(path).parent.as_posix() != "backlog/records" or not path.endswith(".json"):
            raise FactCompositionError(f"{path}: unexpected durable record-state file")
        content = _read(root, source_commit, path)
        inputs[path] = content
        value = _strict_json_loads(content, path)
        record_type = _classify_record(value, path)
        _schema_validate(
            record_type,
            value,
            path,
            repo=root,
            commit=source_commit,
            inputs=inputs,
        )
        if record_type == "readiness-assessment":
            expected = readiness.record_digest(value)
            if value.get("readiness_record_digest") != expected:
                raise FactCompositionError(f"{path}: readiness digest replay failed")
            expected_name = expected.removeprefix("sha256:") + ".readiness.json"
            if Path(path).name != expected_name:
                raise FactCompositionError(
                    f"{path}: readiness filename must be {expected_name}"
                )
        records.append((path, record_type, value))

    _validate_record_references(records=records, runs=all_runs, tasks=all_tasks)

    pinned_schemas: dict[str, object] = {}
    for name in (
        "task",
        "readiness-assessment",
        "result",
        "review",
        "evidence",
        "task-done-gate",
    ):
        schema_path = f"automation/schemas/{name}.schema.json"
        if schema_path not in inputs:
            inputs[schema_path] = _read(root, source_commit, schema_path)
        pinned_schemas[name] = _strict_json_loads(inputs[schema_path], schema_path)

    selected, stale, execution_validation = _select_records(
        repo=root,
        run_id=run_id,
        tasks=all_run_tasks,
        records=records,
        readiness_digests=manifest["readiness_record_digests"],
        execution_schemas=pinned_schemas,
    )
    readiness_validation: list[dict[str, Any]] = []
    readiness_by_task = {
        str(record.get("task_id")): record for record in selected["readiness"]
    }
    peer_tasks = [all_run_tasks[task_id] for task_id in sorted(all_run_tasks)]
    for task_id, task in sorted(all_run_tasks.items()):
        report = readiness.evaluate_readiness(
            task,
            snapshot,
            scope,
            readiness_by_task[task_id],
            peer_tasks=peer_tasks,
            task_schema=pinned_schemas["task"],
            record_schema=pinned_schemas["readiness-assessment"],
        )
        if report.get("status") != "PASS" or report.get("readiness_valid") is not True:
            raise FactCompositionError(
                f"task {task_id}: semantic readiness replay failed: "
                + _canonical_json(report.get("findings", [])).decode("utf-8")
            )
        readiness_validation.append(report)
    integrations, final_ancestors = _integration_facts(
        root, source_commit, run, all_run_tasks
    )

    non_done_tasks = sorted(
        task_id
        for task_id, task in all_run_tasks.items()
        if task["execution"].get("state") != "DONE"
    )
    residual_obligations = sorted(
        {
            obligation
            for task_id in non_done_tasks
            for obligation in all_run_tasks[task_id]["immutable"].get(
                "obligation_ids", []
            )
            if isinstance(obligation, str)
        }
    )
    scope_blockers = [
        _canonical_json(item).decode("utf-8")
        for item in scope.get("blockers", [])
        if isinstance(item, Mapping)
    ]

    facts: dict[str, Any] = {
        "results": selected["results"],
        "reviews": selected["reviews"],
        "evidence": selected["evidence"],
        "task_done_gates": selected["task_done_gates"],
        "readiness_records": selected["readiness"],
        "spec_snapshots": [snapshot],
        "scopes": [scope],
        "bootstrap_plans": [bootstrap_plan] if bootstrap_plan is not None else [],
        "integrations": integrations,
        "evidence_bindings": [],
        "manifest_obligation_ids": obligation_ids,
        "required_whole_system_gate_ids": whole_gate_ids,
        "whole_system_gates": [],
        "final_commit_ancestors": final_ancestors,
        "residual_manifest": {
            "task_ids": non_done_tasks,
            "obligation_ids": residual_obligations,
            "blockers": sorted(scope_blockers),
        },
        "budget": {"wall_time_minutes_used": None},
        "qualification": {
            "status": "UNAUTHENTICATED",
            "level": manifest.get("required_qualification"),
            **environment_digests,
        },
        "clean_replay": {
            "status": "UNAUTHENTICATED",
            "subject_commit": run["execution"].get("final_commit"),
            "evidence_ids": [],
        },
    }
    bundle: dict[str, Any] = {
        "schema_version": 1,
        "kind": "committed-fact-composition",
        "status": "COMPOSED",
        "source_commit": source_commit,
        "run_id": run_id,
        "state": {
            "run": run,
            "tasks": [all_run_tasks[task_id] for task_id in sorted(all_run_tasks)],
        },
        "facts": facts,
        "scope": {
            "scope_kind": scope_kind,
            "scope_digest": scope_digest,
            "spec_snapshot_digest": snapshot_digest,
            "coverage_digest": coverage["coverage_digest"],
            "assignments": coverage["assignments"],
        },
        "environment": environment,
        "canonical_state_permitted": not policy_findings,
        "policy_findings": policy_findings,
        "operational_reconciliation_permitted": (
            not policy_findings and not operational_findings
        ),
        "operational_findings": operational_findings,
        "execution_validation": execution_validation,
        "readiness_validation": readiness_validation,
        "rejected_stale_records": stale,
        "stale_records_accepted": False,
        "bootstrap_plan_reviewer_identity_authenticated": False,
        "spec_snapshot_source_provenance_replayed": False,
        "scope_compiler_provenance_replayed": False,
        "provenance": _provenance(root, source_commit, inputs),
        "producer_identity_authenticated": False,
        "command_execution_authenticated": False,
        "qualification_authenticated": False,
        "caller_fact_bundle_authenticated": False,
        "state_mutation_authorized": False,
        "activation_authorized": False,
        "writes_performed": False,
    }
    bundle["composition_digest"] = _canonical_digest(bundle)
    return bundle


__all__ = ["FactCompositionError", "compose_committed_facts"]
