#!/usr/bin/env python3
"""Replay the exact immutable inputs of one PLANNED R0 run.

This is a read-only operator gate.  A successful result proves that the
repository-wide structural validator, the specification bridge's Git replay,
the selected RELEASE or preparation-only BOOTSTRAP scope replay and the run's
immutable tuple agree.  It
does not authorize or perform activation; R0 permits only ``PLANNED`` runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PROFILE_RE = re.compile(r"^[A-Z][A-Z0-9-]{1,63}$")

StructuralCheck = Callable[[Path], None]
SnapshotVerifier = Callable[[Path, Path], dict[str, Any]]
ScopeVerifier = Callable[[Path, Path], dict[str, Any]]


class PreflightError(ValueError):
    """One fail-closed preflight invariant did not hold."""


def _canonical_digest(value: object) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PreflightError(f"value is not canonical JSON: {exc}") from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _strict_json_loads(text: str) -> object:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise PreflightError(f"duplicate JSON object key: {key!r}")
            value[key] = item
        return value

    def reject_constant(token: str) -> object:
        raise PreflightError(f"non-finite JSON number is not allowed: {token}")

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise PreflightError(f"invalid run JSON: {exc}") from exc


def _regular_file_bytes(root: Path, path: Path) -> bytes:
    """Read one canonical file without following a repository symlink."""

    root = root.resolve()
    absolute = path.absolute()
    try:
        relative = absolute.relative_to(root)
    except ValueError as exc:
        raise PreflightError(f"canonical input escapes repository: {path}") from exc
    cursor = root
    for part in relative.parts[:-1]:
        cursor /= part
        if cursor.is_symlink():
            raise PreflightError(f"canonical input parent is a symlink: {cursor}")
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise PreflightError(f"cannot inspect canonical input {path}: {exc}") from exc
    if path.is_symlink() or not stat.S_ISREG(mode):
        raise PreflightError(f"canonical input is not a regular file: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise PreflightError(f"cannot read canonical input {path}: {exc}") from exc


def _parse_run(content: bytes, run_id: str) -> dict[str, Any]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PreflightError(f"run {run_id} is not UTF-8: {exc}") from exc
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise PreflightError(f"run {run_id} has invalid JSON front matter")
    front_matter, _ = text[4:].split("\n---\n", 1)
    value = _strict_json_loads(front_matter)
    if not isinstance(value, dict):
        raise PreflightError(f"run {run_id} front matter must be an object")
    manifest = value.get("manifest")
    execution = value.get("execution")
    if value.get("schema_version") != 4 or value.get("kind") != "run":
        raise PreflightError(f"run {run_id} must use the schema-version 4 run contract")
    if not isinstance(manifest, dict) or not isinstance(execution, dict):
        raise PreflightError(f"run {run_id} manifest/execution must be objects")
    if manifest.get("run_id") != run_id:
        raise PreflightError(f"run tuple ID differs from exact requested run {run_id}")
    if execution.get("state") != "PLANNED":
        raise PreflightError(
            f"R0 activation is locked; exact preflight accepts only PLANNED, "
            f"not {execution.get('state')!r}"
        )
    task_ids = manifest.get("task_ids")
    if (
        not isinstance(task_ids, list)
        or not task_ids
        or any(
            not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id)
            for task_id in task_ids
        )
        or len(task_ids) != len(set(task_ids))
    ):
        raise PreflightError(
            "run tuple task_ids must be a non-empty unique list of canonical task IDs"
        )
    readiness_digests = manifest.get("readiness_record_digests")
    if (
        not isinstance(readiness_digests, dict)
        or set(readiness_digests) != set(task_ids)
        or any(
            not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest)
            for digest in readiness_digests.values()
        )
        or len(set(readiness_digests.values())) != len(readiness_digests)
    ):
        raise PreflightError(
            "run tuple readiness_record_digests must exactly and uniquely cover task_ids"
        )
    for key in (
        "manifest_digest",
        "spec_snapshot_digest",
        "scope_digest",
        "coverage_digest",
        "environment_qualification_digest",
        "runtime_selection_digest",
    ):
        if not isinstance(manifest.get(key), str) or not DIGEST_RE.fullmatch(manifest[key]):
            raise PreflightError(f"run tuple has invalid {key}")
    profile = manifest.get("release_profile_id")
    scope_kind = manifest.get("scope_kind")
    if scope_kind not in {"BOOTSTRAP", "RELEASE"}:
        raise PreflightError("run tuple scope_kind must be BOOTSTRAP or RELEASE")
    if scope_kind == "RELEASE":
        if not isinstance(profile, str) or not PROFILE_RE.fullmatch(profile):
            raise PreflightError("RELEASE run tuple has invalid release_profile_id")
    elif profile is not None:
        raise PreflightError("BOOTSTRAP run tuple requires release_profile_id null")
    generation = manifest.get("generation")
    if type(generation) is not int or generation < 1:
        raise PreflightError("run tuple has invalid generation")
    campaign_branch = manifest.get("campaign_branch")
    if (
        not isinstance(campaign_branch, str)
        or not campaign_branch.startswith("campaign/")
        or any(character.isspace() for character in campaign_branch)
    ):
        raise PreflightError("run tuple has invalid campaign_branch")
    return value


def _capture_task_bytes(
    root: Path,
    task_ids: list[str],
) -> dict[str, bytes]:
    """Pin every exact task record named by the immutable run manifest."""

    pinned: dict[str, bytes] = {}
    for task_id in task_ids:
        path = root / "backlog/tasks" / f"{task_id}.md"
        try:
            pinned[task_id] = _regular_file_bytes(root, path)
        except PreflightError as exc:
            raise PreflightError(
                f"cannot pin task {task_id} before structural validation: {exc}"
            ) from exc
    return pinned


def _front_matter_object(content: bytes, label: str) -> dict[str, Any]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PreflightError(f"{label} is not UTF-8: {exc}") from exc
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise PreflightError(f"{label} has invalid JSON front matter")
    front_matter, _ = text[4:].split("\n---\n", 1)
    value = _strict_json_loads(front_matter)
    if not isinstance(value, dict):
        raise PreflightError(f"{label} front matter must be an object")
    return value


def _capture_readiness_bytes(
    root: Path,
    task_bytes: dict[str, bytes],
    readiness_digests: dict[str, str],
) -> dict[Path, bytes]:
    """Pin and minimally bind every manifest-named readiness assessment."""

    pinned: dict[Path, bytes] = {}
    for task_id in sorted(readiness_digests):
        digest = readiness_digests[task_id]
        task = _front_matter_object(task_bytes[task_id], f"task {task_id}")
        execution = task.get("execution")
        if not isinstance(execution, dict) or execution.get("readiness_record_digest") != digest:
            raise PreflightError(
                f"task {task_id} readiness_record_digest differs from the run tuple"
            )
        path = root / "backlog/records" / (
            digest.removeprefix("sha256:") + ".readiness.json"
        )
        try:
            content = _regular_file_bytes(root, path)
        except PreflightError as exc:
            raise PreflightError(
                f"cannot pin readiness record for {task_id} before structural validation: {exc}"
            ) from exc
        try:
            value = _strict_json_loads(content.decode("utf-8"))
        except (UnicodeDecodeError, PreflightError) as exc:
            raise PreflightError(f"readiness record for {task_id} is invalid: {exc}") from exc
        if not isinstance(value, dict):
            raise PreflightError(f"readiness record for {task_id} must be an object")
        if (
            value.get("kind") != "readiness-assessment"
            or value.get("readiness_record_digest") != digest
            or value.get("task_id") != task_id
        ):
            raise PreflightError(
                f"readiness record for {task_id} differs from the exact manifest binding"
            )
        pinned[path] = content
    return pinned


def _capture_environment_bytes(
    root: Path,
    manifest: dict[str, Any],
) -> dict[Path, bytes]:
    bindings = {
        "environment_qualification_digest": root / "automation/environment/qualification.json",
        "runtime_selection_digest": root / "automation/environment/runtime-selection.json",
    }
    pinned: dict[Path, bytes] = {}
    for field, path in bindings.items():
        content = _regular_file_bytes(root, path)
        try:
            value = _strict_json_loads(content.decode("utf-8"))
        except (UnicodeDecodeError, PreflightError) as exc:
            raise PreflightError(f"{path.name} is not canonical JSON: {exc}") from exc
        if _canonical_digest(value) != manifest[field]:
            raise PreflightError(
                f"run tuple {field} differs from canonical {path.name}"
            )
        pinned[path] = content
    return pinned


def _capture_bootstrap_plan_bytes(
    root: Path,
    scope_bytes: bytes,
) -> tuple[Path, bytes]:
    """Pin the exact content-addressed plan named by one bootstrap scope."""

    try:
        value = _strict_json_loads(scope_bytes.decode("utf-8"))
    except (UnicodeDecodeError, PreflightError) as exc:
        raise PreflightError(f"bootstrap scope is not canonical JSON: {exc}") from exc
    if not isinstance(value, dict) or value.get("kind") != "bootstrap-scope":
        raise PreflightError("BOOTSTRAP run scope file must be a bootstrap-scope object")
    digest = value.get("bootstrap_plan_digest")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise PreflightError("bootstrap scope has invalid bootstrap_plan_digest")
    path = root / "backlog/bootstrap-plans" / (
        digest.removeprefix("sha256:") + ".json"
    )
    return path, _regular_file_bytes(root, path)


def _require_unchanged_run(
    root: Path,
    run_path: Path,
    initial_bytes: bytes,
    phase: str,
) -> None:
    """Reject mutation, deletion or unsafe replacement of the pinned run."""

    try:
        current_bytes = _regular_file_bytes(root, run_path)
    except PreflightError as exc:
        raise PreflightError(
            f"run changed or became unavailable while {phase}"
        ) from exc
    if current_bytes != initial_bytes:
        raise PreflightError(f"run changed while {phase}")


def _require_unchanged_tasks(
    root: Path,
    initial_task_bytes: dict[str, bytes],
    phase: str,
) -> None:
    """Reject mutation, deletion or unsafe replacement of a pinned task."""

    for task_id, initial_bytes in initial_task_bytes.items():
        path = root / "backlog/tasks" / f"{task_id}.md"
        try:
            current_bytes = _regular_file_bytes(root, path)
        except PreflightError as exc:
            raise PreflightError(
                f"task {task_id} changed or became unavailable while {phase}"
            ) from exc
        if current_bytes != initial_bytes:
            raise PreflightError(f"task {task_id} changed while {phase}")


def _require_unchanged_readiness(
    root: Path,
    initial_bytes: dict[Path, bytes],
    phase: str,
) -> None:
    for path, content in initial_bytes.items():
        _require_unchanged_artifact(
            root,
            path,
            content,
            f"readiness record {path.name}",
            phase,
        )


def _require_unchanged_environment(
    root: Path,
    initial_bytes: dict[Path, bytes],
    phase: str,
) -> None:
    for path, content in initial_bytes.items():
        _require_unchanged_artifact(root, path, content, path.name, phase)


def _require_unchanged_artifact(
    root: Path,
    path: Path,
    initial_bytes: bytes,
    label: str,
    phase: str,
) -> None:
    """Reject mutation, deletion or unsafe replacement of a pinned artifact."""

    try:
        current_bytes = _regular_file_bytes(root, path)
    except PreflightError as exc:
        raise PreflightError(
            f"{label} changed or became unavailable while {phase}"
        ) from exc
    if current_bytes != initial_bytes:
        raise PreflightError(f"{label} changed while {phase}")


def run_structural_validation(root: Path) -> None:
    """Run the canonical structural validator without recursively running tests."""

    validator = root / "automation/validators/validate_automation.py"
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, str(validator)],
        cwd=root,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise PreflightError(
            "repository structural validation failed"
            + (f":\n{detail}" if detail else "")
        )


def verify_snapshot(path: Path, root: Path) -> dict[str, Any]:
    """Replay one content-addressed snapshot from its exact source Git objects."""

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from tools.spec_bridge import export_spec_snapshot

    return export_spec_snapshot.validate_snapshot_file(
        path,
        export_spec_snapshot.GitReader(root),
    )


def verify_scope(path: Path, root: Path) -> dict[str, Any]:
    """Replay one content-addressed RELEASE or BOOTSTRAP scope."""

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from tools.spec_bridge import compile_bootstrap_scope, compile_scope, export_spec_snapshot

    if path.parent.name == "bootstrap-scopes":
        return compile_bootstrap_scope.validate_scope_file(
            path,
            snapshot_directory=root / "backlog/snapshots",
            plan_directory=root / "backlog/bootstrap-plans",
            snapshot_reader=export_spec_snapshot.GitReader(root),
        )

    return compile_scope.validate_scope_file(
        path,
        snapshot_directory=root / "backlog/snapshots",
        snapshot_reader=export_spec_snapshot.GitReader(root),
    )


def preflight_run(
    run_id: str,
    *,
    root: Path = ROOT,
    structural_check: StructuralCheck = run_structural_validation,
    snapshot_verifier: SnapshotVerifier = verify_snapshot,
    scope_verifier: ScopeVerifier = verify_scope,
) -> dict[str, Any]:
    """Verify one exact PLANNED run without changing or authorizing its state."""

    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise PreflightError(f"invalid exact run ID: {run_id!r}")
    root = root.resolve()
    run_path = root / "backlog/runs" / f"{run_id}.md"
    initial_bytes = _regular_file_bytes(root, run_path)
    run = _parse_run(initial_bytes, run_id)
    manifest = run["manifest"]
    initial_environment_bytes = _capture_environment_bytes(root, manifest)
    initial_task_bytes = _capture_task_bytes(root, manifest["task_ids"])
    initial_readiness_bytes = _capture_readiness_bytes(
        root,
        initial_task_bytes,
        manifest["readiness_record_digests"],
    )

    structural_check(root)
    _require_unchanged_run(
        root,
        run_path,
        initial_bytes,
        "structural validation was in progress",
    )
    _require_unchanged_tasks(
        root,
        initial_task_bytes,
        "structural validation was in progress",
    )
    _require_unchanged_readiness(
        root,
        initial_readiness_bytes,
        "structural validation was in progress",
    )
    _require_unchanged_environment(
        root,
        initial_environment_bytes,
        "structural validation was in progress",
    )

    snapshot_digest = manifest["spec_snapshot_digest"]
    scope_kind = manifest["scope_kind"]
    scope_digest = manifest["scope_digest"]
    snapshot_path = root / "backlog/snapshots" / (
        snapshot_digest.removeprefix("sha256:") + ".json"
    )
    scope_directory = "bootstrap-scopes" if scope_kind == "BOOTSTRAP" else "scopes"
    scope_label = "bootstrap scope" if scope_kind == "BOOTSTRAP" else "release scope"
    scope_path = root / "backlog" / scope_directory / (
        scope_digest.removeprefix("sha256:") + ".json"
    )

    snapshot_bytes = _regular_file_bytes(root, snapshot_path)
    scope_bytes = _regular_file_bytes(root, scope_path)
    bootstrap_plan_pin = (
        _capture_bootstrap_plan_bytes(root, scope_bytes)
        if scope_kind == "BOOTSTRAP"
        else None
    )
    snapshot = snapshot_verifier(snapshot_path, root)
    _require_unchanged_artifact(
        root,
        snapshot_path,
        snapshot_bytes,
        "snapshot",
        "its Git provenance was replayed",
    )
    _require_unchanged_artifact(
        root,
        scope_path,
        scope_bytes,
        scope_label,
        "snapshot Git provenance was replayed",
    )
    if bootstrap_plan_pin is not None:
        _require_unchanged_artifact(
            root,
            bootstrap_plan_pin[0],
            bootstrap_plan_pin[1],
            "bootstrap plan",
            "snapshot Git provenance was replayed",
        )
    if snapshot.get("snapshot_digest") != snapshot_digest:
        raise PreflightError("verified snapshot digest differs from the run tuple")

    scope = scope_verifier(scope_path, root)
    _require_unchanged_artifact(
        root,
        snapshot_path,
        snapshot_bytes,
        "snapshot",
        f"{scope_label} replay was in progress",
    )
    _require_unchanged_artifact(
        root,
        scope_path,
        scope_bytes,
        scope_label,
        "deterministic replay was in progress",
    )
    if bootstrap_plan_pin is not None:
        _require_unchanged_artifact(
            root,
            bootstrap_plan_pin[0],
            bootstrap_plan_pin[1],
            "bootstrap plan",
            "deterministic replay was in progress",
        )
    scope_digest_field = (
        "bootstrap_scope_digest" if scope_kind == "BOOTSTRAP" else "release_scope_digest"
    )
    if scope.get(scope_digest_field) != scope_digest:
        raise PreflightError(f"verified {scope_label} digest differs from the run tuple")
    if scope.get("spec_snapshot_digest") != snapshot_digest:
        raise PreflightError(f"verified {scope_label} is bound to a different snapshot")
    if scope_kind == "RELEASE" and scope.get("release_profile_id") != manifest["release_profile_id"]:
        raise PreflightError("verified release scope is bound to a different release profile")
    if scope_kind == "BOOTSTRAP" and (
        scope.get("scope_class") != "PREPARATION_ONLY"
        or scope.get("authorizes_release") is not False
        or scope.get("status") != "READY"
    ):
        raise PreflightError(
            "verified bootstrap scope must be READY, preparation-only and non-release-authorizing"
        )

    _require_unchanged_run(
        root,
        run_path,
        initial_bytes,
        "immutable inputs were replayed",
    )
    _require_unchanged_tasks(
        root,
        initial_task_bytes,
        "immutable inputs were replayed",
    )
    _require_unchanged_readiness(
        root,
        initial_readiness_bytes,
        "immutable inputs were replayed",
    )
    _require_unchanged_environment(
        root,
        initial_environment_bytes,
        "immutable inputs were replayed",
    )
    _require_unchanged_artifact(
        root,
        snapshot_path,
        snapshot_bytes,
        "snapshot",
        "the complete preflight was in progress",
    )
    _require_unchanged_readiness(
        root,
        initial_readiness_bytes,
        "the complete preflight was in progress",
    )
    _require_unchanged_environment(
        root,
        initial_environment_bytes,
        "the complete preflight was in progress",
    )
    _require_unchanged_artifact(
        root,
        scope_path,
        scope_bytes,
        scope_label,
        "the complete preflight was in progress",
    )
    if bootstrap_plan_pin is not None:
        _require_unchanged_artifact(
            root,
            bootstrap_plan_pin[0],
            bootstrap_plan_pin[1],
            "bootstrap plan",
            "the complete preflight was in progress",
        )

    return {
        "status": "PREFLIGHT_OK",
        "activation_authorized": False,
        "run_id": run_id,
        "run_state": "PLANNED",
        "generation": manifest["generation"],
        "campaign_branch": manifest["campaign_branch"],
        "manifest_digest": manifest["manifest_digest"],
        "scope_kind": manifest["scope_kind"],
        "release_profile_id": manifest["release_profile_id"],
        "spec_snapshot_digest": snapshot_digest,
        "scope_digest": scope_digest,
        "coverage_digest": manifest["coverage_digest"],
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", help="exact BGOW-RUN-NNN identifier")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        result = preflight_run(args.run_id)
    except (OSError, PreflightError, ValueError) as exc:
        print(f"preflight: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    print("R0 activation remains locked; no backlog or Git state was changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
