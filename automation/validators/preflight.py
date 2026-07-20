#!/usr/bin/env python3
"""Replay the exact immutable inputs of one PLANNED R0 run.

This is a read-only operator gate.  A successful result proves that the
repository-wide structural validator, the specification bridge's Git replay,
the release-scope compiler replay and the run's immutable tuple agree.  It
does not authorize or perform activation; R0 permits only ``PLANNED`` runs.
"""

from __future__ import annotations

import argparse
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
    if value.get("schema_version") != 3 or value.get("kind") != "run":
        raise PreflightError(f"run {run_id} must use the schema-version 3 run contract")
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
    for key in (
        "manifest_digest",
        "spec_snapshot_digest",
        "release_scope_digest",
        "coverage_digest",
    ):
        if not isinstance(manifest.get(key), str) or not DIGEST_RE.fullmatch(manifest[key]):
            raise PreflightError(f"run tuple has invalid {key}")
    profile = manifest.get("release_profile_id")
    if not isinstance(profile, str) or not PROFILE_RE.fullmatch(profile):
        raise PreflightError("run tuple has invalid release_profile_id")
    if manifest.get("scope_kind") != "RELEASE":
        raise PreflightError("scope_kind must be RELEASE in run schema v3")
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
    """Replay one content-addressed scope from the exact stored snapshot/profile."""

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from tools.spec_bridge import compile_scope, export_spec_snapshot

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
    initial_task_bytes = _capture_task_bytes(root, manifest["task_ids"])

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

    snapshot_digest = manifest["spec_snapshot_digest"]
    scope_digest = manifest["release_scope_digest"]
    snapshot_path = root / "backlog/snapshots" / (
        snapshot_digest.removeprefix("sha256:") + ".json"
    )
    scope_path = root / "backlog/scopes" / (
        scope_digest.removeprefix("sha256:") + ".json"
    )

    snapshot_bytes = _regular_file_bytes(root, snapshot_path)
    scope_bytes = _regular_file_bytes(root, scope_path)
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
        "release scope",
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
        "release-scope replay was in progress",
    )
    _require_unchanged_artifact(
        root,
        scope_path,
        scope_bytes,
        "release scope",
        "deterministic replay was in progress",
    )
    if scope.get("release_scope_digest") != scope_digest:
        raise PreflightError("verified release-scope digest differs from the run tuple")
    if scope.get("spec_snapshot_digest") != snapshot_digest:
        raise PreflightError("verified release scope is bound to a different snapshot")
    if scope.get("release_profile_id") != manifest["release_profile_id"]:
        raise PreflightError("verified release scope is bound to a different release profile")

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
    _require_unchanged_artifact(
        root,
        snapshot_path,
        snapshot_bytes,
        "snapshot",
        "the complete preflight was in progress",
    )
    _require_unchanged_artifact(
        root,
        scope_path,
        scope_bytes,
        "release scope",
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
        "release_scope_digest": scope_digest,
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
