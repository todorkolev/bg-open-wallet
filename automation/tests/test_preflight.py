#!/usr/bin/env python3
"""Tests for the read-only exact-run R0 preflight."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import preflight  # noqa: E402


RUN_ID = "BGOW-RUN-001"
TASK_ID = "BGOW-001"
SNAPSHOT_DIGEST = "sha256:" + "1" * 64
SCOPE_DIGEST = "sha256:" + "2" * 64
MANIFEST_DIGEST = "sha256:" + "3" * 64
COVERAGE_DIGEST = "sha256:" + "4" * 64


def run_record(*, state: str = "PLANNED") -> dict:
    return {
        "schema_version": 3,
        "kind": "run",
        "manifest": {
            "run_id": RUN_ID,
            "generation": 1,
            "campaign_branch": "campaign/BGOW-RUN-001",
            "manifest_digest": MANIFEST_DIGEST,
            "scope_kind": "RELEASE",
            "release_profile_id": "PILOT",
            "spec_snapshot_digest": SNAPSHOT_DIGEST,
            "release_scope_digest": SCOPE_DIGEST,
            "coverage_digest": COVERAGE_DIGEST,
            "task_ids": [TASK_ID],
        },
        "execution": {"state": state},
    }


def write_run(root: Path, value: dict) -> Path:
    path = root / "backlog/runs" / f"{RUN_ID}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "---\n" + json.dumps(value, sort_keys=True, indent=2) + "\n---\n\n# Test run\n",
        encoding="utf-8",
    )
    return path


def write_artifacts(root: Path) -> None:
    snapshot = root / "backlog/snapshots" / ("1" * 64 + ".json")
    scope = root / "backlog/scopes" / ("2" * 64 + ".json")
    snapshot.parent.mkdir(parents=True)
    scope.parent.mkdir(parents=True)
    snapshot.write_text('{"fixture":"snapshot"}\n', encoding="utf-8")
    scope.write_text('{"fixture":"scope"}\n', encoding="utf-8")


def write_task(root: Path, *, task_id: str = TASK_ID) -> Path:
    path = root / "backlog/tasks" / f"{task_id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# {task_id} test task\n", encoding="utf-8")
    return path


class PreflightTests(unittest.TestCase):
    def test_composes_structural_snapshot_scope_and_tuple_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)
            write_artifacts(root)
            calls: list[tuple[str, Path]] = []

            def structural(candidate_root: Path) -> None:
                self.assertEqual(candidate_root, root)
                calls.append(("structural", candidate_root))

            def snapshot(path: Path, candidate_root: Path) -> dict:
                self.assertEqual(
                    path,
                    root / "backlog/snapshots" / ("1" * 64 + ".json"),
                )
                self.assertEqual(candidate_root, root)
                calls.append(("snapshot", path))
                return {"snapshot_digest": SNAPSHOT_DIGEST}

            def scope(path: Path, candidate_root: Path) -> dict:
                self.assertEqual(
                    path,
                    root / "backlog/scopes" / ("2" * 64 + ".json"),
                )
                self.assertEqual(candidate_root, root)
                calls.append(("scope", path))
                return {
                    "release_scope_digest": SCOPE_DIGEST,
                    "spec_snapshot_digest": SNAPSHOT_DIGEST,
                    "release_profile_id": "PILOT",
                }

            result = preflight.preflight_run(
                RUN_ID,
                root=root,
                structural_check=structural,
                snapshot_verifier=snapshot,
                scope_verifier=scope,
            )

            self.assertEqual([name for name, _ in calls], ["structural", "snapshot", "scope"])
            self.assertEqual(result["status"], "PREFLIGHT_OK")
            self.assertFalse(result["activation_authorized"])
            self.assertEqual(result["run_state"], "PLANNED")
            self.assertEqual(result["generation"], 1)
            self.assertEqual(result["campaign_branch"], "campaign/BGOW-RUN-001")
            self.assertEqual(result["coverage_digest"], COVERAGE_DIGEST)

    def test_rejects_non_planned_state_even_if_dependencies_are_stubbed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record(state="ACTIVATED"))
            verifier_called = False

            def unexpected(path: Path, candidate_root: Path) -> dict:
                nonlocal verifier_called
                verifier_called = True
                return {}

            with self.assertRaisesRegex(preflight.PreflightError, "activation is locked"):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=unexpected,
                    scope_verifier=unexpected,
                )
            self.assertFalse(verifier_called)

    def test_rejects_deferred_bootstrap_kind_before_any_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            value = run_record()
            value["manifest"]["scope_kind"] = "BOOTSTRAP"
            write_run(root, value)
            calls: list[str] = []

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "scope_kind must be RELEASE in run schema v3",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: calls.append("structural"),
                    snapshot_verifier=lambda _path, _root: calls.append("snapshot") or {},
                    scope_verifier=lambda _path, _root: calls.append("scope") or {},
                )

            self.assertEqual(calls, [])

    def test_rejects_verified_snapshot_that_differs_from_run_tuple(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)
            write_artifacts(root)
            with self.assertRaisesRegex(preflight.PreflightError, "snapshot digest differs"):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=lambda _path, _root: {
                        "snapshot_digest": "sha256:" + "f" * 64
                    },
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_scope_bound_to_different_profile(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)
            write_artifacts(root)
            with self.assertRaisesRegex(preflight.PreflightError, "different release profile"):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=lambda _path, _root: {
                        "snapshot_digest": SNAPSHOT_DIGEST
                    },
                    scope_verifier=lambda _path, _root: {
                        "release_scope_digest": SCOPE_DIGEST,
                        "spec_snapshot_digest": SNAPSHOT_DIGEST,
                        "release_profile_id": "GENERAL",
                    },
                )

    def test_rejects_run_mutation_during_structural_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = write_run(root, run_record())
            write_task(root)

            def mutate(_: Path) -> None:
                path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")

            with self.assertRaisesRegex(preflight.PreflightError, "run changed"):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=mutate,
                    snapshot_verifier=lambda _path, _root: {},
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_task_addition_to_manifest_during_structural_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)

            def add_manifest_task(_: Path) -> None:
                changed = run_record()
                changed["manifest"]["task_ids"].append("BGOW-002")
                write_run(root, changed)
                write_task(root, task_id="BGOW-002")

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "run changed while structural validation was in progress",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=add_manifest_task,
                    snapshot_verifier=lambda _path, _root: {},
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_task_mutation_during_structural_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            task_path = write_task(root)

            def mutate(_: Path) -> None:
                task_path.write_text(
                    task_path.read_text(encoding="utf-8") + "changed\n",
                    encoding="utf-8",
                )

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "task BGOW-001 changed while structural validation was in progress",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=mutate,
                    snapshot_verifier=lambda _path, _root: {},
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_task_deletion_during_structural_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            task_path = write_task(root)

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "task BGOW-001 changed or became unavailable while structural validation was in progress",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: task_path.unlink(),
                    snapshot_verifier=lambda _path, _root: {},
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_task_mutation_during_immutable_replay(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            task_path = write_task(root)
            write_artifacts(root)

            def mutate_during_snapshot(_: Path, __: Path) -> dict:
                task_path.write_text("# replaced during replay\n", encoding="utf-8")
                return {"snapshot_digest": SNAPSHOT_DIGEST}

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "task BGOW-001 changed while immutable inputs were replayed",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=mutate_during_snapshot,
                    scope_verifier=lambda _path, _root: {
                        "release_scope_digest": SCOPE_DIGEST,
                        "spec_snapshot_digest": SNAPSHOT_DIGEST,
                        "release_profile_id": "PILOT",
                    },
                )

    def test_rejects_snapshot_mutation_during_scope_replay(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)
            write_artifacts(root)
            snapshot_path = root / "backlog/snapshots" / ("1" * 64 + ".json")

            def mutate_snapshot(_: Path, __: Path) -> dict:
                snapshot_path.write_text('{"changed":true}\n', encoding="utf-8")
                return {
                    "release_scope_digest": SCOPE_DIGEST,
                    "spec_snapshot_digest": SNAPSHOT_DIGEST,
                    "release_profile_id": "PILOT",
                }

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "snapshot changed while release-scope replay was in progress",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=lambda _path, _root: {
                        "snapshot_digest": SNAPSHOT_DIGEST
                    },
                    scope_verifier=mutate_snapshot,
                )

    def test_rejects_scope_mutation_during_snapshot_replay(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            write_task(root)
            write_artifacts(root)
            scope_path = root / "backlog/scopes" / ("2" * 64 + ".json")

            def mutate_scope(_: Path, __: Path) -> dict:
                scope_path.write_text('{"changed":true}\n', encoding="utf-8")
                return {"snapshot_digest": SNAPSHOT_DIGEST}

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "release scope changed while snapshot Git provenance was replayed",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                    snapshot_verifier=mutate_scope,
                    scope_verifier=lambda _path, _root: {},
                )

    def test_rejects_missing_manifest_task_before_structural_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            write_run(root, run_record())
            structural_called = False

            def unexpected(_: Path) -> None:
                nonlocal structural_called
                structural_called = True

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "cannot pin task BGOW-001 before structural validation",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=unexpected,
                )
            self.assertFalse(structural_called)

    def test_rejects_noncanonical_manifest_task_before_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            value = run_record()
            value["manifest"]["task_ids"] = ["../BGOW-001"]
            write_run(root, value)
            structural_called = False

            def unexpected(_: Path) -> None:
                nonlocal structural_called
                structural_called = True

            with self.assertRaisesRegex(
                preflight.PreflightError,
                "task_ids must be a non-empty unique list of canonical task IDs",
            ):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=unexpected,
                )
            self.assertFalse(structural_called)

    def test_rejects_noncanonical_run_identifier_before_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(preflight.PreflightError, "invalid exact run ID"):
                preflight.preflight_run(
                    "../BGOW-RUN-001",
                    root=Path(directory),
                    structural_check=lambda _: None,
                )

    def test_rejects_symlinked_run_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real = root / "real.md"
            real.write_text("not used\n", encoding="utf-8")
            path = root / "backlog/runs" / f"{RUN_ID}.md"
            path.parent.mkdir(parents=True)
            path.symlink_to(real)
            with self.assertRaisesRegex(preflight.PreflightError, "not a regular file"):
                preflight.preflight_run(
                    RUN_ID,
                    root=root,
                    structural_check=lambda _: None,
                )


if __name__ == "__main__":
    unittest.main()
