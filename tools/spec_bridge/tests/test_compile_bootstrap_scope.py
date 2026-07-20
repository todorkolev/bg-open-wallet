from __future__ import annotations

import copy
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from tools.spec_bridge import compile_bootstrap_scope as compiler
from tools.spec_bridge import export_spec_snapshot as exporter


class WorkingTreeCommitReader(exporter.WorkingTreeReader):
    def require_commit(self, ref: str) -> None:
        if ref != "a" * 40:
            raise ValueError("unexpected ref")


class BootstrapScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ref = "a" * 40
        cls.snapshot = exporter.build_snapshot(
            exporter.WorkingTreeReader(exporter.ROOT),
            spec_ref=ref,
            baseline_ref=ref,
            assurance_policy_ref=ref,
        )

    @staticmethod
    def obligation(
        identifier: str = "BOOT-001",
        *,
        component_id: str = "PKG-CONTRACTS",
        work_package_id: str = "WP-00",
        root: str = "packages/contracts",
        referenced_ids: list[str] | None = None,
        depends_on: list[str] | None = None,
    ) -> dict:
        references = referenced_ids or [component_id, work_package_id]
        return {
            "id": identifier,
            "kind": "PREPARE_COMPONENT",
            "component_id": component_id,
            "work_package_id": work_package_id,
            "objective": f"Prepare {component_id}",
            "ownership_roots": [root],
            "referenced_ids": references,
            "depends_on": depends_on or [],
            "acceptance_checks": [
                {"id": "CHECK-001", "command": "python3 -m unittest"}
            ],
        }

    def plan(
        self,
        obligations: list[dict] | None = None,
        *,
        snapshot_digest: str | None = None,
        reviewer: str = "Human Reviewer",
        reviewed_at: str = "2026-07-20T12:00:00Z",
    ) -> dict:
        return compiler.build_reviewed_plan(
            spec_snapshot_digest=snapshot_digest or self.snapshot["snapshot_digest"],
            obligations=obligations or [self.obligation()],
            reviewer=reviewer,
            reviewed_at=reviewed_at,
        )

    @staticmethod
    def reseal(plan: dict) -> None:
        content_digest = compiler.canonical_digest(compiler._plan_content_material(plan))
        plan["plan_content_digest"] = content_digest
        plan["review"]["reviewed_content_digest"] = content_digest
        plan["bootstrap_plan_digest"] = compiler.canonical_digest(
            compiler._plan_digest_material(plan)
        )

    def test_compilation_is_deterministic_ready_and_not_release_authority(self) -> None:
        plan = self.plan(
            [
                self.obligation(
                    "BOOT-002",
                    component_id="OPS-PLATFORM",
                    work_package_id="WP-10",
                    root="infra/platform",
                    depends_on=["BOOT-001"],
                ),
                self.obligation("BOOT-001"),
            ]
        )
        first = compiler.compile_bootstrap_scope(self.snapshot, plan)
        second = compiler.compile_bootstrap_scope(self.snapshot, plan)
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "READY", first["blockers"])
        self.assertEqual(first["kind"], "bootstrap-scope")
        self.assertEqual(first["scope_class"], "PREPARATION_ONLY")
        self.assertIs(first["authorizes_release"], False)
        self.assertEqual(first["allowed_work_packages"], ["WP-00", "WP-10"])
        self.assertEqual(
            [row["id"] for row in first["obligations"]],
            ["BOOT-001", "BOOT-002"],
        )
        self.assertEqual(first["bootstrap_plan_digest"], plan["bootstrap_plan_digest"])

    def test_snapshot_release_blockers_do_not_block_preparation(self) -> None:
        self.assertTrue(self.snapshot["blockers"])
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan())
        self.assertEqual(result["status"], "READY", result["blockers"])

    def test_plan_digest_and_review_bind_the_exact_content(self) -> None:
        plan = self.plan()
        original_content_digest = plan["plan_content_digest"]
        self.assertEqual(
            plan["review"]["reviewed_content_digest"], original_content_digest
        )
        plan["obligations"][0]["objective"] = "Changed after review"
        with self.assertRaisesRegex(ValueError, "plan_content_digest"):
            compiler.validate_reviewed_plan(plan)

        plan = self.plan()
        plan["review"]["reviewer"] = "Different Reviewer"
        with self.assertRaisesRegex(ValueError, "bootstrap_plan_digest"):
            compiler.validate_reviewed_plan(plan)

    def test_build_plan_cli_seals_an_approved_draft_without_writing(self) -> None:
        draft = {
            "spec_snapshot_digest": self.snapshot["snapshot_digest"],
            "obligations": [self.obligation()],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "foundation-plan-input.json"
            path.write_text(json.dumps(draft), encoding="utf-8")
            stdout = StringIO()
            stderr = StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                result = compiler.main(
                    [
                        "build-plan",
                        str(path),
                        "--reviewer",
                        "Human Reviewer",
                        "--reviewed-at",
                        "2026-07-20T12:00:00Z",
                    ]
                )

        self.assertEqual(result, 0, stderr.getvalue())
        plan = compiler.validate_reviewed_plan(json.loads(stdout.getvalue()))
        self.assertEqual(plan["review"]["reviewer"], "Human Reviewer")
        self.assertEqual(plan["obligations"][0]["id"], "BOOT-001")

    def test_review_identity_and_timestamp_are_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "non-placeholder"):
            self.plan(reviewer="TBD")
        with self.assertRaisesRegex(ValueError, "non-placeholder"):
            self.plan(reviewer="Human\nReviewer")
        with self.assertRaisesRegex(ValueError, "not a real UTC timestamp"):
            self.plan(reviewed_at="2026-02-31T12:00:00Z")

    def test_objective_and_command_reject_control_characters(self) -> None:
        obligation = self.obligation()
        obligation["objective"] = "Prepare\ncontracts"
        with self.assertRaisesRegex(ValueError, "objective"):
            self.plan([obligation])

        obligation = self.obligation()
        obligation["acceptance_checks"][0]["command"] = "make verify\ntrue"
        with self.assertRaisesRegex(ValueError, "command"):
            self.plan([obligation])

    def test_plan_requires_canonical_ordering(self) -> None:
        plan = self.plan()
        plan["obligations"][0]["referenced_ids"].reverse()
        self.reseal(plan)
        with self.assertRaisesRegex(ValueError, "sorted unique"):
            compiler.validate_reviewed_plan(plan)

        plan = self.plan(
            [
                self.obligation(
                    "BOOT-002",
                    component_id="PKG-TESTKIT",
                    root="packages/testkit",
                ),
                self.obligation("BOOT-001"),
            ]
        )
        plan["obligations"].reverse()
        self.reseal(plan)
        with self.assertRaisesRegex(ValueError, "sorted by unique ID"):
            compiler.validate_reviewed_plan(plan)

    def test_schema_rejects_non_bootstrap_work_and_extra_fields(self) -> None:
        obligation = self.obligation(work_package_id="WP-20")
        with self.assertRaisesRegex(ValueError, "checked-in schema"):
            self.plan([obligation])

        plan = self.plan()
        plan["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "additionalProperties"):
            compiler.validate_reviewed_plan(plan)

    def test_schema_rejects_unsafe_ownership_paths(self) -> None:
        obligation = self.obligation(root="../packages/contracts")
        with self.assertRaisesRegex(ValueError, "checked-in schema"):
            self.plan([obligation])

    def test_ownership_outside_component_target_is_blocking(self) -> None:
        result = compiler.compile_bootstrap_scope(
            self.snapshot,
            self.plan([self.obligation(root="packages")]),
        )
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            "OWNERSHIP_ROOT_OUTSIDE_COMPONENT",
            {row["code"] for row in result["blockers"]},
        )

    def test_component_work_package_binding_is_enforced(self) -> None:
        obligation = self.obligation(
            work_package_id="WP-10",
            referenced_ids=["PKG-CONTRACTS", "WP-10"],
        )
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([obligation]))
        self.assertIn(
            "COMPONENT_WORK_PACKAGE_MISMATCH",
            {row["code"] for row in result["blockers"]},
        )

    def test_every_reference_must_exist_in_catalogs_and_sources(self) -> None:
        obligation = self.obligation(
            referenced_ids=["CTR-999", "PKG-CONTRACTS", "WP-00"]
        )
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([obligation]))
        codes = {row["code"] for row in result["blockers"]}
        self.assertIn("REFERENCED_ID_UNKNOWN", codes)
        self.assertIn("REFERENCED_SOURCE_MISSING", codes)

    def test_component_and_work_package_sources_must_be_explicitly_bound(self) -> None:
        obligation = self.obligation(
            referenced_ids=["CTR-001", "PKG-CONTRACTS"]
        )
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([obligation]))
        blocker = next(
            row
            for row in result["blockers"]
            if row["code"] == "OBLIGATION_PROVENANCE_INCOMPLETE"
        )
        self.assertEqual(blocker["ids"], ["WP-00"])

    def test_whole_release_gate_reference_is_forbidden(self) -> None:
        obligation = self.obligation(
            referenced_ids=["DOD-001", "PKG-CONTRACTS", "WP-00"]
        )
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([obligation]))
        self.assertIn(
            "RELEASE_GATE_REFERENCE_FORBIDDEN",
            {row["code"] for row in result["blockers"]},
        )
        self.assertIs(result["authorizes_release"], False)

    def test_unknown_self_and_cyclic_dependencies_are_blocking(self) -> None:
        unknown = self.obligation(depends_on=["BOOT-999"])
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([unknown]))
        self.assertIn("DEPENDENCY_UNKNOWN", {row["code"] for row in result["blockers"]})

        first = self.obligation("BOOT-001", depends_on=["BOOT-002"])
        second = self.obligation(
            "BOOT-002",
            component_id="PKG-TESTKIT",
            root="packages/testkit",
            depends_on=["BOOT-001"],
        )
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([first, second]))
        cycle = next(row for row in result["blockers"] if row["code"] == "DEPENDENCY_CYCLE")
        self.assertEqual(cycle["ids"], ["BOOT-001", "BOOT-002"])

        self_reference = self.obligation(depends_on=["BOOT-001"])
        result = compiler.compile_bootstrap_scope(
            self.snapshot, self.plan([self_reference])
        )
        self.assertIn(
            "DEPENDENCY_SELF_REFERENCE",
            {row["code"] for row in result["blockers"]},
        )

    def test_disjoint_same_component_roots_may_run_in_parallel(self) -> None:
        first = self.obligation("BOOT-001", root="packages/contracts/schemas")
        second = self.obligation("BOOT-002", root="packages/contracts/tests")
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([first, second]))
        self.assertEqual(result["status"], "READY", result["blockers"])

    def test_overlapping_roots_within_one_obligation_share_one_boundary(self) -> None:
        obligation = self.obligation("BOOT-001", root="packages/contracts")
        obligation["ownership_roots"] = [
            "packages/contracts",
            "packages/contracts/schemas",
        ]
        result = compiler.compile_bootstrap_scope(
            self.snapshot, self.plan([obligation])
        )
        self.assertEqual(result["status"], "READY", result["blockers"])

    def test_unordered_overlapping_roots_are_blocking(self) -> None:
        first = self.obligation("BOOT-001", root="packages/contracts")
        second = self.obligation("BOOT-002", root="packages/contracts/schemas")
        result = compiler.compile_bootstrap_scope(self.snapshot, self.plan([first, second]))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            "OWNERSHIP_OVERLAP_UNORDERED",
            {row["code"] for row in result["blockers"]},
        )

    def test_transitively_ordered_overlapping_roots_are_ready(self) -> None:
        first = self.obligation("BOOT-001", root="packages/contracts")
        bridge = self.obligation(
            "BOOT-002",
            component_id="PKG-TESTKIT",
            root="packages/testkit",
            depends_on=["BOOT-001"],
        )
        last = self.obligation(
            "BOOT-003",
            root="packages/contracts/schemas",
            depends_on=["BOOT-002"],
        )
        result = compiler.compile_bootstrap_scope(
            self.snapshot, self.plan([first, bridge, last])
        )
        self.assertEqual(result["status"], "READY", result["blockers"])

    def test_plan_snapshot_digest_mismatch_is_blocking(self) -> None:
        plan = self.plan(snapshot_digest="sha256:" + "0" * 64)
        result = compiler.compile_bootstrap_scope(self.snapshot, plan)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            "SNAPSHOT_BINDING_MISMATCH",
            {row["code"] for row in result["blockers"]},
        )

    def test_invalid_snapshot_self_digest_is_rejected_before_compilation(self) -> None:
        snapshot = copy.deepcopy(self.snapshot)
        snapshot["catalogs"]["components"][0]["status"] = "REVIEWED"
        with self.assertRaisesRegex(ValueError, "snapshot_digest"):
            compiler.compile_bootstrap_scope(snapshot, self.plan())

    def test_scope_digest_covers_all_executable_scope_material(self) -> None:
        scope = compiler.compile_bootstrap_scope(self.snapshot, self.plan())
        scope["obligations"][0]["acceptance_checks"][0]["command"] = "false"
        with self.assertRaisesRegex(ValueError, "bootstrap_scope_digest"):
            compiler.validate_compiled_scope(scope)

    def test_only_ready_scopes_can_be_stored(self) -> None:
        blocked = compiler.compile_bootstrap_scope(
            self.snapshot,
            self.plan([self.obligation(root="packages")]),
        )
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "only blocker-free READY"):
                compiler.write_ready_scope(blocked, Path(directory))

    def test_content_addressed_writes_are_idempotent_and_refuse_collision(self) -> None:
        plan = self.plan()
        scope = compiler.compile_bootstrap_scope(self.snapshot, plan)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plans = root / "plans"
            scopes = root / "scopes"
            plan_path = compiler.write_reviewed_plan(plan, plans)
            scope_path = compiler.write_ready_scope(scope, scopes)
            self.assertEqual(compiler.write_reviewed_plan(plan, plans), plan_path)
            self.assertEqual(compiler.write_ready_scope(scope, scopes), scope_path)
            self.assertEqual(plan_path.stem, plan["bootstrap_plan_digest"][7:])
            self.assertEqual(scope_path.stem, scope["bootstrap_scope_digest"][7:])

            plan_path.write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "refusing to replace"):
                compiler.write_reviewed_plan(plan, plans)

            plan_path.unlink()
            target = root / "redirected.json"
            target.write_text(compiler.serialized_document(plan), encoding="utf-8")
            plan_path.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "refusing to replace"):
                compiler.write_reviewed_plan(plan, plans)
            self.assertEqual(list(plans.glob(".*.tmp")), [])

    def test_plan_file_rejects_noncanonical_bytes_duplicate_keys_and_symlink(self) -> None:
        plan = self.plan()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / (plan["bootstrap_plan_digest"][7:] + ".json")
            path.write_text(json.dumps(plan), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "bytes are not canonical"):
                compiler.validate_plan_file(path)

            path.write_text('{"schema_version":1,"schema_version":1}\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
                compiler.validate_plan_file(path)

            target = root / "target.json"
            target.write_text(compiler.serialized_document(plan), encoding="utf-8")
            path.unlink()
            path.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "regular file"):
                compiler.validate_plan_file(path)

    def test_stored_scope_replays_exact_plan_and_git_verified_snapshot(self) -> None:
        plan = self.plan()
        scope = compiler.compile_bootstrap_scope(self.snapshot, plan)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshots = root / "snapshots"
            plans = root / "plans"
            scopes = root / "scopes"
            snapshots.mkdir()
            snapshot_path = snapshots / (self.snapshot["snapshot_digest"][7:] + ".json")
            snapshot_path.write_text(
                exporter.serialized_snapshot(self.snapshot), encoding="utf-8"
            )
            compiler.write_reviewed_plan(plan, plans)
            scope_path = compiler.write_ready_scope(scope, scopes)

            verified = compiler.validate_scope_file(
                scope_path,
                snapshot_directory=snapshots,
                plan_directory=plans,
                snapshot_reader=WorkingTreeCommitReader(exporter.ROOT),
            )
            self.assertEqual(verified, scope)

    def test_stored_scope_replay_rejects_self_consistent_forgery(self) -> None:
        plan = self.plan()
        scope = compiler.compile_bootstrap_scope(self.snapshot, plan)
        forged = copy.deepcopy(scope)
        forged["obligations"][0]["objective"] = "Different but self-consistent"
        forged["bootstrap_scope_digest"] = compiler.canonical_digest(
            compiler._scope_digest_material(forged)
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshots = root / "snapshots"
            plans = root / "plans"
            scopes = root / "scopes"
            snapshots.mkdir()
            scopes.mkdir()
            (snapshots / (self.snapshot["snapshot_digest"][7:] + ".json")).write_text(
                exporter.serialized_snapshot(self.snapshot), encoding="utf-8"
            )
            compiler.write_reviewed_plan(plan, plans)
            forged_path = scopes / (forged["bootstrap_scope_digest"][7:] + ".json")
            forged_path.write_text(
                compiler.serialized_document(forged), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "deterministic replay"):
                compiler.validate_scope_file(
                    forged_path,
                    snapshot_directory=snapshots,
                    plan_directory=plans,
                    snapshot_reader=WorkingTreeCommitReader(exporter.ROOT),
                )

    def test_compile_cli_is_read_only_and_reports_ready_scope(self) -> None:
        plan = self.plan()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot_path = root / "snapshot.json"
            plan_path = root / "plan.json"
            snapshot_path.write_text(
                exporter.serialized_snapshot(self.snapshot), encoding="utf-8"
            )
            plan_path.write_text(compiler.serialized_document(plan), encoding="utf-8")
            output = StringIO()
            errors = StringIO()
            with redirect_stdout(output), redirect_stderr(errors):
                result = compiler.main(["compile", str(snapshot_path), str(plan_path)])
            self.assertEqual(result, 0, errors.getvalue())
            compiled = json.loads(output.getvalue())
            self.assertEqual(compiled["status"], "READY")
            self.assertEqual(sorted(root.iterdir()), [plan_path, snapshot_path])


if __name__ == "__main__":
    unittest.main()
