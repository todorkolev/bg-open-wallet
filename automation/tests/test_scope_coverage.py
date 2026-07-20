#!/usr/bin/env python3
"""Tests for deterministic scope compilation and exact task coverage."""

from __future__ import annotations

import copy
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "automation/tests/fixtures/scope_coverage"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "automation/validators"))

from tools.spec_bridge import compile_scope as compiler  # noqa: E402
import scope_coverage as coverage  # noqa: E402


def load(relative: str) -> object:
    return json.loads((FIXTURES / relative).read_text(encoding="utf-8"))


def valid_snapshot() -> dict:
    value = load("valid/snapshot-v2.json")
    assert isinstance(value, dict)
    return value


def valid_scope() -> dict:
    result = compiler.compile_scope(valid_snapshot(), "PILOT")
    assert result["status"] == "READY", result["blockers"]
    return result


def valid_tasks(scope: dict | None = None) -> list[dict]:
    scope = scope or valid_scope()
    value = load("valid/tasks.json")
    assert isinstance(value, list)
    for task in value:
        task["immutable"]["release_scope_digest"] = scope["release_scope_digest"]
    return value


class ScopeCompilerTests(unittest.TestCase):
    def test_compiles_all_four_obligation_kinds_deterministically(self) -> None:
        first = compiler.compile_scope(valid_snapshot(), "PILOT")
        second = compiler.compile_scope(valid_snapshot(), "PILOT")

        self.assertEqual(first, second)
        self.assertEqual(first["status"], "READY")
        self.assertEqual(first["blockers"], [])
        self.assertRegex(first["release_scope_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            {item["kind"] for item in first["obligations"]},
            {
                compiler.IMPLEMENT_CONTROL,
                compiler.VERIFY_ACCEPTANCE,
                compiler.ENFORCE_DISABLED,
                compiler.WHOLE_RELEASE_GATE,
            },
        )
        self.assertEqual(
            [item["id"] for item in first["obligations"]],
            sorted(item["id"] for item in first["obligations"]),
        )
        for kind, requirement_id in (
            (compiler.VERIFY_ACCEPTANCE, "GOV-001"),
            (compiler.ENFORCE_DISABLED, "GOV-002"),
        ):
            obligation = next(item for item in first["obligations"] if item["kind"] == kind)
            self.assertEqual(obligation["component_id"], "PKG-TESTKIT")
            self.assertEqual(obligation["work_package"], "WP-00")
            self.assertEqual(obligation["requirement_ids"], [requirement_id])
        control = next(
            item for item in first["obligations"] if item["kind"] == compiler.IMPLEMENT_CONTROL
        )
        self.assertEqual(control["requirement_ids"], ["GOV-001"])

    def test_accepts_id_keyed_normalized_catalogs(self) -> None:
        snapshot = valid_snapshot()
        for name in (
            "release_profiles",
            "capabilities",
            "components",
            "controls",
            "acceptance_criteria",
            "contracts",
            "questions",
        ):
            snapshot["catalogs"][name] = {
                row["id"]: {key: value for key, value in row.items() if key != "id"}
                for row in snapshot["catalogs"][name]
            }
        snapshot["catalogs"]["decisions"] = {"DEC-001": {}}

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "READY", result["blockers"])
        self.assertEqual(result["obligations"], valid_scope()["obligations"])

    def test_unresolved_conditional_profile_is_blocked(self) -> None:
        snapshot = valid_snapshot()
        snapshot["catalogs"]["release_profiles"][0]["pilot_state"] = "CONDITIONAL"

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("RELEASE_DISPOSITION_UNRESOLVED", {item["code"] for item in result["blockers"]})

    def test_unimplemented_out_of_scope_disposition_is_rejected(self) -> None:
        snapshot = valid_snapshot()
        snapshot["catalogs"]["release_profiles"][0]["disposition"] = "OUT_OF_SCOPE"

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            "RELEASE_DISPOSITION_INVALID",
            {item["code"] for item in result["blockers"]},
        )

    def test_snapshot_blocker_is_propagated(self) -> None:
        snapshot = valid_snapshot()
        snapshot["blockers"] = [
            {
                "code": "ATOMIC_CONTROLS_MISSING",
                "scope": "requirements",
                "ids": ["GOV-001"],
                "detail": "atomic child controls are incomplete",
            }
        ]

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("ATOMIC_CONTROLS_MISSING", {item["code"] for item in result["blockers"]})

    def test_enabled_capability_without_controls_is_blocked(self) -> None:
        snapshot = valid_snapshot()
        snapshot["catalogs"]["controls"] = []

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("CAPABILITY_CONTROLS_MISSING", {item["code"] for item in result["blockers"]})

    def test_traceability_controls_are_supported_during_v2_migration(self) -> None:
        snapshot = valid_snapshot()
        control = snapshot["catalogs"]["controls"].pop()
        snapshot["catalogs"]["traceability"] = [
            {
                "row_digest": control["row_digests"][0],
                "requirement_id": "GOV-001",
                "component_ids": ["PKG-TESTKIT"],
                "control_ids": ["GOV-001-C01"],
                "test_ids": ["ACC-001"],
                "status": "PLANNED"
            }
        ]

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "READY", result["blockers"])
        control_obligation = next(
            item for item in result["obligations"] if item["kind"] == compiler.IMPLEMENT_CONTROL
        )
        self.assertEqual(control_obligation["control_id"], "GOV-001-C01")

    def test_disabled_capability_needs_an_explicit_negative_gate(self) -> None:
        snapshot = valid_snapshot()
        snapshot["catalogs"]["release_profiles"][1].pop("disabled_acceptance_ids")
        snapshot["catalogs"]["capabilities"][1].pop("disabled_acceptance_ids")

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("DISABLED_GATE_MISSING", {item["code"] for item in result["blockers"]})

    def test_v1_snapshot_fails_closed(self) -> None:
        snapshot = valid_snapshot()
        snapshot["schema_version"] = 1

        result = compiler.compile_scope(snapshot, "PILOT")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("SNAPSHOT_VERSION_UNSUPPORTED", {item["code"] for item in result["blockers"]})

    def test_ready_scope_storage_is_content_addressed(self) -> None:
        scope = valid_scope()
        with tempfile.TemporaryDirectory() as directory:
            path = compiler.write_ready_scope(scope, Path(directory))
            self.assertEqual(
                path.name,
                scope["release_scope_digest"].removeprefix("sha256:") + ".json",
            )
            self.assertEqual(
                compiler.validate_ready_scope(compiler._load_json(path), path),
                scope,
            )

    def test_blocked_scope_cannot_be_stored(self) -> None:
        scope = valid_scope()
        scope["status"] = "BLOCKED"
        scope["blockers"] = [
            {"code": "TEST", "scope": "fixture", "detail": "synthetic blocker"}
        ]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "only blocker-free READY"):
                compiler.write_ready_scope(scope, Path(directory))

    def test_scope_storage_rejects_symlinked_parent_inside_repository(self) -> None:
        scope = valid_scope()
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            base = Path(directory)
            real = base / "real"
            real.mkdir()
            linked_parent = base / "linked"
            linked_parent.symlink_to(real, target_is_directory=True)

            with self.assertRaisesRegex(ValueError, "must not traverse a symlink"):
                compiler.write_ready_scope(scope, linked_parent / "scopes")

    def test_strict_scope_json_rejects_duplicates_and_nonfinite_values(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            compiler.strict_json_loads('{"a":1,"a":2}')
        with self.assertRaisesRegex(ValueError, "non-finite JSON number"):
            compiler.strict_json_loads('{"a":NaN}')


class ScopeCoverageTests(unittest.TestCase):
    def test_exact_coverage_is_ready_and_content_addressed(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)

        first = coverage.validate_scope_coverage(scope, tasks, expected_run_id="BGOW-RUN-001")
        second = coverage.validate_scope_coverage(scope, tasks, expected_run_id="BGOW-RUN-001")

        self.assertEqual(first, second)
        self.assertEqual(first["status"], "READY", first["errors"])
        self.assertRegex(first["coverage_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(first["uncovered_obligation_ids"], [])
        self.assertEqual(len(first["assignments"]), len(scope["obligations"]))

    def test_coverage_is_invariant_across_mutable_task_states(self) -> None:
        scope = valid_scope()
        expected = coverage.validate_scope_coverage(
            scope, valid_tasks(scope), expected_run_id="BGOW-RUN-001"
        )
        self.assertEqual(expected["status"], "READY")
        for state in ("READY", "RUNNING", "VERIFYING", "REWORK", "BLOCKED", "DONE"):
            with self.subTest(state=state):
                tasks = valid_tasks(scope)
                for item in tasks:
                    item["execution"]["state"] = state
                self.assertEqual(
                    coverage.validate_scope_coverage(
                        scope, tasks, expected_run_id="BGOW-RUN-001"
                    ),
                    expected,
                )

    def test_missing_task_leaves_exact_residual_obligation(self) -> None:
        mutations = load("invalid/mutations.json")
        scope = valid_scope()
        tasks = [
            task
            for task in valid_tasks(scope)
            if task["immutable"]["id"] != mutations["missing_task_id"]
        ]

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIsNone(result["coverage_digest"])
        self.assertEqual(result["uncovered_obligation_ids"], ["WHOLE_RELEASE_GATE:DOD-001"])

    def test_duplicate_primary_owner_is_rejected(self) -> None:
        mutations = load("invalid/mutations.json")
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[1]["immutable"]["obligation_ids"].append(mutations["duplicate_obligation_id"])
        tasks[1]["immutable"]["acceptance_ids"].append("ACC-001")

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            mutations["duplicate_obligation_id"],
            result["multiply_owned_obligations"],
        )
        self.assertIn("OBLIGATION_MULTIPLE_OWNERS", {item["code"] for item in result["errors"]})

    def test_unknown_obligation_is_rejected(self) -> None:
        mutations = load("invalid/mutations.json")
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["obligation_ids"].append(mutations["unknown_obligation_id"])

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_OBLIGATION_UNKNOWN", {item["code"] for item in result["errors"]})

    def test_semantically_unrelated_task_cannot_claim_an_obligation(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["control_ids"] = []

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_CONTROL_BINDING_MISSING", {item["code"] for item in result["errors"]})

    def test_extra_semantic_scope_without_obligation_is_rejected(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["control_ids"].append("GOV-001-C99")

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_SEMANTIC_SCOPE_UNBOUND", {item["code"] for item in result["errors"]})

    def test_missing_scope_derived_requirement_is_rejected(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["requirement_ids"] = []

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_SEMANTIC_SCOPE_MISSING", {item["code"] for item in result["errors"]})

    def test_extra_scope_derived_contract_is_rejected(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[2]["immutable"]["contract_ids"] = ["CTR-999"]

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_SEMANTIC_SCOPE_UNBOUND", {item["code"] for item in result["errors"]})

    def test_baseline_input_subset_must_match_assigned_obligations(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["inputs"] = []

        missing = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(missing["status"], "BLOCKED")
        self.assertIn("TASK_SEMANTIC_SCOPE_MISSING", {item["code"] for item in missing["errors"]})

        tasks = valid_tasks(scope)
        tasks[2]["immutable"]["inputs"] = ["baseline/unassigned.lock"]

        surplus = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(surplus["status"], "BLOCKED")
        self.assertIn("TASK_SEMANTIC_SCOPE_UNBOUND", {item["code"] for item in surplus["errors"]})

    def test_non_baseline_task_input_remains_task_authored(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["inputs"].append("docs/task-context.md")

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "READY", result["errors"])

    def test_dependency_outside_exact_task_set_is_rejected(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["depends_on"] = ["BGOW-999"]

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_DEPENDENCY_OUTSIDE_RUN", {item["code"] for item in result["errors"]})

    def test_dependency_cycle_is_rejected(self) -> None:
        scope = valid_scope()
        tasks = valid_tasks(scope)
        tasks[0]["immutable"]["depends_on"] = ["BGOW-003"]

        result = coverage.validate_scope_coverage(scope, tasks)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("TASK_DEPENDENCY_CYCLE", {item["code"] for item in result["errors"]})

    def test_blocked_scope_never_produces_a_coverage_digest(self) -> None:
        scope = valid_scope()
        scope["status"] = "BLOCKED"
        scope["blockers"] = [
            {"code": "TEST", "scope": "fixture", "detail": "synthetic blocker"}
        ]

        result = coverage.validate_scope_coverage(scope, valid_tasks(scope))

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIsNone(result["coverage_digest"])
        self.assertIn("SCOPE_NOT_READY", {item["code"] for item in result["errors"]})


if __name__ == "__main__":
    unittest.main()
