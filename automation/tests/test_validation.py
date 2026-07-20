#!/usr/bin/env python3
"""Focused tests for safety-critical bootstrap validator invariants."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import validate_automation as validator  # noqa: E402


BODY = "# BGOW-001 — validator fixture\n\nBounded test-only task.\n"


def refresh_task_digest(task: dict, body: str = BODY) -> None:
    immutable = task["immutable"]
    material = {
        "immutable": {
            key: value
            for key, value in immutable.items()
            if key not in {"task_contract_digest", "manifest_digest", "campaign_branch"}
        },
        "body": body,
    }
    immutable["task_contract_digest"] = validator.canonical_digest(material)


def refresh_run_digest(run: dict) -> None:
    manifest = run["manifest"]
    manifest["manifest_digest"] = validator.canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_digest"}
    )


def valid_snapshot() -> dict:
    snapshot = {
        "schema_version": 1,
        "kind": "spec-snapshot",
        "snapshot_digest": "",
        "source_refs": {
            "spec_ref": "a" * 40,
            "baseline_ref": "b" * 40,
            "assurance_policy_ref": "c" * 40,
        },
        "catalogs": {
            "work_packages": ["WP-00"],
            "requirements": ["GOV-001"],
            "acceptance_criteria": ["ACC-001"],
            "contracts": [{"id": "CTR-001", "status": "BLOCKED"}],
            "questions": [{"id": "Q-01", "status": "OPEN", "decision_id": None}],
            "decisions": [],
        },
        "baseline_artifacts": [
            {"path": "baseline/versions.lock", "digest": "sha256:" + "f" * 64}
        ],
        "sources": {
            "ACC-001": {"ref": "spec_ref", "path": "system-spec/acceptance.md", "anchor": "acc-001"},
            "CTR-001": {"ref": "spec_ref", "path": "system-spec/contracts.md", "anchor": "ctr-001"},
            "DOD-001": {"ref": "assurance_policy_ref", "path": "system-spec/quality-gates.md", "anchor": "dod-001"},
            "DOR-001": {"ref": "assurance_policy_ref", "path": "system-spec/quality-gates.md", "anchor": "dor-001"},
            "GOV-001": {"ref": "spec_ref", "path": "system-spec/requirements.md", "anchor": "gov-001"},
            "Q-01": {"ref": "spec_ref", "path": "system-spec/decisions.md", "anchor": "q-01"},
            "WP-00": {"ref": "spec_ref", "path": "system-spec/work-packages.md", "anchor": "wp-00"}
        },
        "quality_gates": {
            "source_path": "system-spec/quality-gates.md",
            "definition_of_ready": {
                "digest": "sha256:" + "d" * 64,
                "ids": ["DOR-001"],
            },
            "definition_of_done": {
                "digest": "sha256:" + "e" * 64,
                "ids": ["DOD-001"],
            },
        },
    }
    snapshot["snapshot_digest"] = validator.canonical_digest(
        {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    )
    return snapshot


def valid_snapshots() -> dict[str, dict]:
    snapshot = valid_snapshot()
    return {snapshot["snapshot_digest"]: snapshot}


def valid_task() -> dict:
    snapshot = valid_snapshot()
    immutable = {
        "id": "BGOW-001",
        "run_id": "BGOW-RUN-001",
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "sha256:" + "0" * 64,
        "task_contract_digest": "",
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "work_package": "WP-00",
        "requirement_ids": ["GOV-001"],
        "acceptance_ids": ["ACC-001"],
        "contract_ids": [],
        "depends_on": [],
        "inputs": [],
        "outputs": [],
        "blocking_decisions": [],
        "owned_paths": ["automation/tests/fixtures/**"],
        "forbidden_paths": ["backlog/**"],
        "verification_commands": ["automation/bin/swarm test"],
        "evidence_outputs": [],
        "risk_class": "L0",
        "reviewer_role": "reviewer",
        "max_attempts": 2,
        "model_ref": "test-policy-v1",
    }
    task = {
        "schema_version": 2,
        "kind": "task",
        "immutable": immutable,
        "execution": {
            "state": "PLANNED",
            "attempt": 0,
            "attempt_id": None,
            "base_commit": None,
            "branch": None,
            "candidate_commit": None,
            "review_verdict": None,
            "integration_commit": None,
            "evidence": [],
            "failure_class": None,
            "failure_details": None,
        },
    }
    refresh_task_digest(task)
    return task


def valid_run_and_task() -> tuple[dict, dict]:
    task = valid_task()
    manifest = {
        "run_id": "BGOW-RUN-001",
        "generation": 1,
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "",
        "spec_snapshot_digest": task["immutable"]["spec_snapshot_digest"],
        "environment_qualification_digest": "sha256:" + "d" * 64,
        "runtime_selection_digest": "sha256:" + "e" * 64,
        "task_contract_digests": {
            "BGOW-001": task["immutable"]["task_contract_digest"]
        },
        "task_ids": ["BGOW-001"],
        "required_qualification": "P0",
        "max_parallelism": 1,
        "max_attempts_total": 2,
        "max_wall_time_minutes": 60,
        "max_cost_units": 1,
    }
    manifest["manifest_digest"] = validator.canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_digest"}
    )
    task["immutable"]["manifest_digest"] = manifest["manifest_digest"]
    run = {
        "schema_version": 2,
        "kind": "run",
        "manifest": manifest,
        "execution": {
            "state": "PLANNED",
            "activated_by": None,
            "activated_at": None,
            "started_at": None,
            "finished_at": None,
            "final_commit": None,
            "attempts_used": 0,
            "cost_units_used": 0,
            "residual_tasks": [],
            "failure_class": None,
            "failure_details": None,
        },
    }
    return run, task


class SnapshotValidationTests(unittest.TestCase):
    def test_valid_content_addressed_snapshot(self) -> None:
        snapshot = valid_snapshot()
        path = ROOT / "backlog/snapshots" / f"{snapshot['snapshot_digest'].removeprefix('sha256:')}.json"
        errors: list[str] = []
        self.assertIsNotNone(validator.validate_spec_snapshot(path, snapshot, errors))
        self.assertEqual(errors, [])

    def test_snapshot_catalog_drift_invalidates_digest(self) -> None:
        snapshot = valid_snapshot()
        snapshot["catalogs"]["requirements"].append("GOV-999")
        path = ROOT / "backlog/snapshots" / f"{snapshot['snapshot_digest'].removeprefix('sha256:')}.json"
        errors: list[str] = []
        validator.validate_spec_snapshot(path, snapshot, errors)
        self.assertTrue(any("snapshot_digest" in item for item in errors))

    def test_malformed_snapshot_fails_closed_without_crashing(self) -> None:
        errors: list[str] = []
        result = validator.validate_spec_snapshot(
            ROOT / "backlog/snapshots/invalid.json",
            {"schema_version": 1, "kind": "spec-snapshot"},
            errors,
        )
        self.assertIsNone(result)
        self.assertTrue(errors)


class TaskValidationTests(unittest.TestCase):
    path = ROOT / "backlog/tasks/BGOW-001.md"

    def test_valid_planned_task(self) -> None:
        errors: list[str] = []
        self.assertIsNotNone(validator.validate_task(self.path, valid_task(), BODY, valid_snapshots(), errors))
        self.assertEqual(errors, [])

    def test_unlisted_baseline_input_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["inputs"] = ["baseline/not-controlled.md"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("unknown snapshot baseline artifact" in item for item in errors))

    def test_body_drift_invalidates_contract_digest(self) -> None:
        errors: list[str] = []
        validator.validate_task(self.path, valid_task(), BODY + "Changed.\n", valid_snapshots(), errors)
        self.assertTrue(any("task_contract_digest" in item for item in errors))

    def test_worker_cannot_self_accept_done(self) -> None:
        task = copy.deepcopy(valid_task())
        task["execution"].update(
            {
                "state": "DONE",
                "attempt": 1,
                "attempt_id": "BGOW-RUN-001/BGOW-001/1",
                "base_commit": "d" * 40,
                "branch": "agent/BGOW-001/1",
                "candidate_commit": "e" * 40,
                "review_verdict": None,
                "integration_commit": None,
            }
        )
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("reviewer PASS" in item for item in errors))
        self.assertTrue(any("integration_commit" in item for item in errors))

    def test_r0_blocked_task_cannot_carry_attempt_or_result_state(self) -> None:
        task = valid_task()
        task["execution"].update(
            {
                "state": "BLOCKED",
                "attempt": 1,
                "attempt_id": "BGOW-RUN-001/BGOW-001/1",
                "base_commit": "d" * 40,
                "branch": "agent/BGOW-001/1",
                "candidate_commit": "e" * 40,
                "review_verdict": "PASS",
                "integration_commit": "f" * 40,
                "evidence": ["forged"],
                "failure_class": "SPEC_AMBIGUITY",
                "failure_details": "test blocker",
            }
        )
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("BLOCKED must not contain attempt/result state" in item for item in errors))

    def test_unsafe_owned_path_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = ["../outside/**"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("unsafe owned_paths" in item for item in errors))

    def test_protected_automation_policy_scope_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = ["automation/spec/**"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("protected scope" in item for item in errors))

    def test_unknown_controlled_reference_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["requirement_ids"] = ["GOV-999"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("unknown snapshot id GOV-999" in item for item in errors))

    def test_missing_snapshot_is_rejected(self) -> None:
        errors: list[str] = []
        validator.validate_task(self.path, valid_task(), BODY, {}, errors)
        self.assertTrue(any("unknown spec snapshot" in item for item in errors))

    def test_ready_task_cannot_keep_blocking_decision(self) -> None:
        task = valid_task()
        task["immutable"]["blocking_decisions"] = ["Q-01"]
        task["execution"]["state"] = "READY"
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("must not contain blocking_decisions" in item for item in errors))

    def test_requirements_and_acceptance_are_mandatory(self) -> None:
        task = valid_task()
        task["immutable"]["requirement_ids"] = []
        task["immutable"]["acceptance_ids"] = []
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
        self.assertTrue(any("requirement_ids and acceptance_ids" in item for item in errors))

    def test_every_readiness_or_execution_state_is_locked_in_r0(self) -> None:
        forbidden = validator.TASK_STATES - validator.R0_ALLOWED_TASK_STATES
        self.assertEqual(
            forbidden,
            {"READY", "RUNNING", "VERIFYING", "REWORK", "DONE"},
        )
        for state in sorted(forbidden):
            with self.subTest(state=state):
                task = valid_task()
                task["execution"]["state"] = state
                errors: list[str] = []
                validator.validate_task(self.path, task, BODY, valid_snapshots(), errors)
                self.assertTrue(any("R0 activation is locked" in item for item in errors))


class RunValidationTests(unittest.TestCase):
    path = ROOT / "backlog/runs/BGOW-RUN-001.md"

    def test_valid_planned_run(self) -> None:
        run, task = valid_run_and_task()
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
        )
        self.assertEqual(errors, [])

    def test_r0_rejects_activation_even_with_human_authority(self) -> None:
        run, task = valid_run_and_task()
        run["execution"]["state"] = "ACTIVATED"
        run["execution"]["activated_by"] = "human:owner"
        run["execution"]["activated_at"] = "2026-07-20T00:00:00Z"
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
        self.assertTrue(any("R0 activation is locked" in item for item in errors))

    def test_planned_run_cannot_carry_lifecycle_or_result_state(self) -> None:
        run, task = valid_run_and_task()
        run["execution"].update(
            {
                "activated_by": "human:owner",
                "activated_at": "2026-07-20T00:00:00Z",
                "started_at": "2026-07-20T00:01:00Z",
                "finished_at": "2026-07-20T00:02:00Z",
                "final_commit": "f" * 40,
                "attempts_used": 1,
                "cost_units_used": 1,
                "residual_tasks": ["BGOW-001"],
                "failure_class": "FORGED",
                "failure_details": "must not be accepted",
            }
        )
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
        self.assertTrue(any("PLANNED must not contain lifecycle/result/budget state" in item for item in errors))

    def test_every_post_planned_run_state_is_locked_in_r0(self) -> None:
        forbidden = validator.RUN_STATES - validator.R0_ALLOWED_RUN_STATES
        self.assertEqual(
            forbidden,
            {
                "VALIDATED",
                "ACTIVATED",
                "RUNNING",
                "FINAL_VERIFYING",
                "COMPLETE",
                "BLOCKED",
                "ABORTED",
            },
        )
        for state in sorted(forbidden):
            with self.subTest(state=state):
                run, task = valid_run_and_task()
                run["execution"]["state"] = state
                errors: list[str] = []
                validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
                self.assertTrue(any("R0 activation is locked" in item for item in errors))

    def test_complete_rejects_residual_and_non_done_task(self) -> None:
        run, task = valid_run_and_task()
        run["execution"].update(
            {
                "state": "COMPLETE",
                "activated_by": "human:owner",
                "activated_at": "2026-07-20T00:00:00Z",
                "started_at": "2026-07-20T00:01:00Z",
                "finished_at": "2026-07-20T00:02:00Z",
                "final_commit": "f" * 40,
                "residual_tasks": ["BGOW-001"],
            }
        )
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
        self.assertTrue(any("non-DONE tasks" in item for item in errors))
        self.assertTrue(any("residual_tasks" in item for item in errors))

    def test_empty_manifest_is_rejected(self) -> None:
        run, _ = valid_run_and_task()
        run["manifest"]["task_ids"] = []
        run["manifest"]["task_contract_digests"] = {}
        refresh_run_digest(run)
        errors: list[str] = []
        validator.validate_run(self.path, run, {}, valid_snapshots(), errors)
        self.assertTrue(any("non-empty unique list" in item for item in errors))

    def test_run_and_task_frozen_refs_must_match(self) -> None:
        run, task = valid_run_and_task()
        task["immutable"]["spec_snapshot_digest"] = "sha256:" + "f" * 64
        refresh_task_digest(task)
        run["manifest"]["task_contract_digests"]["BGOW-001"] = task["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), errors)
        self.assertTrue(any("spec_snapshot_digest differs from run" in item for item in errors))

    def test_overlapping_scopes_must_be_dependency_ordered(self) -> None:
        run, first = valid_run_and_task()
        second = copy.deepcopy(first)
        second["immutable"].update(
            {
                "id": "BGOW-002",
                "owned_paths": ["automation/tests/fixtures/unit/**"],
            }
        )
        refresh_task_digest(second)
        run["manifest"]["task_ids"].append("BGOW-002")
        run["manifest"]["task_contract_digests"]["BGOW-002"] = second["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        first["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        second["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": first, "BGOW-002": second},
            valid_snapshots(),
            errors,
        )
        self.assertTrue(any("are not dependency-ordered" in item for item in errors))


class EnvironmentValidationTests(unittest.TestCase):
    def test_status_labels_cannot_unlock_r0(self) -> None:
        values = {
            "qualification.json": {
                "schema_version": 1,
                "status": "QUALIFIED",
                "level": "P3",
                "environment_ref": "sha256:" + "a" * 64,
                "qualified_at": "2026-07-20T00:00:00Z",
                "evidence": ["fake"],
                "reason": "manual edit",
            },
            "runtime-selection.json": {
                "schema_version": 1,
                "status": "SELECTED",
                "provider": "codex",
                "client_version": "0.0.0",
                "model_policy_ref": "fake",
                "invocation_policy_ref": "fake",
                "reason": "manual edit",
            },
            "activation-lock.json": {
                "schema_version": 1,
                "status": "LOCKED",
                "unlock_implementation": "NOT_IMPLEMENTED",
                "reason": "test",
            },
        }

        def fake_load(path: Path, errors: list[str]) -> dict:
            return copy.deepcopy(values[path.name])

        errors: list[str] = []
        with mock.patch.object(validator, "load_json", side_effect=fake_load):
            validator.validate_environment_state(errors)
        self.assertTrue(any("only permits UNQUALIFIED" in item for item in errors))
        self.assertTrue(any("only permits UNSELECTED" in item for item in errors))


if __name__ == "__main__":
    unittest.main()
