#!/usr/bin/env python3
"""Focused tests for safety-critical bootstrap validator invariants."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import validate_automation as validator  # noqa: E402


BODY = "# BGOW-001 — validator fixture\n\nBounded test-only task.\n"


def environment_digest(filename: str) -> str:
    value = validator.strict_json_loads(
        (ROOT / "automation/environment" / filename).read_text(encoding="utf-8")
    )
    assert isinstance(value, dict)
    return validator.canonical_digest(value)


def refresh_task_digest(task: dict, body: str = BODY) -> None:
    immutable = task["immutable"]
    material = {
        "immutable": {
            key: value
            for key, value in immutable.items()
            if key not in {"task_contract_digest", "manifest_digest"}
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
    snapshot = valid_scope_snapshot()
    return {snapshot["snapshot_digest"]: snapshot}


def valid_scope_snapshot() -> dict:
    snapshot = {
        "schema_version": 2,
        "kind": "spec-snapshot",
        "snapshot_digest": "",
        "catalogs": {
            "work_packages": ["WP-00"],
            "requirements": ["GOV-001"],
            "acceptance_criteria": [
                {
                    "id": "ACC-001",
                    "scenario": "synthetic acceptance",
                    "expected_result": "the synthetic control passes",
                }
            ],
            "contracts": [{"id": "CTR-001", "status": "READY"}],
            "questions": [{"id": "Q-01", "status": "OPEN", "decision_id": None}],
            "decisions": [],
            "release_profiles": [
                {
                    "id": "CAP-001",
                    "release_profile": "PILOT",
                    "target_profile": "CORE",
                    "pilot_state": "ENABLED",
                    "question_ids": [],
                    "decision_ids": [],
                    "contract_ids": [],
                    "disabled_acceptance_ids": [],
                    "gate_text": "Synthetic enabled capability",
                }
            ],
            "capabilities": [
                {
                    "id": "CAP-001",
                    "profile": "CORE",
                    "owner_component_id": "PKG-TESTKIT",
                    "collaborator_component_ids": [],
                    "requirement_ids": ["GOV-001"],
                    "acceptance_ids": ["ACC-001"],
                    "contract_ids": [],
                    "question_ids": [],
                    "decision_ids": [],
                    "blocker_reasons": [],
                }
            ],
            "components": [
                {
                    "id": "PKG-TESTKIT",
                    "kind": "package",
                    "target_path": "packages/testkit/",
                    "work_package": "WP-00",
                    "status": "DRAFT",
                    "dossier_path": "docs/components/pkg-testkit.md",
                }
            ],
            "controls": [
                {
                    "id": "GOV-001-C01",
                    "parent_requirement_ids": ["GOV-001"],
                    "component_ids": ["PKG-TESTKIT"],
                    "acceptance_ids": ["ACC-001"],
                    "test_ids": ["ACC-001"],
                    "status": "PLANNED",
                    "row_digests": ["sha256:" + "1" * 64],
                }
            ],
            "whole_release_gates": ["DOD-001"],
        },
        "baseline_artifacts": [
            {"path": "baseline/versions.lock", "digest": "sha256:" + "f" * 64}
        ],
        "quality_gates": {
            "definition_of_ready": {
                "digest": "sha256:" + "d" * 64,
                "ids": [
                    "DOR-001",
                    "DOR-005",
                    "DOR-009",
                    "DOR-010",
                    "DOR-011",
                    "DOR-012",
                ],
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


def valid_release_scope(snapshot: dict | None = None) -> dict:
    snapshot = snapshot or valid_scope_snapshot()
    material = {
        "schema_version": 1,
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "release_profile_id": "PILOT",
        "capability_dispositions": [
            {"capability_id": "CAP-001", "disposition": "IMPLEMENT"}
        ],
        "obligations": [
            {
                "id": "IMPLEMENT_CONTROL:CAP-001:GOV-001-C01",
                "kind": "IMPLEMENT_CONTROL",
                "capability_id": "CAP-001",
                "control_id": "GOV-001-C01",
                "acceptance_id": None,
                "gate_id": None,
                "component_id": "PKG-TESTKIT",
                "work_package": "WP-00",
                "requirement_ids": ["GOV-001"],
                "contract_ids": [],
                "decision_ids": [],
                "baseline_inputs": ["baseline/versions.lock"],
            },
            {
                "id": "VERIFY_ACCEPTANCE:CAP-001:ACC-001",
                "kind": "VERIFY_ACCEPTANCE",
                "capability_id": "CAP-001",
                "control_id": None,
                "acceptance_id": "ACC-001",
                "gate_id": None,
                "component_id": "PKG-TESTKIT",
                "work_package": "WP-00",
                "requirement_ids": ["GOV-001"],
                "contract_ids": [],
                "decision_ids": [],
                "baseline_inputs": [],
            },
            {
                "id": "WHOLE_RELEASE_GATE:DOD-001",
                "kind": "WHOLE_RELEASE_GATE",
                "capability_id": None,
                "control_id": None,
                "acceptance_id": None,
                "gate_id": "DOD-001",
                "component_id": None,
                "work_package": None,
                "requirement_ids": [],
                "contract_ids": [],
                "decision_ids": [],
                "baseline_inputs": [],
            },
        ],
    }
    return {
        "schema_version": 1,
        "kind": "release-scope",
        "status": "READY",
        "release_scope_digest": validator.canonical_digest(material),
        **material,
        "blockers": [],
    }


def valid_scopes() -> dict[str, dict]:
    scope = valid_release_scope()
    return {scope["release_scope_digest"]: scope}


def valid_task() -> dict:
    snapshot = valid_scope_snapshot()
    scope = valid_release_scope(snapshot)
    immutable = {
        "id": "BGOW-001",
        "run_id": "BGOW-RUN-001",
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "sha256:" + "0" * 64,
        "task_contract_digest": "",
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "scope_kind": "RELEASE",
        "scope_digest": scope["release_scope_digest"],
        "work_package": "WP-00",
        "obligation_ids": [
            "IMPLEMENT_CONTROL:CAP-001:GOV-001-C01",
            "VERIFY_ACCEPTANCE:CAP-001:ACC-001",
            "WHOLE_RELEASE_GATE:DOD-001",
        ],
        "component_id": "PKG-TESTKIT",
        "referenced_ids": [],
        "requirement_ids": ["GOV-001"],
        "acceptance_ids": ["ACC-001"],
        "contract_ids": [],
        "control_ids": ["GOV-001-C01"],
        "whole_release_gate_ids": ["DOD-001"],
        "enforced_disabled_capability_ids": [],
        "applicable_dor_ids": ["DOR-001", "DOR-009", "DOR-011", "DOR-012"],
        "applicable_dod_ids": ["DOD-001"],
        "depends_on": [],
        "inputs": ["baseline/versions.lock"],
        "outputs": [],
        "blocking_decisions": [],
        "owned_paths": ["packages/testkit/fixtures/**"],
        "forbidden_paths": ["backlog/**"],
        "verification_commands": ["automation/bin/swarm test"],
        "evidence_outputs": [],
        "risk_class": "L0",
        "reviewer_role": "reviewer",
        "max_attempts": 2,
        "model_ref": "test-policy-v1",
    }
    task = {
        "schema_version": 4,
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
            "readiness_record_digest": "sha256:" + "c" * 64,
            "evidence": [],
            "failure_class": None,
            "failure_details": None,
        },
    }
    refresh_task_digest(task)
    return task


def valid_run_and_task() -> tuple[dict, dict]:
    task = valid_task()
    scope = valid_release_scope()
    release_coverage_task = copy.deepcopy(task)
    release_coverage_task["immutable"]["release_scope_digest"] = scope["release_scope_digest"]
    coverage = validator.scope_coverage.validate_scope_coverage(
        scope,
        {"BGOW-001": release_coverage_task},
        expected_run_id="BGOW-RUN-001",
    )
    if coverage["status"] != "READY":
        raise AssertionError(coverage)
    manifest = {
        "run_id": "BGOW-RUN-001",
        "generation": 1,
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "",
        "scope_kind": "RELEASE",
        "release_profile_id": "PILOT",
        "spec_snapshot_digest": task["immutable"]["spec_snapshot_digest"],
        "scope_digest": scope["release_scope_digest"],
        "coverage_digest": coverage["coverage_digest"],
        "environment_qualification_digest": environment_digest("qualification.json"),
        "runtime_selection_digest": environment_digest("runtime-selection.json"),
        "task_contract_digests": {
            "BGOW-001": task["immutable"]["task_contract_digest"]
        },
        "readiness_record_digests": {
            "BGOW-001": task["execution"]["readiness_record_digest"]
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
        "schema_version": 4,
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


def valid_bootstrap_snapshot() -> dict:
    snapshot = valid_scope_snapshot()
    snapshot["sources"] = {
        "ACC-001": {
            "ref": "spec_ref",
            "path": "docs/acceptance.md",
            "anchor": "acc-001",
        },
        "GOV-001": {
            "ref": "spec_ref",
            "path": "docs/requirements.md",
            "anchor": "gov-001",
        },
        "GOV-001-C01": {
            "ref": "spec_ref",
            "path": "docs/controls.md",
            "anchor": "gov-001-c01",
        },
        "Q-01": {
            "ref": "spec_ref",
            "path": "docs/decisions.md",
            "anchor": "q-01",
        },
        "PKG-TESTKIT": {
            "ref": "spec_ref",
            "path": "docs/components/pkg-testkit.md",
            "anchor": "pkg-testkit",
        },
        "WP-00": {
            "ref": "spec_ref",
            "path": "docs/work-packages.md",
            "anchor": "wp-00",
        },
    }
    snapshot["snapshot_digest"] = validator.canonical_digest(
        {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    )
    return snapshot


def valid_bootstrap_scope(snapshot: dict | None = None) -> dict:
    snapshot = snapshot or valid_bootstrap_snapshot()
    return {
        "schema_version": 1,
        "kind": "bootstrap-scope",
        "status": "READY",
        "scope_class": "PREPARATION_ONLY",
        "authorizes_release": False,
        "bootstrap_scope_digest": "sha256:" + "7" * 64,
        "bootstrap_plan_digest": "sha256:" + "6" * 64,
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "allowed_work_packages": ["WP-00", "WP-10"],
        "obligations": [
            {
                "id": "BOOT-001",
                "kind": "PREPARE_COMPONENT",
                "component_id": "PKG-TESTKIT",
                "work_package_id": "WP-00",
                "objective": "Prepare the deterministic test-kit skeleton.",
                "ownership_roots": ["packages/testkit/bootstrap"],
                "referenced_ids": ["ACC-001", "GOV-001", "GOV-001-C01", "PKG-TESTKIT", "WP-00"],
                "depends_on": [],
                "acceptance_checks": [
                    {"id": "CHECK-001", "command": "make verify-bootstrap"}
                ],
            }
        ],
        "blockers": [],
    }


def valid_bootstrap_task() -> tuple[dict, dict, dict]:
    snapshot = valid_bootstrap_snapshot()
    scope = valid_bootstrap_scope(snapshot)
    immutable = {
        "id": "BGOW-001",
        "run_id": "BGOW-RUN-001",
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "sha256:" + "0" * 64,
        "task_contract_digest": "",
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "scope_kind": "BOOTSTRAP",
        "scope_digest": scope["bootstrap_scope_digest"],
        "work_package": "WP-00",
        "obligation_ids": ["BOOT-001"],
        "component_id": "PKG-TESTKIT",
        "referenced_ids": ["ACC-001", "GOV-001", "GOV-001-C01", "PKG-TESTKIT", "WP-00"],
        "requirement_ids": ["GOV-001"],
        "acceptance_ids": ["ACC-001"],
        "contract_ids": [],
        "control_ids": ["GOV-001-C01"],
        "whole_release_gate_ids": [],
        "enforced_disabled_capability_ids": [],
        "applicable_dor_ids": ["DOR-001", "DOR-011", "DOR-012"],
        "applicable_dod_ids": ["DOD-001"],
        "depends_on": [],
        "inputs": [],
        "outputs": [],
        "blocking_decisions": [],
        "owned_paths": ["packages/testkit/bootstrap/**"],
        "forbidden_paths": ["backlog/**"],
        "verification_commands": ["make verify-bootstrap"],
        "evidence_outputs": [],
        "risk_class": "L0",
        "reviewer_role": "reviewer",
        "max_attempts": 2,
        "model_ref": "test-policy-v1",
    }
    task = {
        "schema_version": 4,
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
            "readiness_record_digest": "sha256:" + "c" * 64,
            "evidence": [],
            "failure_class": None,
            "failure_details": None,
        },
    }
    refresh_task_digest(task)
    return task, snapshot, scope


def valid_bootstrap_run_and_task() -> tuple[dict, dict, dict, dict]:
    task, snapshot, scope = valid_bootstrap_task()
    coverage = validator.bootstrap_coverage.validate_bootstrap_coverage(
        scope,
        {"BGOW-001": task},
        expected_run_id="BGOW-RUN-001",
    )
    if coverage["status"] != "READY":
        raise AssertionError(coverage)
    manifest = {
        "run_id": "BGOW-RUN-001",
        "generation": 1,
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "",
        "scope_kind": "BOOTSTRAP",
        "release_profile_id": None,
        "spec_snapshot_digest": snapshot["snapshot_digest"],
        "scope_digest": scope["bootstrap_scope_digest"],
        "coverage_digest": coverage["coverage_digest"],
        "environment_qualification_digest": environment_digest("qualification.json"),
        "runtime_selection_digest": environment_digest("runtime-selection.json"),
        "task_contract_digests": {
            "BGOW-001": task["immutable"]["task_contract_digest"]
        },
        "readiness_record_digests": {
            "BGOW-001": task["execution"]["readiness_record_digest"]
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
        "schema_version": 4,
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
    return run, task, snapshot, scope


class StrictInputTests(unittest.TestCase):
    def test_duplicate_json_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"value": 1, "value": 2}\n', encoding="utf-8")
            errors: list[str] = []
            self.assertIsNone(validator.load_json(path, errors))
            self.assertTrue(any("duplicate object key" in item for item in errors))

    def test_non_finite_json_numbers_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            for token in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(token=token):
                    path = Path(directory) / f"{token.removeprefix('-')}.json"
                    path.write_text(f'{{"value": {token}}}\n', encoding="utf-8")
                    errors: list[str] = []
                    self.assertIsNone(validator.load_json(path, errors))
                    self.assertTrue(any("non-finite number" in item for item in errors))

    def test_symlinked_canonical_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            target = Path(directory) / "target.json"
            target.write_text("{}\n", encoding="utf-8")
            link = Path(directory) / "link.json"
            link.symlink_to(target)
            errors: list[str] = []
            self.assertIsNone(validator.load_json(link, errors))
            self.assertTrue(any("must be a regular file" in item for item in errors))

    def test_canonical_file_beneath_symlinked_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            real = Path(directory) / "real"
            real.mkdir()
            (real / "state.json").write_text("{}\n", encoding="utf-8")
            link = Path(directory) / "linked"
            link.symlink_to(real, target_is_directory=True)
            errors: list[str] = []
            self.assertIsNone(validator.load_json(link / "state.json", errors))
            self.assertTrue(any("parent must not be a symlink" in item for item in errors))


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


class ReleaseScopeValidationTests(unittest.TestCase):
    def test_valid_ready_scope_is_content_addressed_and_snapshot_bound(self) -> None:
        scope = valid_release_scope()
        path = ROOT / "backlog/scopes" / (
            scope["release_scope_digest"].removeprefix("sha256:") + ".json"
        )
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_release_scope(path, scope, valid_snapshots(), errors)
        )
        self.assertEqual(errors, [])

    def test_non_ready_scope_is_never_consumed(self) -> None:
        scope = valid_release_scope()
        scope["status"] = "BLOCKED"
        scope["blockers"] = [{"code": "TEST", "scope": "test", "detail": "blocked"}]
        path = ROOT / "backlog/scopes" / (
            scope["release_scope_digest"].removeprefix("sha256:") + ".json"
        )
        errors: list[str] = []
        self.assertIsNone(
            validator.validate_release_scope(path, scope, valid_snapshots(), errors)
        )
        self.assertTrue(any("only blocker-free READY" in item for item in errors))

    def test_scope_content_and_filename_must_match_digest(self) -> None:
        scope = valid_release_scope()
        scope["obligations"][0]["baseline_inputs"] = []
        errors: list[str] = []
        validator.validate_release_scope(
            ROOT / "backlog/scopes/not-the-digest.json",
            scope,
            valid_snapshots(),
            errors,
        )
        self.assertTrue(any("does not match canonical scope content" in item for item in errors))

        scope = valid_release_scope()
        errors = []
        validator.validate_release_scope(
            ROOT / "backlog/scopes/not-the-digest.json",
            scope,
            valid_snapshots(),
            errors,
        )
        self.assertTrue(any("filename must equal its digest" in item for item in errors))

    def test_scope_profile_must_exist_in_bound_snapshot(self) -> None:
        scope = valid_release_scope()
        scope["release_profile_id"] = "GENERAL"
        material = {
            key: scope[key]
            for key in (
                "schema_version", "spec_snapshot_digest", "release_profile_id",
                "capability_dispositions", "obligations",
            )
        }
        scope["release_scope_digest"] = validator.canonical_digest(material)
        path = ROOT / "backlog/scopes" / (
            scope["release_scope_digest"].removeprefix("sha256:") + ".json"
        )
        errors: list[str] = []
        validator.validate_release_scope(path, scope, valid_snapshots(), errors)
        self.assertTrue(any("does not exist in the snapshot" in item for item in errors))


class TaskValidationTests(unittest.TestCase):
    path = ROOT / "backlog/tasks/BGOW-001.md"

    def test_valid_planned_task(self) -> None:
        errors: list[str] = []
        self.assertIsNotNone(validator.validate_task(self.path, valid_task(), BODY, valid_snapshots(), valid_scopes(), errors))
        self.assertEqual(errors, [])

    def test_valid_planned_bootstrap_task(self) -> None:
        task, snapshot, scope = valid_bootstrap_task()
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_task(
                self.path,
                task,
                BODY,
                {snapshot["snapshot_digest"]: snapshot},
                {scope["bootstrap_scope_digest"]: scope},
                errors,
            )
        )
        self.assertEqual(errors, [])

    def test_unlisted_baseline_input_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["inputs"] = ["baseline/not-controlled.md"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("unknown snapshot baseline artifact" in item for item in errors))

    def test_body_drift_invalidates_contract_digest(self) -> None:
        errors: list[str] = []
        validator.validate_task(self.path, valid_task(), BODY + "Changed.\n", valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("task_contract_digest" in item for item in errors))

    def test_campaign_branch_is_bound_by_contract_digest(self) -> None:
        task = valid_task()
        task["immutable"]["campaign_branch"] = "campaign/BGOW-RUN-002"
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("task_contract_digest" in item for item in errors))

    def test_invalid_git_campaign_branches_are_rejected(self) -> None:
        for branch in (
            "campaign/",
            "campaign/foo..bar",
            "campaign/foo.lock",
            "campaign/foo bar",
            "campaign/foo//bar",
        ):
            with self.subTest(branch=branch):
                task = valid_task()
                task["immutable"]["campaign_branch"] = branch
                refresh_task_digest(task)
                errors: list[str] = []
                validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
                self.assertTrue(any("valid Git branch" in item for item in errors))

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
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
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
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("BLOCKED must not contain attempt/result state" in item for item in errors))

    def test_unsafe_owned_path_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = ["../outside/**"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("unsafe owned_paths" in item for item in errors))

    def test_only_canonical_exact_or_subtree_scopes_are_accepted(self) -> None:
        for scope in (
            ".",
            "./backlog/**",
            "automation//tests/**",
            "automation/tests/*/unit",
            "automation/tests/*.py",
            "automation/tests/",
        ):
            with self.subTest(scope=scope):
                task = valid_task()
                task["immutable"]["owned_paths"] = [scope]
                refresh_task_digest(task)
                errors: list[str] = []
                validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
                self.assertTrue(any("expected exact/path or exact/path/**" in item for item in errors))

    def test_exact_path_scope_is_accepted(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = ["packages/testkit/fixtures/result.json"]
        refresh_task_digest(task)
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        )
        self.assertEqual(errors, [])

    def test_malformed_array_and_state_types_fail_without_crashing(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = None
        task["execution"]["state"] = {"forged": True}
        refresh_task_digest(task)
        errors: list[str] = []
        self.assertIsNone(
            validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        )
        self.assertTrue(any("owned_paths must be a unique string list" in item for item in errors))
        self.assertTrue(any("invalid task state" in item for item in errors))

    def test_protected_automation_policy_scope_is_rejected(self) -> None:
        for protected in (
            "automation/environment/activation-lock.json",
            "automation/validators/**",
            "baseline/**",
            "docs/**",
        ):
            with self.subTest(protected=protected):
                task = valid_task()
                task["immutable"]["owned_paths"] = [protected]
                refresh_task_digest(task)
                errors: list[str] = []
                validator.validate_task(
                    self.path,
                    task,
                    BODY,
                    valid_snapshots(),
                    valid_scopes(),
                    errors,
                )
                self.assertTrue(any("protected scope" in item for item in errors), errors)

    def test_owned_paths_must_stay_within_component_target(self) -> None:
        task = valid_task()
        task["immutable"]["owned_paths"] = ["services/status-service/**"]
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path,
            task,
            BODY,
            valid_snapshots(),
            valid_scopes(),
            errors,
        )

        self.assertTrue(any("outside component PKG-TESTKIT target_path" in item for item in errors), errors)

    def test_task_requires_a_component_owner(self) -> None:
        task = valid_task()
        task["immutable"]["component_id"] = None
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path,
            task,
            BODY,
            valid_snapshots(),
            valid_scopes(),
            errors,
        )

        self.assertTrue(any("component_id must be a canonical component id" in item for item in errors), errors)

    def test_unknown_controlled_reference_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["requirement_ids"] = ["GOV-999"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("unknown snapshot id GOV-999" in item for item in errors))

    def test_missing_snapshot_is_rejected(self) -> None:
        errors: list[str] = []
        validator.validate_task(self.path, valid_task(), BODY, {}, valid_scopes(), errors)
        self.assertTrue(any("unknown spec snapshot" in item for item in errors))

    def test_unknown_scope_obligation_is_rejected(self) -> None:
        task = valid_task()
        task["immutable"]["obligation_ids"] = ["WHOLE_RELEASE_GATE:DOD-999"]
        task["immutable"]["control_ids"] = []
        task["immutable"]["whole_release_gate_ids"] = []
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )
        self.assertTrue(any("unknown scope obligation" in item for item in errors))

    def test_task_scope_and_snapshot_binding_must_match(self) -> None:
        task = valid_task()
        second_snapshot = valid_scope_snapshot()
        second_snapshot["baseline_artifacts"][0]["digest"] = "sha256:" + "8" * 64
        second_snapshot["snapshot_digest"] = validator.canonical_digest(
            {
                key: value
                for key, value in second_snapshot.items()
                if key != "snapshot_digest"
            }
        )
        task["immutable"]["spec_snapshot_digest"] = second_snapshot["snapshot_digest"]
        refresh_task_digest(task)
        snapshots = valid_snapshots()
        snapshots[second_snapshot["snapshot_digest"]] = second_snapshot
        errors: list[str] = []
        validator.validate_task(
            self.path, task, BODY, snapshots, valid_scopes(), errors
        )
        self.assertTrue(any("scope and task snapshot digests differ" in item for item in errors))

    def test_applicable_gate_catalogs_are_bounded_and_safe(self) -> None:
        task = valid_task()
        task["immutable"]["applicable_dor_ids"] = []
        task["immutable"]["applicable_dod_ids"] = ["DOD-999"]
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )
        self.assertTrue(any("applicable_dor_ids must be a non-empty subset" in item for item in errors))
        self.assertTrue(any("mandatory safety gates" in item for item in errors))
        self.assertTrue(any("applicable_dod_ids must exactly equal" in item for item in errors))

    def test_applicable_dor_subset_with_safety_gates_is_valid(self) -> None:
        task = valid_task()
        task["immutable"]["applicable_dor_ids"] = [
            "DOR-001",
            "DOR-009",
            "DOR-011",
            "DOR-012",
        ]
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )

        self.assertFalse(any("applicable_dor_ids" in item for item in errors), errors)

    def test_whole_release_gate_task_may_omit_requirement_and_acceptance_ids(self) -> None:
        task = valid_task()
        task["immutable"].update(
            {
                "obligation_ids": ["WHOLE_RELEASE_GATE:DOD-001"],
                "requirement_ids": [],
                "acceptance_ids": [],
                "control_ids": [],
                "whole_release_gate_ids": ["DOD-001"],
            }
        )
        refresh_task_digest(task)
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_task(
                self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
            )
        )
        self.assertEqual(errors, [])

    def test_structural_validation_defers_decision_resolution_to_readiness(self) -> None:
        task = valid_task()
        task["immutable"]["blocking_decisions"] = ["Q-01"]
        task["immutable"]["applicable_dor_ids"].append("DOR-010")
        task["immutable"]["applicable_dor_ids"].sort()
        task["execution"]["state"] = "READY"
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("R0 activation is locked" in item for item in errors))
        self.assertFalse(any("must not contain blocking_decisions" in item for item in errors))

    def test_bootstrap_wp00_may_carry_snapshot_bound_synthetic_decision(self) -> None:
        task, snapshot, scope = valid_bootstrap_task()
        scope["obligations"][0]["referenced_ids"].append("Q-01")
        scope["obligations"][0]["referenced_ids"].sort()
        task["immutable"]["referenced_ids"].append("Q-01")
        task["immutable"]["referenced_ids"].sort()
        task["immutable"]["blocking_decisions"] = ["Q-01"]
        task["immutable"]["applicable_dor_ids"].append("DOR-010")
        task["immutable"]["applicable_dor_ids"].sort()
        refresh_task_digest(task)
        errors: list[str] = []

        self.assertIsNotNone(
            validator.validate_task(
                self.path,
                task,
                BODY,
                {snapshot["snapshot_digest"]: snapshot},
                {scope["bootstrap_scope_digest"]: scope},
                errors,
            )
        )
        self.assertEqual(errors, [])

    def test_dependencies_require_dor_005_applicability(self) -> None:
        task = valid_task()
        task["immutable"]["depends_on"] = ["BGOW-002"]
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )

        self.assertTrue(any("DOR-005" in item for item in errors), errors)

    def test_baseline_inputs_require_dor_009_applicability(self) -> None:
        task = valid_task()
        task["immutable"]["applicable_dor_ids"].remove("DOR-009")
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )

        self.assertTrue(any("DOR-009" in item for item in errors), errors)

    def test_blocking_decisions_require_dor_010_applicability(self) -> None:
        task = valid_task()
        task["immutable"]["blocking_decisions"] = ["Q-01"]
        refresh_task_digest(task)
        errors: list[str] = []

        validator.validate_task(
            self.path, task, BODY, valid_snapshots(), valid_scopes(), errors
        )

        self.assertTrue(any("DOR-010" in item for item in errors), errors)

    def test_obligation_semantics_make_requirements_and_acceptance_mandatory(self) -> None:
        task = valid_task()
        task["immutable"]["requirement_ids"] = []
        task["immutable"]["acceptance_ids"] = []
        refresh_task_digest(task)
        errors: list[str] = []
        validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("IMPLEMENT_CONTROL obligations require" in item for item in errors))
        self.assertTrue(any("acceptance obligations require" in item for item in errors))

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
                validator.validate_task(self.path, task, BODY, valid_snapshots(), valid_scopes(), errors)
                self.assertTrue(any("R0 activation is locked" in item for item in errors))


class DurableRecordUniquenessTests(unittest.TestCase):
    def test_duplicate_evidence_id_and_attempt_records_fail_closed(self) -> None:
        templates = ROOT / "automation/templates"
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            backlog = Path(directory) / "backlog"
            records = backlog / "records"
            records.mkdir(parents=True)
            for kind in ("evidence", "result", "review", "task-done-gate"):
                content = (templates / f"{kind}.example.json").read_text(encoding="utf-8")
                (records / f"first-{kind}.json").write_text(content, encoding="utf-8")
                (records / f"second-{kind}.json").write_text(content, encoding="utf-8")
            errors: list[str] = []

            with mock.patch.object(validator, "BACKLOG", backlog):
                validator.validate_records(errors)

            self.assertTrue(any("duplicate evidence record_id" in item for item in errors), errors)
            self.assertTrue(any("duplicate result binding tuple" in item for item in errors), errors)
            self.assertTrue(any("duplicate review binding tuple" in item for item in errors), errors)
            self.assertTrue(any("duplicate task DoD gate binding tuple" in item for item in errors), errors)
class RunValidationTests(unittest.TestCase):
    path = ROOT / "backlog/runs/BGOW-RUN-001.md"

    def test_valid_planned_run(self) -> None:
        run, task = valid_run_and_task()
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
        )
        self.assertEqual(errors, [])

    def test_valid_planned_bootstrap_run(self) -> None:
        run, task, snapshot, scope = valid_bootstrap_run_and_task()
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_run(
                self.path,
                run,
                {"BGOW-001": task},
                {snapshot["snapshot_digest"]: snapshot},
                {scope["bootstrap_scope_digest"]: scope},
                errors,
            )
        )
        self.assertEqual(errors, [])

    def test_planned_run_replays_exact_manifest_pinned_readiness_record(self) -> None:
        from automation.tests import test_readiness as readiness_fixture

        snapshot, scope, task, record = readiness_fixture.bootstrap_fixture()
        task["immutable"].update(
            {
                "campaign_branch": "campaign/BGOW-RUN-001",
                "manifest_digest": "",
                "component_id": "PKG-TESTKIT",
                "whole_release_gate_ids": [],
                "enforced_disabled_capability_ids": [],
            }
        )
        coverage = validator.bootstrap_coverage.validate_bootstrap_coverage(
            scope,
            {"BGOW-001": task},
            expected_run_id="BGOW-RUN-001",
        )
        self.assertEqual(coverage["status"], "READY", coverage)
        manifest = {
            "run_id": "BGOW-RUN-001",
            "generation": 1,
            "campaign_branch": "campaign/BGOW-RUN-001",
            "manifest_digest": "",
            "scope_kind": "BOOTSTRAP",
            "release_profile_id": None,
            "spec_snapshot_digest": snapshot["snapshot_digest"],
            "scope_digest": scope["bootstrap_scope_digest"],
            "coverage_digest": coverage["coverage_digest"],
            "environment_qualification_digest": environment_digest("qualification.json"),
            "runtime_selection_digest": environment_digest("runtime-selection.json"),
            "task_contract_digests": {
                "BGOW-001": task["immutable"]["task_contract_digest"]
            },
            "readiness_record_digests": {
                "BGOW-001": record["readiness_record_digest"]
            },
            "task_ids": ["BGOW-001"],
            "required_qualification": "P0",
            "max_parallelism": 1,
            "max_attempts_total": 3,
            "max_wall_time_minutes": 60,
            "max_cost_units": 1,
        }
        manifest["manifest_digest"] = validator.canonical_digest(
            {key: value for key, value in manifest.items() if key != "manifest_digest"}
        )
        task["immutable"]["manifest_digest"] = manifest["manifest_digest"]
        run = {
            "schema_version": 4,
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
        errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_run(
                self.path,
                run,
                {"BGOW-001": task},
                {snapshot["snapshot_digest"]: snapshot},
                {scope["bootstrap_scope_digest"]: scope},
                errors,
                readiness_records={record["readiness_record_digest"]: record},
            )
        )
        self.assertEqual(errors, [])

    def test_bootstrap_derived_binding_drift_blocks_run(self) -> None:
        run, task, snapshot, scope = valid_bootstrap_run_and_task()
        task["immutable"]["referenced_ids"].append("ACC-999")
        refresh_task_digest(task)
        run["manifest"]["task_contract_digests"]["BGOW-001"] = task["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            {snapshot["snapshot_digest"]: snapshot},
            {scope["bootstrap_scope_digest"]: scope},
            errors,
        )
        self.assertTrue(any("TASK_REFERENCED_IDS_MISMATCH" in item for item in errors), errors)

    def test_readiness_digest_map_must_match_task_execution(self) -> None:
        run, task = valid_run_and_task()
        run["manifest"]["readiness_record_digests"]["BGOW-001"] = "sha256:" + "9" * 64
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )
        self.assertTrue(any("readiness record digest mismatch" in item for item in errors), errors)

    def test_readiness_record_cannot_be_reused_for_multiple_tasks(self) -> None:
        run, task = valid_run_and_task()
        run["manifest"]["task_ids"].append("BGOW-002")
        run["manifest"]["task_contract_digests"]["BGOW-002"] = task["immutable"]["task_contract_digest"]
        run["manifest"]["readiness_record_digests"]["BGOW-002"] = task["execution"]["readiness_record_digest"]
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )
        self.assertTrue(any("readiness_record_digests must be unique" in item for item in errors), errors)

    def test_environment_and_runtime_digests_bind_canonical_state(self) -> None:
        for key in (
            "environment_qualification_digest",
            "runtime_selection_digest",
        ):
            with self.subTest(key=key):
                run, task = valid_run_and_task()
                run["manifest"][key] = "sha256:" + "9" * 64
                refresh_run_digest(run)
                task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
                errors: list[str] = []
                validator.validate_run(
                    self.path,
                    run,
                    {"BGOW-001": task},
                    valid_snapshots(),
                    valid_scopes(),
                    errors,
                )
                self.assertTrue(any(f"{key} does not match canonical" in item for item in errors), errors)

    def test_bootstrap_scope_kind_requires_null_release_profile(self) -> None:
        run, task = valid_run_and_task()
        run["manifest"]["scope_kind"] = "BOOTSTRAP"
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []

        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )

        self.assertTrue(any("BOOTSTRAP run requires release_profile_id null" in item for item in errors), errors)

    def test_coverage_digest_is_bound_to_exact_assignments(self) -> None:
        run, task = valid_run_and_task()
        run["manifest"]["coverage_digest"] = "sha256:" + "9" * 64
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )
        self.assertTrue(any("coverage_digest does not match" in item for item in errors))

    def test_run_requires_exact_coverage_of_every_scope_obligation(self) -> None:
        run, task = valid_run_and_task()
        task["immutable"]["obligation_ids"].remove("VERIFY_ACCEPTANCE:CAP-001:ACC-001")
        task["immutable"]["acceptance_ids"] = []
        refresh_task_digest(task)
        run["manifest"]["task_contract_digests"]["BGOW-001"] = task["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": task},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )
        self.assertTrue(any("OBLIGATION_UNCOVERED" in item for item in errors))

    def test_r0_rejects_activation_even_with_human_authority(self) -> None:
        run, task = valid_run_and_task()
        run["execution"]["state"] = "ACTIVATED"
        run["execution"]["activated_by"] = "human:owner"
        run["execution"]["activated_at"] = "2026-07-20T00:00:00Z"
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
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
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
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
                validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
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
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("non-DONE tasks" in item for item in errors))
        self.assertTrue(any("residual_tasks" in item for item in errors))

    def test_empty_manifest_is_rejected(self) -> None:
        run, _ = valid_run_and_task()
        run["manifest"]["task_ids"] = []
        run["manifest"]["task_contract_digests"] = {}
        refresh_run_digest(run)
        errors: list[str] = []
        validator.validate_run(self.path, run, {}, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("non-empty unique list" in item for item in errors))

    def test_run_and_task_frozen_refs_must_match(self) -> None:
        run, task = valid_run_and_task()
        task["immutable"]["spec_snapshot_digest"] = "sha256:" + "f" * 64
        refresh_task_digest(task)
        run["manifest"]["task_contract_digests"]["BGOW-001"] = task["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        task["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors)
        self.assertTrue(any("spec_snapshot_digest differs from run" in item for item in errors))

    def test_dependency_must_be_in_same_run_manifest(self) -> None:
        run, first = valid_run_and_task()
        second = valid_task()
        second["immutable"].update({"id": "BGOW-002", "run_id": "BGOW-RUN-002"})
        refresh_task_digest(second)
        first["immutable"]["depends_on"] = ["BGOW-002"]
        refresh_task_digest(first)
        run["manifest"]["task_contract_digests"]["BGOW-001"] = first["immutable"]["task_contract_digest"]
        refresh_run_digest(run)
        first["immutable"]["manifest_digest"] = run["manifest"]["manifest_digest"]
        errors: list[str] = []
        validator.validate_run(
            self.path,
            run,
            {"BGOW-001": first, "BGOW-002": second},
            valid_snapshots(),
            valid_scopes(),
            errors,
        )
        self.assertTrue(any("dependencies outside run manifest: BGOW-002" in item for item in errors))

    def test_non_finite_budget_fails_without_crashing(self) -> None:
        run, task = valid_run_and_task()
        run["manifest"]["max_cost_units"] = float("nan")
        errors: list[str] = []
        self.assertIsNone(
            validator.validate_run(
                self.path, run, {"BGOW-001": task}, valid_snapshots(), valid_scopes(), errors
            )
        )
        self.assertTrue(any("not canonical JSON" in item for item in errors))
        self.assertTrue(any("finite and non-negative" in item for item in errors))

    def test_overlapping_scopes_must_be_dependency_ordered(self) -> None:
        run, first = valid_run_and_task()
        second = copy.deepcopy(first)
        second["immutable"].update(
            {
                "id": "BGOW-002",
                "owned_paths": ["packages/testkit/fixtures/unit/**"],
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
            valid_scopes(),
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
