#!/usr/bin/env python3
"""Cross-layer closure tests for schema-v4 task/readiness/run contracts."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from automation.tests import test_readiness as readiness_fixture
from automation.tests import test_validation as validation_fixture
from automation.validators import readiness
from automation.validators import validate_automation as validator
from tools import json_schema


ROOT = Path(__file__).resolve().parents[2]
TASK_ID = "BGOW-001"
RUN_ID = "BGOW-RUN-001"
TASK_PATH = ROOT / "backlog/tasks/BGOW-001.md"
RUN_PATH = ROOT / "backlog/runs/BGOW-RUN-001.md"
TASK_BODY = validation_fixture.BODY


class ContractIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas = {
            name: json.loads(
                (ROOT / "automation/schemas" / f"{name}.schema.json").read_text(
                    encoding="utf-8"
                )
            )
            for name in ("task", "run", "readiness-assessment")
        }

    @staticmethod
    def snapshot() -> dict:
        """Return the exact prevalidated consumer snapshot used by both tuples."""

        snapshot = readiness_fixture.snapshot()
        snapshot["catalogs"] = {
            "work_packages": ["WP-00", "WP-10"],
            "requirements": ["GOV-001"],
            "acceptance_criteria": [
                {
                    "id": "ACC-001",
                    "scenario": "A synthetic control is evaluated.",
                    "expected_result": "The synthetic control passes.",
                }
            ],
            "contracts": [],
            "questions": [],
            "decisions": [{"id": "DEC-001"}],
            "release_profiles": [
                {
                    "id": "CAP-001",
                    "release_profile": "PILOT",
                    "target_profile": "CORE",
                    "pilot_state": "ENABLED",
                    "question_ids": [],
                    "decision_ids": ["DEC-001"],
                    "contract_ids": [],
                    "disabled_acceptance_ids": [],
                    "gate_text": "Synthetic enabled capability.",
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
                    "decision_ids": ["DEC-001"],
                    "blocker_reasons": [],
                }
            ],
            "components": [
                {
                    "id": "PKG-TESTKIT",
                    "kind": "package",
                    "target_path": "packages/testkit",
                    "work_package": "WP-00",
                    "status": "DRAFT",
                    "dossier_path": "docs/components/pkg-testkit.md",
                }
            ],
            "integrations": [],
            "risks": [],
            "controls": [
                {
                    "id": "GOV-001-C01",
                    "parent_requirement_ids": ["GOV-001"],
                    "component_ids": ["PKG-TESTKIT"],
                    "acceptance_ids": ["ACC-001"],
                    "test_ids": ["ACC-001"],
                    "status": "PLANNED",
                    "row_digests": [readiness_fixture.DIGEST_1],
                }
            ],
            "traceability": [{"requirement_id": "GOV-001"}],
            "whole_release_gates": ["DOD-001"],
        }
        snapshot["sources"].update(
            {
                "GOV-001-C01": {
                    "ref": "spec_ref",
                    "path": "docs/requirements/governance.md",
                    "anchor": "gov-001-c01",
                    "content_digest": readiness_fixture.DIGEST_1,
                },
                "PKG-TESTKIT": {
                    "ref": "spec_ref",
                    "path": "docs/architecture/components.md",
                    "anchor": "pkg-testkit",
                    "content_digest": readiness_fixture.DIGEST_2,
                },
                "WP-00": {
                    "ref": "spec_ref",
                    "path": "docs/delivery/work-packages.md",
                    "anchor": "wp-00",
                    "content_digest": readiness_fixture.DIGEST_3,
                },
            }
        )
        snapshot["snapshot_digest"] = readiness.canonical_digest(
            {
                key: value
                for key, value in snapshot.items()
                if key != "snapshot_digest"
            }
        )
        return snapshot

    @staticmethod
    def bootstrap_scope(snapshot: dict) -> dict:
        obligation = {
            "id": "BOOT-001",
            "kind": "PREPARE_COMPONENT",
            "component_id": "PKG-TESTKIT",
            "work_package_id": "WP-00",
            "objective": (
                "Prepare deterministic test-kit contracts and synthetic fixtures."
            ),
            "ownership_roots": ["packages/testkit"],
            "referenced_ids": [
                "ACC-001",
                "DEC-001",
                "GOV-001",
                "GOV-001-C01",
                "PKG-TESTKIT",
                "WP-00",
            ],
            "depends_on": [],
            "acceptance_checks": [
                {"id": "CHECK-001", "command": "make verify-testkit"}
            ],
        }
        material = {
            "schema_version": 1,
            "kind": "bootstrap-scope",
            "scope_class": "PREPARATION_ONLY",
            "authorizes_release": False,
            "bootstrap_plan_digest": readiness_fixture.DIGEST_1,
            "spec_snapshot_digest": snapshot["snapshot_digest"],
            "allowed_work_packages": ["WP-00", "WP-10"],
            "obligations": [obligation],
        }
        return {
            **material,
            "status": "READY",
            "bootstrap_scope_digest": readiness.canonical_digest(material),
            "blockers": [],
        }

    @staticmethod
    def release_scope(snapshot: dict) -> dict:
        obligations = [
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
                "decision_ids": ["DEC-001"],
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
                "decision_ids": ["DEC-001"],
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
        ]
        material = {
            "schema_version": 1,
            "spec_snapshot_digest": snapshot["snapshot_digest"],
            "release_profile_id": "PILOT",
            "capability_dispositions": [
                {"capability_id": "CAP-001", "disposition": "IMPLEMENT"}
            ],
            "obligations": obligations,
        }
        return {
            "schema_version": 1,
            "kind": "release-scope",
            "status": "READY",
            "release_scope_digest": readiness.canonical_digest(material),
            "spec_snapshot_digest": snapshot["snapshot_digest"],
            "release_profile_id": "PILOT",
            "capability_dispositions": material["capability_dispositions"],
            "obligations": obligations,
            "blockers": [],
        }

    @staticmethod
    def task(snapshot: dict, scope: dict) -> dict:
        scope_kind = (
            "BOOTSTRAP" if scope["kind"] == "bootstrap-scope" else "RELEASE"
        )
        obligation_ids = [item["id"] for item in scope["obligations"]]
        references = (
            list(scope["obligations"][0]["referenced_ids"])
            if scope_kind == "BOOTSTRAP"
            else []
        )
        task = readiness_fixture.task(snapshot, scope)
        task["immutable"].update(
            {
                "campaign_branch": "campaign/BGOW-RUN-001",
                "manifest_digest": "sha256:" + "0" * 64,
                "obligation_ids": obligation_ids,
                "component_id": "PKG-TESTKIT",
                "referenced_ids": references,
                "whole_release_gate_ids": (
                    [] if scope_kind == "BOOTSTRAP" else ["DOD-001"]
                ),
                "enforced_disabled_capability_ids": [],
                "applicable_dod_ids": ["DOD-001"],
                "risk_class": "L0",
                "model_ref": "test-policy-v1",
            }
        )
        validation_fixture.refresh_task_digest(task)
        return task

    @staticmethod
    def coverage(scope_kind: str, scope: dict, task: dict) -> dict:
        if scope_kind == "BOOTSTRAP":
            return validator.bootstrap_coverage.validate_bootstrap_coverage(
                scope,
                {TASK_ID: task},
                expected_run_id=RUN_ID,
            )
        compatibility_task = copy.deepcopy(task)
        compatibility_task["immutable"]["release_scope_digest"] = scope[
            "release_scope_digest"
        ]
        return validator.scope_coverage.validate_scope_coverage(
            scope,
            {TASK_ID: compatibility_task},
            expected_run_id=RUN_ID,
        )

    @staticmethod
    def readiness_record(
        scope_kind: str,
        snapshot: dict,
        scope: dict,
        task: dict,
    ) -> dict:
        record = readiness_fixture.assessment(snapshot, scope, task)
        if scope_kind == "RELEASE":
            dor_001_evidence = record["gate_results"][0]["evidence_refs"]
            covered_obligations = {
                item["ref"]
                for item in dor_001_evidence
                if item["kind"] == "SCOPE_OBLIGATION"
            }
            for obligation in scope["obligations"]:
                if obligation["id"] in covered_obligations:
                    continue
                dor_001_evidence.append(
                    {
                        "kind": "SCOPE_OBLIGATION",
                        "ref": obligation["id"],
                        "digest": readiness.canonical_digest(obligation),
                    }
                )
            record["readiness_record_digest"] = readiness.record_digest(record)
            task["execution"]["readiness_record_digest"] = record[
                "readiness_record_digest"
            ]
        return record

    @staticmethod
    def build_run(
        scope_kind: str,
        task: dict,
        coverage: dict,
        record: dict,
    ) -> dict:
        manifest = {
            "run_id": RUN_ID,
            "generation": 1,
            "campaign_branch": "campaign/BGOW-RUN-001",
            "manifest_digest": "",
            "scope_kind": scope_kind,
            "release_profile_id": "PILOT" if scope_kind == "RELEASE" else None,
            "spec_snapshot_digest": task["immutable"]["spec_snapshot_digest"],
            "scope_digest": task["immutable"]["scope_digest"],
            "coverage_digest": coverage["coverage_digest"],
            "environment_qualification_digest": (
                validation_fixture.environment_digest("qualification.json")
            ),
            "runtime_selection_digest": validation_fixture.environment_digest(
                "runtime-selection.json"
            ),
            "task_contract_digests": {
                TASK_ID: task["immutable"]["task_contract_digest"]
            },
            "readiness_record_digests": {
                TASK_ID: record["readiness_record_digest"]
            },
            "task_ids": [TASK_ID],
            "required_qualification": "P0",
            "max_parallelism": 1,
            "max_attempts_total": 3,
            "max_wall_time_minutes": 60,
            "max_cost_units": 1,
        }
        manifest["manifest_digest"] = validator.canonical_digest(
            {
                key: value
                for key, value in manifest.items()
                if key != "manifest_digest"
            }
        )
        task["immutable"]["manifest_digest"] = manifest["manifest_digest"]
        return {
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

    def assert_contract_closure(self, scope_kind: str) -> None:
        snapshot = self.snapshot()
        scope = (
            self.bootstrap_scope(snapshot)
            if scope_kind == "BOOTSTRAP"
            else self.release_scope(snapshot)
        )
        task = self.task(snapshot, scope)
        coverage = self.coverage(scope_kind, scope, task)
        record = self.readiness_record(scope_kind, snapshot, scope, task)
        run = self.build_run(scope_kind, task, coverage, record)

        for label, value in (
            ("task", task),
            ("run", run),
            ("readiness-assessment", record),
        ):
            self.assertEqual(
                json_schema.validate(value, self.schemas[label]),
                [],
                label,
            )

        self.assertEqual(coverage["status"], "READY", coverage)
        self.assertRegex(coverage["coverage_digest"], r"^sha256:[0-9a-f]{64}$")

        readiness_report = readiness.evaluate_readiness(
            task,
            snapshot,
            scope,
            record,
            peer_tasks=[],
        )
        self.assertEqual(readiness_report["status"], "PASS", readiness_report)
        self.assertTrue(readiness_report["readiness_valid"], readiness_report)

        scopes = {task["immutable"]["scope_digest"]: scope}
        snapshots = {snapshot["snapshot_digest"]: snapshot}
        task_errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_task(
                TASK_PATH,
                task,
                TASK_BODY,
                snapshots,
                scopes,
                task_errors,
            ),
            task_errors,
        )
        self.assertEqual(task_errors, [])

        run_errors: list[str] = []
        self.assertIsNotNone(
            validator.validate_run(
                RUN_PATH,
                run,
                {TASK_ID: task},
                snapshots,
                scopes,
                run_errors,
                readiness_records={record["readiness_record_digest"]: record},
            ),
            run_errors,
        )
        self.assertEqual(run_errors, [])

        self.assertEqual(
            task["immutable"]["manifest_digest"],
            run["manifest"]["manifest_digest"],
        )
        self.assertEqual(
            run["manifest"]["task_contract_digests"][TASK_ID],
            task["immutable"]["task_contract_digest"],
        )
        self.assertEqual(
            run["manifest"]["readiness_record_digests"][TASK_ID],
            record["readiness_record_digest"],
        )

    def test_bootstrap_v4_contract_closes_across_every_validator(self) -> None:
        self.assert_contract_closure("BOOTSTRAP")

    def test_release_v4_contract_closes_across_every_validator(self) -> None:
        self.assert_contract_closure("RELEASE")


if __name__ == "__main__":
    unittest.main()
