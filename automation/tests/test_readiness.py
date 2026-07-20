#!/usr/bin/env python3
"""Adversarial tests for content-addressed Definition-of-Ready facts."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import lifecycle_oracle as lifecycle  # noqa: E402
import readiness  # noqa: E402


RUN_ID = "BGOW-RUN-001"
TASK_ID = "BGOW-001"
DIGEST_1 = "sha256:" + "1" * 64
DIGEST_2 = "sha256:" + "2" * 64
DIGEST_3 = "sha256:" + "3" * 64
DIGEST_4 = "sha256:" + "4" * 64
GATE_CATALOG_DIGEST = "sha256:" + "a" * 64


def snapshot() -> dict:
    sources = {
        gate_id: {
            "ref": "spec_ref",
            "path": "docs/delivery/quality-gates.md",
            "anchor": gate_id.lower(),
            "content_digest": "sha256:" + f"{number:x}" * 64,
        }
        for number, gate_id in enumerate(readiness.DOR_IDS, start=1)
    }
    sources.update(
        {
            "GOV-001": {
                "ref": "spec_ref",
                "path": "docs/requirements/governance.md",
                "anchor": "gov-001",
                "content_digest": DIGEST_1,
            },
            "ACC-001": {
                "ref": "spec_ref",
                "path": "docs/acceptance.md",
                "anchor": "acc-001",
                "content_digest": DIGEST_2,
            },
            "DEC-001": {
                "ref": "spec_ref",
                "path": "docs/decisions.md",
                "anchor": "dec-001",
                "content_digest": DIGEST_3,
            },
        }
    )
    value = {
        "schema_version": 2,
        "kind": "spec-snapshot",
        "source_refs": {
            "spec_ref": "1" * 40,
            "baseline_ref": "2" * 40,
            "assurance_policy_ref": "3" * 40,
        },
        "catalogs": {
            "questions": [],
            "decisions": [{"id": "DEC-001"}],
        },
        "blockers": [],
        "baseline_artifacts": [{"path": "baseline/versions.lock", "digest": DIGEST_4}],
        "sources": sources,
        "quality_gates": {
            "source_path": "docs/delivery/quality-gates.md",
            "definition_of_ready": {
                "digest": GATE_CATALOG_DIGEST,
                "ids": list(readiness.DOR_IDS),
            },
            "definition_of_done": {"digest": DIGEST_1, "ids": ["DOD-001"]},
        },
    }
    value["snapshot_digest"] = readiness.canonical_digest(value)
    return value


def release_scope(spec_snapshot: dict) -> dict:
    obligation = {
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
    }
    material = {
        "schema_version": 1,
        "spec_snapshot_digest": spec_snapshot["snapshot_digest"],
        "release_profile_id": "PILOT",
        "capability_dispositions": [
            {"capability_id": "CAP-001", "disposition": "IMPLEMENT"}
        ],
        "obligations": [obligation],
    }
    return {
        "schema_version": 1,
        "kind": "release-scope",
        "status": "READY",
        "release_scope_digest": readiness.canonical_digest(material),
        **material,
        "blockers": [],
    }


def task(spec_snapshot: dict, scope: dict) -> dict:
    scope_kind = "BOOTSTRAP" if scope.get("kind") == "bootstrap-scope" else "RELEASE"
    scope_digest = scope.get("bootstrap_scope_digest", scope.get("release_scope_digest"))
    return {
        "schema_version": 4,
        "kind": "task",
        "immutable": {
            "id": TASK_ID,
            "run_id": RUN_ID,
            "campaign_branch": f"campaign/{RUN_ID}",
            "manifest_digest": DIGEST_4,
            "task_contract_digest": DIGEST_1,
            "spec_snapshot_digest": spec_snapshot["snapshot_digest"],
            "scope_kind": scope_kind,
            "scope_digest": scope_digest,
            "work_package": "WP-00",
            "obligation_ids": ["IMPLEMENT_CONTROL:CAP-001:GOV-001-C01"],
            "component_id": "PKG-TESTKIT",
            "referenced_ids": ["ACC-001", "DEC-001", "GOV-001", "GOV-001-C01"],
            "requirement_ids": ["GOV-001"],
            "acceptance_ids": ["ACC-001"],
            "contract_ids": [],
            "control_ids": ["GOV-001-C01"],
            "whole_release_gate_ids": [],
            "enforced_disabled_capability_ids": [],
            "applicable_dor_ids": list(readiness.DOR_IDS),
            "applicable_dod_ids": ["DOD-001"],
            "depends_on": [],
            "inputs": ["baseline/versions.lock", "fixtures/synthetic-wallet.json"],
            "outputs": ["packages/testkit/generated-contract.json"],
            "blocking_decisions": ["DEC-001"],
            "owned_paths": ["packages/testkit/**"],
            "forbidden_paths": ["backlog/**"],
            "verification_commands": ["make verify-testkit"],
            "evidence_outputs": ["testkit-contract-report"],
            "risk_class": "L0",
            "reviewer_role": "reviewer",
            "max_attempts": 3,
            "model_ref": "qualification-policy-v1",
        },
        "execution": {
            "state": "PLANNED",
            "attempt": 0,
            "attempt_id": None,
            "base_commit": None,
            "branch": None,
            "candidate_commit": None,
            "review_verdict": None,
            "integration_commit": None,
            "readiness_record_digest": DIGEST_4,
            "evidence": [],
            "failure_class": None,
            "failure_details": None,
        },
    }


CLAIMS = {
    "DOR-002": ["FIELD_OWNERS_CONFIRMED"],
    "DOR-003": [
        "FAILURE_PATH_TESTS_DEFINED",
        "NEGATIVE_TESTS_DEFINED",
        "POSITIVE_TESTS_DEFINED",
        "PRIVACY_TESTS_DEFINED",
    ],
    "DOR-004": ["REAL_DATA_NOT_REQUIRED", "SYNTHETIC_FIXTURES_AVAILABLE"],
    "DOR-005": ["DEPENDENCIES_COMPLETE", "REQUIRED_DOUBLES_AVAILABLE"],
    "DOR-006": ["PRIVACY_CONSTRAINTS_RECORDED", "SECURITY_CONSTRAINTS_RECORDED"],
    "DOR-007": [
        "BACKWARD_COMPATIBILITY_EXPECTATIONS_RECORDED",
        "MIGRATION_EXPECTATIONS_RECORDED",
    ],
    "DOR-008": ["INSTITUTIONAL_DEPENDENCY_OWNERS_ASSIGNED"],
    "DOR-009": ["BASELINE_RELEVANCE_REVIEWED"],
}


def task_field(task_record: dict, field: str) -> dict:
    return {
        "kind": "TASK_FIELD",
        "ref": f"immutable.{field}",
        "digest": readiness.canonical_digest(task_record["immutable"][field]),
    }


def assessment(spec_snapshot: dict, scope: dict, task_record: dict) -> dict:
    obligation = scope["obligations"][0]
    source_refs = {
        gate_id: {
            "kind": "SNAPSHOT_SOURCE",
            "ref": gate_id,
            "digest": spec_snapshot["sources"][gate_id]["content_digest"],
        }
        for gate_id in readiness.DOR_IDS
    }
    def source_ref(identifier: str) -> dict:
        return {
            "kind": "SNAPSHOT_SOURCE",
            "ref": identifier,
            "digest": spec_snapshot["sources"][identifier]["content_digest"],
        }

    extra = {
        "DOR-001": [
            task_field(task_record, "requirement_ids"),
            task_field(task_record, "acceptance_ids"),
            {
                "kind": "SCOPE_OBLIGATION",
                "ref": obligation["id"],
                "digest": readiness.canonical_digest(obligation),
            },
            source_ref("GOV-001"),
            source_ref("ACC-001"),
        ],
        "DOR-002": [task_field(task_record, "inputs"), task_field(task_record, "outputs")],
        "DOR-003": [
            task_field(task_record, "acceptance_ids"),
            task_field(task_record, "verification_commands"),
            {
                "kind": "VERIFICATION_COMMAND",
                "ref": "make verify-testkit",
                "digest": readiness.canonical_digest("make verify-testkit"),
            },
        ],
        "DOR-004": [task_field(task_record, "inputs")],
        "DOR-005": [task_field(task_record, "depends_on")],
        "DOR-006": [task_field(task_record, "requirement_ids"), source_ref("GOV-001")],
        "DOR-007": [task_field(task_record, "requirement_ids")],
        "DOR-008": [task_field(task_record, "blocking_decisions")],
        "DOR-009": [
            {
                "kind": "BASELINE_ARTIFACT",
                "ref": "baseline/versions.lock",
                "digest": DIGEST_4,
            }
        ],
        "DOR-010": [
            task_field(task_record, "blocking_decisions"),
            *[
                source_ref(identifier)
                for identifier in task_record["immutable"]["blocking_decisions"]
            ],
        ],
        "DOR-011": [
            task_field(task_record, "owned_paths"),
            task_field(task_record, "forbidden_paths"),
            {
                "kind": "ACTIVE_OWNERSHIP_SET",
                "ref": "active-task-ownership",
                "digest": readiness.canonical_digest([]),
            },
        ],
        "DOR-012": [
            task_field(task_record, "evidence_outputs"),
            task_field(task_record, "reviewer_role"),
        ],
    }
    if task_record["immutable"].get("scope_kind") == "BOOTSTRAP":
        extra["DOR-006"].append(task_field(task_record, "referenced_ids"))
    gates = []
    for gate_id in readiness.DOR_IDS:
        claim_set = CLAIMS.get(gate_id)
        synthetic_decision = (
            gate_id == "DOR-010"
            and task_record["immutable"].get("scope_kind") == "BOOTSTRAP"
            and task_record["immutable"].get("work_package") == "WP-00"
            and any(
                identifier.startswith("Q-")
                for identifier in task_record["immutable"]["blocking_decisions"]
            )
        )
        if synthetic_decision:
            claim_set = ["BOOTSTRAP_SYNTHETIC_SUBSTITUTE"]
        gates.append(
            {
                "gate_id": gate_id,
                "status": "PASS",
                "evaluation_mode": (
                    "HYBRID"
                    if synthetic_decision
                    else readiness.EXPECTED_MODES[gate_id]
                ),
                "evidence_refs": [source_refs[gate_id], *extra[gate_id]],
                "assertion": (
                    {
                        "status": "CONFIRMED",
                        "claims": claim_set,
                        "statement": f"Reviewed task-specific evidence for {gate_id}.",
                        "asserted_by": "qualification-reviewer",
                        "asserted_at": "2026-07-20T00:00:00Z",
                    }
                    if claim_set is not None
                    else None
                ),
            }
        )
    record = {
        "$schema": "../../automation/schemas/readiness-assessment.schema.json",
        "schema_version": 1,
        "kind": "readiness-assessment",
        "readiness_record_id": "BGOW-READINESS-001",
        "run_id": RUN_ID,
        "task_id": TASK_ID,
        "task_contract_digest": task_record["immutable"]["task_contract_digest"],
        "spec_snapshot_digest": spec_snapshot["snapshot_digest"],
        "scope_kind": task_record["immutable"].get("scope_kind", "RELEASE"),
        "scope_digest": task_record["immutable"].get(
            "scope_digest", task_record["immutable"].get("release_scope_digest")
        ),
        "quality_gate_catalog_digest": GATE_CATALOG_DIGEST,
        "assessed_by": "qualification-reviewer",
        "assessed_at": "2026-07-20T00:00:00Z",
        "gate_results": gates,
        "verdict": "PASS",
    }
    record["readiness_record_digest"] = readiness.record_digest(record)
    task_record["execution"]["readiness_record_digest"] = record["readiness_record_digest"]
    return record


def fixture() -> tuple[dict, dict, dict, dict]:
    spec_snapshot = snapshot()
    scope = release_scope(spec_snapshot)
    task_record = task(spec_snapshot, scope)
    record = assessment(spec_snapshot, scope, task_record)
    return spec_snapshot, scope, task_record, record


def bootstrap_fixture(
    *, unresolved_synthetic: bool = False
) -> tuple[dict, dict, dict, dict]:
    spec_snapshot = snapshot()
    spec_snapshot["sources"].update(
        {
            "GOV-001-C01": {
                "ref": "spec_ref",
                "path": "docs/requirements/governance.md",
                "anchor": "gov-001-c01",
                "content_digest": DIGEST_1,
            },
            "PKG-TESTKIT": {
                "ref": "spec_ref",
                "path": "docs/architecture/components.md",
                "anchor": "pkg-testkit",
                "content_digest": DIGEST_2,
            },
            "WP-00": {
                "ref": "spec_ref",
                "path": "docs/delivery/work-packages.md",
                "anchor": "wp-00",
                "content_digest": DIGEST_3,
            },
        }
    )
    if unresolved_synthetic:
        spec_snapshot["catalogs"]["questions"] = [
            {"id": "Q-01", "status": "OPEN", "decision_id": None}
        ]
        spec_snapshot["sources"]["Q-01"] = {
            "ref": "spec_ref",
            "path": "docs/decisions.md",
            "anchor": "q-01",
            "content_digest": DIGEST_4,
        }
    spec_snapshot["snapshot_digest"] = readiness.canonical_digest(
        {key: value for key, value in spec_snapshot.items() if key != "snapshot_digest"}
    )
    obligation = {
        "id": "BOOT-001",
        "kind": "PREPARE_COMPONENT",
        "component_id": "PKG-TESTKIT",
        "work_package_id": "WP-00",
        "objective": "Prepare deterministic test-kit contracts and synthetic fixtures.",
        "ownership_roots": ["packages/testkit"],
        "referenced_ids": [
            "ACC-001",
            "Q-01" if unresolved_synthetic else "DEC-001",
            "GOV-001",
            "GOV-001-C01",
            "PKG-TESTKIT",
            "WP-00",
        ],
        "depends_on": [],
        "acceptance_checks": [{"id": "CHECK-001", "command": "make verify-testkit"}],
    }
    material = {
        "schema_version": 1,
        "kind": "bootstrap-scope",
        "scope_class": "PREPARATION_ONLY",
        "authorizes_release": False,
        "bootstrap_plan_digest": DIGEST_1,
        "spec_snapshot_digest": spec_snapshot["snapshot_digest"],
        "allowed_work_packages": ["WP-00", "WP-10"],
        "obligations": [obligation],
    }
    scope = {
        **material,
        "status": "READY",
        "bootstrap_scope_digest": readiness.canonical_digest(material),
        "blockers": [],
    }
    task_record = task(spec_snapshot, scope)
    task_record["immutable"].update(
        {
            "obligation_ids": ["BOOT-001"],
            "referenced_ids": list(obligation["referenced_ids"]),
            "blocking_decisions": [
                "Q-01" if unresolved_synthetic else "DEC-001"
            ],
        }
    )
    record = assessment(spec_snapshot, scope, task_record)
    return spec_snapshot, scope, task_record, record


def run_state(task_record: dict, readiness_digest: str) -> dict:
    return {
        "schema_version": 4,
        "kind": "run",
        "manifest": {
            "run_id": RUN_ID,
            "task_ids": [TASK_ID],
            "task_contract_digests": {TASK_ID: task_record["immutable"]["task_contract_digest"]},
            "readiness_record_digests": {TASK_ID: readiness_digest},
            "max_attempts_total": 3,
            "max_cost_units": 10,
            "max_wall_time_minutes": 120,
            "max_parallelism": 1,
        },
        "execution": {
            "state": "PLANNED",
            "attempts_used": 0,
            "cost_units_used": 0,
            "residual_tasks": [],
            "final_commit": None,
            "failure_class": None,
            "failure_details": None,
        },
    }


class ReadinessTests(unittest.TestCase):
    def test_full_exact_record_passes_deterministically_without_mutation(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        before = copy.deepcopy((spec_snapshot, scope, task_record, record))

        first = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])
        second = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])

        self.assertEqual(first, second)
        self.assertEqual(first["status"], "PASS", first)
        self.assertTrue(first["readiness_valid"])
        self.assertEqual((spec_snapshot, scope, task_record, record), before)

    def test_forged_record_digest_is_rejected(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        record["assessed_by"] = "forged-reviewer"

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])

        self.assertIn("READINESS_DIGEST_MISMATCH", {item["code"] for item in report["findings"]})

    def test_forged_task_binding_is_rejected_even_with_resealed_record(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        record["task_contract_digest"] = DIGEST_2
        record["readiness_record_digest"] = readiness.record_digest(record)

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])

        self.assertIn("READINESS_BINDING_MISMATCH", {item["code"] for item in report["findings"]})

    def test_missing_and_duplicate_gate_fail_closed(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        record["gate_results"][-1] = copy.deepcopy(record["gate_results"][-2])
        record["readiness_record_digest"] = readiness.record_digest(record)

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])
        codes = {item["code"] for item in report["findings"]}

        self.assertIn("DOR_GATE_MISSING", codes)
        self.assertIn("DOR_GATE_DUPLICATE", codes)

    def test_failed_gate_and_fail_verdict_cannot_authorize_ready(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        record["gate_results"][2]["status"] = "FAIL"
        record["verdict"] = "FAIL"
        record["readiness_record_digest"] = readiness.record_digest(record)

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])
        codes = {item["code"] for item in report["findings"]}

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("GATE_STATUS_MISMATCH", codes)
        self.assertIn("READINESS_VERDICT_NOT_PASS", codes)

    def test_task_field_drift_invalidates_typed_evidence(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        task_record["immutable"]["outputs"] = ["packages/testkit/other.json"]

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])

        self.assertIn("GATE_EVIDENCE_DIGEST_MISMATCH", {item["code"] for item in report["findings"]})

    def test_assertion_identity_timestamp_and_placeholder_fail_closed(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        assertion = record["gate_results"][1]["assertion"]
        assertion["asserted_by"] = "different-reviewer"
        assertion["asserted_at"] = "2026-07-19T23:59:59Z"
        assertion["statement"] = "TODO"
        record["readiness_record_digest"] = readiness.record_digest(record)

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])
        codes = {item["code"] for item in report["findings"]}

        self.assertIn("GATE_ASSERTOR_MISMATCH", codes)
        self.assertIn("GATE_ASSERTION_TIME_MISMATCH", codes)
        self.assertIn("GATE_ASSERTION_PLACEHOLDER", codes)

    def test_v3_task_is_not_authoritative_under_the_v4_contract(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        task_record["schema_version"] = 3
        task_record["immutable"]["release_scope_digest"] = task_record["immutable"].pop("scope_digest")
        task_record["immutable"].pop("scope_kind")

        report = readiness.evaluate_readiness(task_record, spec_snapshot, scope, record, peer_tasks=[task_record])

        self.assertEqual(report["status"], "BLOCKED", report)
        self.assertIn("TASK_SCHEMA_INVALID", {item["code"] for item in report["findings"]})

    def test_bootstrap_scope_replays_with_prefix_derived_semantics(self) -> None:
        spec_snapshot, scope, task_record, record = bootstrap_fixture()

        report = readiness.evaluate_readiness(
            task_record,
            spec_snapshot,
            scope,
            record,
            peer_tasks=[task_record],
        )

        self.assertEqual(report["status"], "PASS", report)

    def test_wp00_bootstrap_synthetic_decision_requires_hybrid_assertion(self) -> None:
        spec_snapshot, scope, task_record, record = bootstrap_fixture(
            unresolved_synthetic=True
        )

        accepted = readiness.evaluate_readiness(
            task_record,
            spec_snapshot,
            scope,
            record,
            peer_tasks=[task_record],
        )
        forged = copy.deepcopy(record)
        gate = next(
            item for item in forged["gate_results"] if item["gate_id"] == "DOR-010"
        )
        gate["evaluation_mode"] = "MECHANICAL"
        gate["assertion"] = None
        forged["readiness_record_digest"] = readiness.record_digest(forged)
        rejected = readiness.evaluate_readiness(
            task_record,
            spec_snapshot,
            scope,
            forged,
            peer_tasks=[task_record],
        )

        self.assertEqual(accepted["status"], "PASS", accepted)
        self.assertIn(
            "BLOCKING_DECISION_UNRESOLVED",
            {item["code"] for item in rejected["findings"]},
        )

    def test_label_only_lifecycle_fact_does_not_authorize_ready(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        previous_task = copy.deepcopy(task_record)
        proposed_task = copy.deepcopy(task_record)
        proposed_task["execution"]["state"] = "READY"
        run = run_state(task_record, record["readiness_record_digest"])
        previous = {"run": copy.deepcopy(run), "tasks": [previous_task]}
        proposed = {"run": copy.deepcopy(run), "tasks": [proposed_task]}
        facts = {
            "readiness_records": [{"task_id": TASK_ID, "verdict": "PASS"}],
            "spec_snapshots": [spec_snapshot],
            "scopes": [scope],
        }

        report = lifecycle.validate_transition(previous, proposed, facts)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("READINESS_RECORD_MISSING", {item["code"] for item in report["findings"]})

    def test_lifecycle_accepts_exact_manifest_pinned_replayed_record(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        previous_task = copy.deepcopy(task_record)
        proposed_task = copy.deepcopy(task_record)
        proposed_task["execution"]["state"] = "READY"
        run = run_state(task_record, record["readiness_record_digest"])
        previous = {"run": copy.deepcopy(run), "tasks": [previous_task]}
        proposed = {"run": copy.deepcopy(run), "tasks": [proposed_task]}
        facts = {
            "readiness_records": [record],
            "spec_snapshots": [spec_snapshot],
            "scopes": [scope],
        }

        report = lifecycle.validate_transition(previous, proposed, facts)

        self.assertEqual(report["status"], "PASS", report)

    def test_lifecycle_rejects_duplicate_exact_readiness_records(self) -> None:
        spec_snapshot, scope, task_record, record = fixture()
        proposed_task = copy.deepcopy(task_record)
        proposed_task["execution"]["state"] = "READY"
        run = run_state(task_record, record["readiness_record_digest"])
        previous = {"run": copy.deepcopy(run), "tasks": [task_record]}
        proposed = {"run": copy.deepcopy(run), "tasks": [proposed_task]}
        facts = {
            "readiness_records": [record, copy.deepcopy(record)],
            "spec_snapshots": [spec_snapshot],
            "scopes": [scope],
        }

        report = lifecycle.validate_transition(previous, proposed, facts)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("READINESS_RECORD_NOT_UNIQUE", {item["code"] for item in report["findings"]})


if __name__ == "__main__":
    unittest.main()
