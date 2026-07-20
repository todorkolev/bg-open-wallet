#!/usr/bin/env python3
"""Qualification tests for the pure lifecycle validator/completion oracle."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from collections.abc import Callable
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "automation/tests/fixtures/qualification/corpus-v1.json"
sys.path.insert(0, str(ROOT / "automation/validators"))

import lifecycle_oracle as oracle  # noqa: E402


RUN_ID = "BGOW-RUN-001"
TASK_1 = "BGOW-001"
TASK_2 = "BGOW-002"
BASE_1 = "1" * 40
BASE_2 = "2" * 40
CANDIDATE_1 = "3" * 40
CANDIDATE_2 = "4" * 40
INTEGRATION_1 = "5" * 40
INTEGRATION_2 = "6" * 40
FINAL = "f" * 40
DIGEST_1 = "sha256:" + "1" * 64
DIGEST_2 = "sha256:" + "2" * 64
DIGEST_3 = "sha256:" + "3" * 64


def execution(
    state: str,
    *,
    task_id: str,
    attempt: int = 0,
    candidate: str | None = None,
    verdict: str | None = None,
    integration: str | None = None,
    evidence: list[str] | None = None,
    failure_class: str | None = None,
    failure_details: str | None = None,
) -> dict:
    active = state in {"RUNNING", "VERIFYING", "REWORK", "DONE"}
    return {
        "state": state,
        "attempt": attempt,
        "attempt_id": f"{RUN_ID}/{task_id}/{attempt}" if active else None,
        "base_commit": BASE_1 if active else None,
        "branch": f"agent/{task_id}/{attempt}" if active else None,
        "candidate_commit": candidate,
        "review_verdict": verdict,
        "integration_commit": integration,
        "evidence": list(evidence or []),
        "failure_class": failure_class,
        "failure_details": failure_details,
    }


def task(
    task_id: str,
    state: str,
    *,
    attempt: int = 0,
    owned_paths: list[str] | None = None,
    depends_on: list[str] | None = None,
    candidate: str | None = None,
    verdict: str | None = None,
    integration: str | None = None,
    evidence: list[str] | None = None,
    evidence_outputs: list[str] | None = None,
    whole_gates: list[str] | None = None,
    max_attempts: int = 3,
) -> dict:
    return {
        "schema_version": 3,
        "kind": "task",
        "immutable": {
            "id": task_id,
            "run_id": RUN_ID,
            "task_contract_digest": DIGEST_1,
            "spec_snapshot_digest": DIGEST_2,
            "scope_kind": "RELEASE",
            "scope_digest": DIGEST_3,
            "obligation_ids": [f"IMPLEMENT_CONTROL:{task_id}"],
            "depends_on": list(depends_on or []),
            "owned_paths": list(owned_paths or [f"packages/{task_id.lower()}/**"]),
            "verification_commands": [f"verify {task_id}"],
            "evidence_outputs": list(evidence_outputs or []),
            "whole_release_gate_ids": list(whole_gates or []),
            "applicable_dod_ids": ["DOD-001"],
            "reviewer_role": "reviewer",
            "max_attempts": max_attempts,
        },
        "execution": execution(
            state,
            task_id=task_id,
            attempt=attempt,
            candidate=candidate,
            verdict=verdict,
            integration=integration,
            evidence=evidence,
        ),
    }


def run(
    state: str,
    task_ids: list[str],
    *,
    attempts: int,
    max_attempts: int = 8,
    max_parallelism: int = 2,
    final_commit: str | None = None,
) -> dict:
    return {
        "schema_version": 3,
        "kind": "run",
        "manifest": {
            "run_id": RUN_ID,
            "task_ids": list(task_ids),
            "max_attempts_total": max_attempts,
            "max_cost_units": 10,
            "max_wall_time_minutes": 120,
            "max_parallelism": max_parallelism,
            "required_qualification": "P0",
            "environment_qualification_digest": DIGEST_1,
            "runtime_selection_digest": DIGEST_2,
        },
        "execution": {
            "state": state,
            "attempts_used": attempts,
            "cost_units_used": 1 if attempts else 0,
            "residual_tasks": [],
            "final_commit": final_commit,
            "failure_class": None,
            "failure_details": None,
        },
    }


def state(run_state: str, tasks: list[dict], *, final_commit: str | None = None, **run_options: object) -> dict:
    attempts = sum(item["execution"]["attempt"] for item in tasks)
    return {
        "run": run(
            run_state,
            [item["immutable"]["id"] for item in tasks],
            attempts=attempts,
            final_commit=final_commit,
            **run_options,
        ),
        "tasks": tasks,
    }


def result(
    task_record: dict,
    *,
    attempt: int | None = None,
    attempt_id: str | None = None,
    evidence_ids: list[str] | None = None,
) -> dict:
    immutable = task_record["immutable"]
    current = task_record["execution"]
    result_attempt = current["attempt"] if attempt is None else attempt
    claim_evidence = list(current["evidence"] if evidence_ids is None else evidence_ids)
    return {
        "schema_version": 2,
        "run_id": RUN_ID,
        "task_id": immutable["id"],
        "attempt": result_attempt,
        "attempt_id": attempt_id or f"{RUN_ID}/{immutable['id']}/{result_attempt}",
        "task_contract_digest": immutable["task_contract_digest"],
        "spec_snapshot_digest": immutable["spec_snapshot_digest"],
        "scope_kind": immutable["scope_kind"],
        "scope_digest": immutable["scope_digest"],
        "base_commit": current["base_commit"],
        "candidate_commit": current["candidate_commit"],
        "changed_paths": [],
        "verification": [
            {
                "command": command,
                "exit_code": 0,
                "evidence_record_id": claim_evidence[0]
                if claim_evidence
                else "BGOW-EVIDENCE-999",
            }
            for command in immutable["verification_commands"]
        ],
        "evidence": claim_evidence,
        "requested_outcome": "READY_FOR_REVIEW",
        "blocker": None,
        "created_at": "2026-07-20T00:01:00Z",
    }


def review(task_record: dict, verdict: str, *, evidence_ids: list[str] | None = None) -> dict:
    immutable = task_record["immutable"]
    current = task_record["execution"]
    review_evidence = list(evidence_ids or [])
    return {
        "schema_version": 2,
        "run_id": RUN_ID,
        "task_id": immutable["id"],
        "attempt": current["attempt"],
        "attempt_id": current["attempt_id"],
        "task_contract_digest": immutable["task_contract_digest"],
        "spec_snapshot_digest": immutable["spec_snapshot_digest"],
        "scope_kind": immutable["scope_kind"],
        "scope_digest": immutable["scope_digest"],
        "base_commit": current["base_commit"],
        "candidate_commit": current["candidate_commit"],
        "reviewer_role": immutable["reviewer_role"],
        "verdict": verdict,
        "findings": (
            [
                {
                    "finding_id": "FINDING-001",
                    "severity": "MEDIUM",
                    "message": "candidate requires bounded rework",
                }
            ]
            if verdict in {"REWORK", "BLOCKED"}
            else []
        ),
        "verification": [
            {
                "command": command,
                "exit_code": 0,
                "evidence_record_id": review_evidence[0],
            }
            for command in immutable["verification_commands"]
            if review_evidence
        ],
        "evidence": review_evidence,
        "reviewed_at": "2026-07-20T00:02:00Z",
    }


def evidence(
    record_id: str,
    task_record: dict,
    subject_commit: str,
    *,
    producer: str = "validator",
) -> dict:
    immutable = task_record["immutable"]
    current = task_record["execution"]
    return {
        "schema_version": 2,
        "record_id": record_id,
        "run_id": RUN_ID,
        "task_id": immutable["id"],
        "attempt": current["attempt"],
        "attempt_id": current["attempt_id"],
        "task_contract_digest": immutable["task_contract_digest"],
        "spec_snapshot_digest": immutable["spec_snapshot_digest"],
        "scope_kind": immutable["scope_kind"],
        "scope_digest": immutable["scope_digest"],
        "base_commit": current["base_commit"],
        "candidate_commit": current["candidate_commit"],
        "subject_commit": subject_commit,
        "producer": producer,
        "command": "qualification check",
        "working_directory": ".",
        "exit_code": 0,
        "stdout_digest": DIGEST_1,
        "stderr_digest": DIGEST_2,
        "artifact_digest": DIGEST_1,
        "started_at": "2026-07-20T00:00:00Z",
        "completed_at": "2026-07-20T00:00:01Z",
    }


def empty_facts() -> dict:
    return {
        "results": [],
        "reviews": [],
        "evidence": [],
        "evidence_bindings": [],
        "integrations": [],
        "whole_system_gates": [],
        "task_done_gates": [],
    }


def complete_candidate() -> tuple[dict, dict]:
    accepted = task(
        TASK_1,
        "DONE",
        attempt=1,
        candidate=CANDIDATE_1,
        verdict="PASS",
        integration=INTEGRATION_1,
        evidence=["BGOW-EVIDENCE-001", "BGOW-EVIDENCE-002"],
        evidence_outputs=["task-report"],
        whole_gates=["DOD-001"],
    )
    candidate = state("FINAL_VERIFYING", [accepted], final_commit=FINAL)
    facts = {
        "results": [result(accepted, evidence_ids=["BGOW-EVIDENCE-001"])],
        "reviews": [review(accepted, "PASS", evidence_ids=["BGOW-EVIDENCE-002"])],
        "evidence": [
            evidence("BGOW-EVIDENCE-001", accepted, CANDIDATE_1, producer="worker"),
            evidence("BGOW-EVIDENCE-002", accepted, CANDIDATE_1, producer="reviewer"),
            evidence("BGOW-EVIDENCE-003", accepted, FINAL),
            evidence("BGOW-EVIDENCE-004", accepted, FINAL),
        ],
        "evidence_bindings": [
            {
                "run_id": RUN_ID,
                "task_id": TASK_1,
                "attempt_id": f"{RUN_ID}/{TASK_1}/1",
                "attempt": 1,
                "task_contract_digest": DIGEST_1,
                "spec_snapshot_digest": DIGEST_2,
                "scope_kind": "RELEASE",
                "scope_digest": DIGEST_3,
                "base_commit": BASE_1,
                "candidate_commit": CANDIDATE_1,
                "output_id": "task-report",
                "record_id": "BGOW-EVIDENCE-001",
                "subject_commit": CANDIDATE_1,
            }
        ],
        "integrations": [
            {
                "run_id": RUN_ID,
                "task_id": TASK_1,
                "attempt_id": f"{RUN_ID}/{TASK_1}/1",
                "attempt": 1,
                "task_contract_digest": DIGEST_1,
                "spec_snapshot_digest": DIGEST_2,
                "scope_kind": "RELEASE",
                "scope_digest": DIGEST_3,
                "base_commit": BASE_1,
                "candidate_commit": CANDIDATE_1,
                "integration_commit": INTEGRATION_1,
            }
        ],
        "task_done_gates": [
            {
                "schema_version": 1,
                "kind": "task-done-gate",
                "run_id": RUN_ID,
                "task_id": TASK_1,
                "attempt": 1,
                "attempt_id": f"{RUN_ID}/{TASK_1}/1",
                "task_contract_digest": DIGEST_1,
                "spec_snapshot_digest": DIGEST_2,
                "scope_kind": "RELEASE",
                "scope_digest": DIGEST_3,
                "base_commit": BASE_1,
                "candidate_commit": CANDIDATE_1,
                "gate_id": "DOD-001",
                "subject_commit": CANDIDATE_1,
                "status": "PASS",
                "evidence_ids": ["BGOW-EVIDENCE-001"],
                "evaluated_by": "qualification-runner",
                "evaluated_at": "2026-07-20T00:03:00Z",
            }
        ],
        "final_commit_ancestors": [INTEGRATION_1],
        "manifest_obligation_ids": [f"IMPLEMENT_CONTROL:{TASK_1}"],
        "required_whole_system_gate_ids": ["DOD-001"],
        "whole_system_gates": [
            {
                "gate_id": "DOD-001",
                "subject_commit": FINAL,
                "status": "PASS",
                "evidence_ids": ["BGOW-EVIDENCE-003"],
            }
        ],
        "residual_manifest": {"task_ids": [], "obligation_ids": [], "blockers": []},
        "budget": {"wall_time_minutes_used": 30},
        "qualification": {
            "level": "P0",
            "environment_qualification_digest": DIGEST_1,
            "runtime_selection_digest": DIGEST_2,
            "status": "PASS",
        },
        "clean_replay": {
            "subject_commit": FINAL,
            "status": "PASS",
            "evidence_ids": ["BGOW-EVIDENCE-004"],
        },
    }
    return candidate, facts


def worker_interruption() -> dict:
    current = state("RUNNING", [task(TASK_1, "RUNNING", attempt=1)])
    return oracle.validate_transition(current, copy.deepcopy(current), empty_facts())


def manager_interruption() -> dict:
    verifying = task(TASK_1, "VERIFYING", attempt=1, candidate=CANDIDATE_1)
    current = state("RUNNING", [verifying])
    facts = empty_facts()
    facts["results"] = [result(verifying)]
    return oracle.validate_transition(current, copy.deepcopy(current), facts)


def stale_result() -> dict:
    running = task(TASK_1, "RUNNING", attempt=2)
    previous = state("RUNNING", [running])
    verifying = copy.deepcopy(running)
    verifying["execution"]["state"] = "VERIFYING"
    verifying["execution"]["candidate_commit"] = CANDIDATE_1
    proposed = state("RUNNING", [verifying])
    facts = empty_facts()
    facts["results"] = [result(verifying, attempt=1, attempt_id=f"{RUN_ID}/{TASK_1}/1")]
    return oracle.validate_transition(previous, proposed, facts)


def active_scope_overlap() -> dict:
    first = task(TASK_1, "READY", owned_paths=["packages/shared/**"])
    second = task(TASK_2, "READY", owned_paths=["packages/shared/generated/**"])
    previous = state("RUNNING", [first, second], max_parallelism=2)
    running_first = task(TASK_1, "RUNNING", attempt=1, owned_paths=["packages/shared/**"])
    running_second = task(TASK_2, "RUNNING", attempt=1, owned_paths=["packages/shared/generated/**"])
    proposed = state("RUNNING", [running_first, running_second], max_parallelism=2)
    return oracle.validate_transition(previous, proposed, empty_facts())


def reviewer_rework() -> dict:
    verifying = task(TASK_1, "VERIFYING", attempt=1, candidate=CANDIDATE_1)
    previous = state("RUNNING", [verifying])
    rework = task(TASK_1, "REWORK", attempt=1, candidate=CANDIDATE_1, verdict="REWORK")
    proposed = state("RUNNING", [rework])
    facts = empty_facts()
    facts["reviews"] = [review(rework, "REWORK")]
    return oracle.validate_transition(previous, proposed, facts)


def missing_evidence() -> dict:
    verifying = task(TASK_1, "VERIFYING", attempt=1, candidate=CANDIDATE_1, evidence_outputs=["task-report"])
    previous = state("RUNNING", [verifying])
    done = task(
        TASK_1,
        "DONE",
        attempt=1,
        candidate=CANDIDATE_1,
        verdict="PASS",
        integration=INTEGRATION_1,
        evidence_outputs=["task-report"],
    )
    proposed = state("RUNNING", [done])
    facts = empty_facts()
    facts["results"] = [result(done)]
    facts["reviews"] = [review(done, "PASS")]
    facts["integrations"] = [
        {
            "run_id": RUN_ID,
            "task_id": TASK_1,
            "attempt_id": f"{RUN_ID}/{TASK_1}/1",
            "attempt": 1,
            "task_contract_digest": DIGEST_1,
            "spec_snapshot_digest": DIGEST_2,
            "scope_kind": "RELEASE",
            "scope_digest": DIGEST_3,
            "base_commit": BASE_1,
            "candidate_commit": CANDIDATE_1,
            "integration_commit": INTEGRATION_1,
        }
    ]
    return oracle.validate_transition(previous, proposed, facts)


def attempt_budget_exhaustion() -> dict:
    rework = task(TASK_1, "REWORK", attempt=1, candidate=CANDIDATE_1, verdict="REWORK")
    previous = state("RUNNING", [rework], max_attempts=1)
    running = task(TASK_1, "RUNNING", attempt=2)
    proposed = state("RUNNING", [running], max_attempts=1)
    return oracle.validate_transition(previous, proposed, empty_facts())


def false_complete() -> dict:
    previous, facts = complete_candidate()
    proposed = copy.deepcopy(previous)
    proposed["run"]["execution"]["state"] = "COMPLETE"
    facts["manifest_obligation_ids"].append("VERIFY_ACCEPTANCE:ACC-999")
    facts["residual_manifest"]["obligation_ids"] = ["VERIFY_ACCEPTANCE:ACC-999"]
    facts["whole_system_gates"][0]["status"] = "FAIL"
    return oracle.validate_transition(previous, proposed, facts)


HANDLERS: dict[str, Callable[[], dict]] = {
    "worker_interruption": worker_interruption,
    "manager_interruption": manager_interruption,
    "stale_result": stale_result,
    "active_scope_overlap": active_scope_overlap,
    "reviewer_rework": reviewer_rework,
    "missing_evidence": missing_evidence,
    "attempt_budget_exhaustion": attempt_budget_exhaustion,
    "false_complete": false_complete,
}


class LifecycleOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))

    def test_versioned_qualification_corpus_is_complete_and_unique(self) -> None:
        self.assertEqual(self.corpus["schema_version"], 1)
        self.assertEqual(self.corpus["kind"], "lifecycle-qualification-corpus")
        scenarios = self.corpus["scenarios"]
        self.assertEqual([item["operation"] for item in scenarios], list(HANDLERS))
        ids = [item["id"] for item in scenarios]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_qualification_scenario_has_exact_outcome(self) -> None:
        for scenario in self.corpus["scenarios"]:
            with self.subTest(scenario=scenario["id"]):
                report = HANDLERS[scenario["operation"]]()
                expected = scenario["expected"]
                self.assertEqual(report["status"], expected["status"], report)
                codes = {item["code"] for item in report["findings"]}
                if "code" in expected:
                    self.assertIn(expected["code"], codes, report)
                if "codes" in expected:
                    self.assertTrue(set(expected["codes"]).issubset(codes), report)
                if "action" in expected:
                    self.assertIn(
                        {"task_id": TASK_1, "action": expected["action"]},
                        report["recovery_actions"],
                    )

    def test_completion_oracle_passes_only_exact_full_closure(self) -> None:
        candidate, facts = complete_candidate()

        report = oracle.evaluate_completion(candidate, facts)

        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(report["completion_allowed"])
        self.assertEqual(report["task_count"], 1)
        self.assertEqual(report["obligation_count"], 1)
        self.assertEqual(report["gate_count"], 1)

    def test_completion_report_is_deterministic_and_inputs_are_not_mutated(self) -> None:
        candidate, facts = complete_candidate()
        candidate_before = copy.deepcopy(candidate)
        facts_before = copy.deepcopy(facts)

        first = oracle.evaluate_completion(candidate, facts)
        second = oracle.evaluate_completion(candidate, facts)

        self.assertEqual(first, second)
        self.assertEqual(candidate, candidate_before)
        self.assertEqual(facts, facts_before)

    def test_done_requires_exact_evidence_for_every_frozen_task_dod_gate(self) -> None:
        candidate, facts = complete_candidate()
        facts["task_done_gates"] = []

        report = oracle.evaluate_completion(candidate, facts)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn(
            "TASK_DOD_GATE_MISSING",
            {item["code"] for item in report["findings"]},
        )

    def test_legal_dispatch_increments_task_and_run_attempt_once(self) -> None:
        ready = task(TASK_1, "READY")
        previous = state("RUNNING", [ready])
        running = task(TASK_1, "RUNNING", attempt=1)
        proposed = state("RUNNING", [running])

        report = oracle.validate_transition(previous, proposed, empty_facts())

        self.assertEqual(report["status"], "PASS", report)

    def test_all_tasks_may_be_ready_before_dependencies_are_done(self) -> None:
        prerequisite = task(TASK_1, "READY")
        dependent = task(TASK_2, "READY", depends_on=[TASK_1])
        previous = state("PLANNED", [prerequisite, dependent])
        proposed = copy.deepcopy(previous)

        report = oracle.validate_transition(previous, proposed, empty_facts())

        self.assertEqual(report["status"], "PASS", report)

    def test_r0_never_authorizes_a_run_state_transition(self) -> None:
        ready = task(TASK_1, "READY")
        planned = state("PLANNED", [ready])
        validated = state("VALIDATED", [copy.deepcopy(ready)])
        activated = state("ACTIVATED", [copy.deepcopy(ready)])

        first = oracle.validate_transition(planned, validated, empty_facts())
        second = oracle.validate_transition(validated, activated, empty_facts())

        for report in (first, second):
            self.assertEqual(report["status"], "BLOCKED")
            self.assertIn(
                "R0_RUN_TRANSITION_LOCKED",
                {item["code"] for item in report["findings"]},
            )

    def test_dependency_must_be_done_before_dispatch(self) -> None:
        dependency = task(TASK_1, "RUNNING", attempt=1)
        dependent = task(TASK_2, "RUNNING", attempt=1, depends_on=[TASK_1])
        previous = state("RUNNING", [dependency, task(TASK_2, "READY", depends_on=[TASK_1])])
        proposed = state("RUNNING", [dependency, dependent])

        report = oracle.validate_transition(previous, proposed, empty_facts())

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("DEPENDENCY_NOT_DONE", {item["code"] for item in report["findings"]})

    def test_reviewer_blocked_verdict_authorizes_only_bound_blocked_state(self) -> None:
        verifying = task(TASK_1, "VERIFYING", attempt=1, candidate=CANDIDATE_1)
        previous = state("RUNNING", [verifying])
        blocked = copy.deepcopy(verifying)
        blocked["execution"].update(
            {
                "state": "BLOCKED",
                "review_verdict": "BLOCKED",
                "failure_class": "SPEC_BLOCKER",
                "failure_details": "frozen contract is contradictory",
            }
        )
        proposed = state("RUNNING", [blocked])
        facts = empty_facts()
        facts["reviews"] = [review(blocked, "BLOCKED")]

        accepted = oracle.validate_transition(previous, proposed, facts)
        facts["reviews"][0]["verdict"] = "PASS"
        rejected = oracle.validate_transition(previous, proposed, facts)

        self.assertEqual(accepted["status"], "PASS", accepted)
        self.assertEqual(rejected["status"], "BLOCKED")
        self.assertIn("REVIEW_VERDICT_MISMATCH", {item["code"] for item in rejected["findings"]})

    def test_candidate_binding_cannot_change_during_review_transition(self) -> None:
        verifying = task(TASK_1, "VERIFYING", attempt=1, candidate=CANDIDATE_1)
        previous = state("RUNNING", [verifying])
        rework = task(TASK_1, "REWORK", attempt=1, candidate=CANDIDATE_2, verdict="REWORK")
        proposed = state("RUNNING", [rework])
        facts = empty_facts()
        facts["reviews"] = [review(rework, "REWORK")]

        report = oracle.validate_transition(previous, proposed, facts)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("CANDIDATE_BINDING_MUTATED", {item["code"] for item in report["findings"]})

    def test_run_state_graph_and_cost_budget_fail_closed(self) -> None:
        planned_task = task(TASK_1, "PLANNED")
        previous = state("PLANNED", [planned_task])
        proposed = state("RUNNING", [copy.deepcopy(planned_task)])
        proposed["run"]["execution"]["cost_units_used"] = 11

        report = oracle.validate_transition(previous, proposed, empty_facts())

        codes = {item["code"] for item in report["findings"]}
        self.assertIn("RUN_TRANSITION_ILLEGAL", codes)
        self.assertIn("RUN_COST_BUDGET_EXHAUSTED", codes)

    def test_completion_rejects_wall_time_budget_exhaustion(self) -> None:
        candidate, facts = complete_candidate()
        facts["budget"]["wall_time_minutes_used"] = 121

        report = oracle.evaluate_completion(candidate, facts)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("WALL_TIME_BUDGET_EXHAUSTED", {item["code"] for item in report["findings"]})

    def test_malformed_inputs_fail_closed_without_exception(self) -> None:
        report = oracle.validate_transition([], {"run": {}, "tasks": "bad"}, None)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["transition_allowed"])


if __name__ == "__main__":
    unittest.main()
