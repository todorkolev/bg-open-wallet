from __future__ import annotations

import copy
import inspect
import json
import subprocess
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path


from automation.manager import core, facts
from automation.tests import test_readiness as readiness_cases
from tools.spec_bridge import compile_bootstrap_scope as bootstrap_compiler
from tools.spec_bridge import export_spec_snapshot as snapshot_exporter


RUN_ID = "BGOW-RUN-001"
TASK_ID = "BGOW-001"
ZERO_DIGEST = "sha256:" + "0" * 64


def canonical_digest(value: object) -> str:
    import hashlib

    encoded = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


@lru_cache(maxsize=1)
def schema_valid_snapshot() -> dict:
    """Build once through the sole canonical snapshot producer."""

    ref = "a" * 40
    value = snapshot_exporter.build_snapshot(
        snapshot_exporter.WorkingTreeReader(snapshot_exporter.ROOT),
        spec_ref=ref,
        baseline_ref=ref,
        assurance_policy_ref=ref,
    )
    value["sources"]["GOV-001-C01"] = {
        "ref": "spec_ref",
        "path": "docs/requirements/governance.md",
        "anchor": "gov-001-c01",
        "content_digest": "sha256:" + "1" * 64,
    }
    value["quality_gates"]["definition_of_ready"]["digest"] = (
        readiness_cases.GATE_CATALOG_DIGEST
    )
    baseline = next(
        item
        for item in value["baseline_artifacts"]
        if item["path"] == "baseline/versions.lock"
    )
    baseline["digest"] = readiness_cases.DIGEST_4
    value["snapshot_digest"] = canonical_digest(
        {key: item for key, item in value.items() if key != "snapshot_digest"}
    )
    return value


class CommittedFactsFixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._git("init", "-q")
        self._git("config", "user.name", "Manager Facts Test")
        self._git("config", "user.email", "manager-facts@example.invalid")

        self._write("packages/testkit/value.txt", "base\n")
        self._commit("base")
        self.base_commit = self._git("rev-parse", "HEAD").stdout.strip()

        self._write("packages/testkit/value.txt", "candidate\n")
        self._commit("candidate")
        self.candidate_commit = self._git("rev-parse", "HEAD").stdout.strip()

        self.qualification = {
            "schema_version": 1,
            "status": "UNQUALIFIED",
            "level": None,
            "environment_ref": None,
            "qualified_at": None,
            "evidence": [],
            "reason": "fixture",
        }
        self.runtime = {
            "schema_version": 1,
            "status": "UNSELECTED",
            "provider": None,
            "client_version": None,
            "model_policy_ref": None,
            "invocation_policy_ref": None,
            "reason": "fixture",
        }
        self.lock = {
            "schema_version": 1,
            "status": "LOCKED",
            "unlock_implementation": "NOT_IMPLEMENTED",
            "reason": "fixture",
        }
        self._write_json("automation/environment/qualification.json", self.qualification)
        self._write_json("automation/environment/runtime-selection.json", self.runtime)
        self._write_json("automation/environment/activation-lock.json", self.lock)
        source_schemas = Path(facts.__file__).resolve().parents[1] / "schemas"
        for schema_path in sorted(source_schemas.glob("*.schema.json")):
            self._write(
                f"automation/schemas/{schema_path.name}",
                schema_path.read_text(encoding="utf-8"),
            )
        backlog_schemas = Path(facts.__file__).resolve().parents[2] / "backlog/schemas"
        for name in (
            "bootstrap-plan.schema.json",
            "bootstrap-scope.schema.json",
            "spec-snapshot.schema.json",
        ):
            schema_path = backlog_schemas / name
            self._write(
                f"backlog/schemas/{name}",
                schema_path.read_text(encoding="utf-8"),
            )

        _minimal_snapshot, readiness_scope, self.task, _unused = (
            readiness_cases.bootstrap_fixture(unresolved_synthetic=True)
        )
        self.snapshot = copy.deepcopy(schema_valid_snapshot())
        self.snapshot_digest = self.snapshot["snapshot_digest"]
        self.task["immutable"]["spec_snapshot_digest"] = self.snapshot_digest
        self._write_json(
            f"backlog/snapshots/{self.snapshot_digest[7:]}.json", self.snapshot
        )

        obligation = copy.deepcopy(readiness_scope["obligations"][0])
        obligation["acceptance_checks"] = [{"id": "CHECK-001", "command": "true"}]
        self.plan = bootstrap_compiler.build_reviewed_plan(
            spec_snapshot_digest=self.snapshot_digest,
            obligations=[obligation],
            reviewer="Synthetic Test Reviewer",
            reviewed_at="2026-01-01T00:00:00Z",
        )
        self._write_json(
            f"backlog/bootstrap-plans/{self.plan['bootstrap_plan_digest'][7:]}.json",
            self.plan,
        )
        scope_material = {
            key: copy.deepcopy(self.plan[key])
            for key in (
                "schema_version",
                "kind",
                "scope_class",
                "authorizes_release",
                "bootstrap_plan_digest",
                "spec_snapshot_digest",
                "allowed_work_packages",
                "obligations",
            )
        }
        scope_material["kind"] = "bootstrap-scope"
        self.scope_digest = canonical_digest(scope_material)
        self.scope = {
            **scope_material,
            "status": "READY",
            "bootstrap_scope_digest": self.scope_digest,
            "blockers": [],
        }
        self._write_json(
            f"backlog/bootstrap-scopes/{self.scope_digest[7:]}.json", self.scope
        )

        self.task["immutable"].update(
            {
                "campaign_branch": "campaign/BGOW-RUN-001",
                "scope_digest": self.scope_digest,
                "verification_commands": ["true"],
                "evidence_outputs": ["synthetic-command-report"],
                "model_ref": "synthetic/fake",
            }
        )
        self.task["execution"].update(
            {
                "state": "VERIFYING",
                "attempt": 1,
                "attempt_id": f"{RUN_ID}/{TASK_ID}/1",
                "base_commit": self.base_commit,
                "branch": "task/BGOW-001/1",
                "candidate_commit": self.candidate_commit,
                "review_verdict": None,
                "integration_commit": None,
                "evidence": [],
                "failure_class": None,
                "failure_details": None,
            }
        )
        task_material = {
            "immutable": {
                key: value
                for key, value in self.task["immutable"].items()
                if key not in {"task_contract_digest", "manifest_digest"}
            },
            "body": "# Synthetic task\n",
        }
        self.task_digest = canonical_digest(task_material)
        self.task["immutable"]["task_contract_digest"] = self.task_digest

        self.readiness = readiness_cases.assessment(
            self.snapshot, self.scope, self.task
        )
        dor_003 = next(
            gate
            for gate in self.readiness["gate_results"]
            if gate["gate_id"] == "DOR-003"
        )
        command_ref = next(
            ref
            for ref in dor_003["evidence_refs"]
            if ref["kind"] == "VERIFICATION_COMMAND"
        )
        command_ref.update({"ref": "true", "digest": canonical_digest("true")})
        self.readiness["readiness_record_digest"] = readiness_cases.readiness.record_digest(
            self.readiness
        )
        self.task["execution"]["readiness_record_digest"] = self.readiness[
            "readiness_record_digest"
        ]
        self.readiness_digest = self.readiness["readiness_record_digest"]

        assignments = [{"obligation_id": "BOOT-001", "task_id": TASK_ID}]
        coverage_material = {
            "schema_version": 1,
            "scope_kind": "BOOTSTRAP",
            "scope_digest": self.scope_digest,
            "spec_snapshot_digest": self.snapshot_digest,
            "assignments": assignments,
        }
        self.coverage_digest = canonical_digest(coverage_material)
        self.run = self._run_contract()
        manifest_material = {
            key: value
            for key, value in self.run["manifest"].items()
            if key != "manifest_digest"
        }
        self.manifest_digest = canonical_digest(manifest_material)
        self.run["manifest"]["manifest_digest"] = self.manifest_digest
        self.task["immutable"]["manifest_digest"] = self.manifest_digest

        self.result = self._result_record(attempt=1)
        self.review = self._review_record()
        self.worker_evidence = self._evidence_record(
            "BGOW-EVIDENCE-001", "worker", "2026-01-01T00:00:10Z"
        )
        self.reviewer_evidence = self._evidence_record(
            "BGOW-EVIDENCE-002", "reviewer", "2026-01-01T00:00:30Z"
        )

        self._write_markdown("backlog/tasks/BGOW-001.md", self.task, "# Synthetic task\n")
        self._write_markdown("backlog/runs/BGOW-RUN-001.md", self.run, "# Synthetic run\n")
        self._write_json(
            f"backlog/records/{self.readiness_digest[7:]}.readiness.json",
            self.readiness,
        )
        self._write_json("backlog/records/current.result.json", self.result)
        self._write_json("backlog/records/current.review.json", self.review)
        self._write_json("backlog/records/worker.evidence.json", self.worker_evidence)
        self._write_json(
            "backlog/records/reviewer.evidence.json", self.reviewer_evidence
        )
        self._commit("committed control state")
        self.state_commit = self._git("rev-parse", "HEAD").stdout.strip()

    def _task_contract(self) -> dict:
        return {
            "schema_version": 4,
            "kind": "task",
            "immutable": {
                "id": TASK_ID,
                "run_id": RUN_ID,
                "campaign_branch": "campaign/BGOW-RUN-001",
                "manifest_digest": ZERO_DIGEST,
                "task_contract_digest": ZERO_DIGEST,
                "spec_snapshot_digest": self.snapshot_digest,
                "scope_kind": "BOOTSTRAP",
                "scope_digest": self.scope_digest,
                "work_package": "WP-00",
                "obligation_ids": ["BOOT-001"],
                "component_id": "PKG-TESTKIT",
                "referenced_ids": ["PKG-TESTKIT", "WP-00"],
                "requirement_ids": [],
                "acceptance_ids": [],
                "contract_ids": [],
                "control_ids": [],
                "whole_release_gate_ids": [],
                "enforced_disabled_capability_ids": [],
                "applicable_dor_ids": ["DOR-011", "DOR-012"],
                "applicable_dod_ids": ["DOD-001"],
                "depends_on": [],
                "inputs": [],
                "outputs": [],
                "blocking_decisions": [],
                "owned_paths": ["packages/testkit/**"],
                "forbidden_paths": ["backlog/**"],
                "verification_commands": ["true"],
                "evidence_outputs": [],
                "risk_class": "L1",
                "reviewer_role": "reviewer",
                "max_attempts": 3,
                "model_ref": "synthetic/fake",
            },
            "execution": {
                "state": "VERIFYING",
                "attempt": 1,
                "attempt_id": f"{RUN_ID}/{TASK_ID}/1",
                "base_commit": self.base_commit,
                "branch": "task/BGOW-001/1",
                "candidate_commit": self.candidate_commit,
                "review_verdict": None,
                "integration_commit": None,
                "readiness_record_digest": ZERO_DIGEST,
                "evidence": [],
                "failure_class": None,
                "failure_details": None,
            },
        }

    def _run_contract(self) -> dict:
        return {
            "schema_version": 4,
            "kind": "run",
            "manifest": {
                "run_id": RUN_ID,
                "generation": 1,
                "campaign_branch": "campaign/BGOW-RUN-001",
                "manifest_digest": "",
                "scope_kind": "BOOTSTRAP",
                "release_profile_id": None,
                "spec_snapshot_digest": self.snapshot_digest,
                "scope_digest": self.scope_digest,
                "coverage_digest": self.coverage_digest,
                "environment_qualification_digest": canonical_digest(
                    self.qualification
                ),
                "runtime_selection_digest": canonical_digest(self.runtime),
                "task_contract_digests": {TASK_ID: self.task_digest},
                "readiness_record_digests": {TASK_ID: self.readiness_digest},
                "task_ids": [TASK_ID],
                "required_qualification": "P0",
                "max_parallelism": 1,
                "max_attempts_total": 3,
                "max_wall_time_minutes": 60,
                "max_cost_units": 1,
            },
            "execution": {
                "state": "RUNNING",
                "activated_by": "synthetic-fixture",
                "activated_at": "2026-01-01T00:00:00Z",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": None,
                "final_commit": None,
                "attempts_used": 1,
                "cost_units_used": 0,
                "residual_tasks": [],
                "failure_class": None,
                "failure_details": None,
            },
        }

    def _readiness_record(self) -> dict:
        results = []
        for number in range(1, 13):
            results.append(
                {
                    "gate_id": f"DOR-{number:03d}",
                    "status": "PASS",
                    "evaluation_mode": "MECHANICAL",
                    "evidence_refs": [
                        {
                            "kind": "TASK_FIELD",
                            "ref": "immutable.owned_paths",
                            "digest": ZERO_DIGEST,
                        }
                    ],
                    "assertion": None,
                }
            )
        return {
            "schema_version": 1,
            "kind": "readiness-assessment",
            "readiness_record_digest": "",
            "readiness_record_id": "BGOW-READINESS-001",
            "run_id": RUN_ID,
            "task_id": TASK_ID,
            "task_contract_digest": self.task_digest,
            "spec_snapshot_digest": self.snapshot_digest,
            "scope_kind": "BOOTSTRAP",
            "scope_digest": self.scope_digest,
            "quality_gate_catalog_digest": ZERO_DIGEST,
            "assessed_by": "synthetic-fixture",
            "assessed_at": "2026-01-01T00:00:00Z",
            "gate_results": results,
            "verdict": "PASS",
        }

    def _binding(self, *, attempt: int = 1) -> dict:
        return {
            "run_id": RUN_ID,
            "task_id": TASK_ID,
            "attempt": attempt,
            "attempt_id": f"{RUN_ID}/{TASK_ID}/{attempt}",
            "task_contract_digest": self.task_digest,
            "spec_snapshot_digest": self.snapshot_digest,
            "scope_kind": "BOOTSTRAP",
            "scope_digest": self.scope_digest,
            "base_commit": self.base_commit,
            "candidate_commit": self.candidate_commit,
        }

    def _result_record(self, *, attempt: int) -> dict:
        return {
            "schema_version": 2,
            **self._binding(attempt=attempt),
            "changed_paths": ["packages/testkit/value.txt"],
            "verification": [
                {
                    "command": "true",
                    "exit_code": 0,
                    "evidence_record_id": "BGOW-EVIDENCE-001",
                }
            ],
            "evidence": ["BGOW-EVIDENCE-001"],
            "requested_outcome": "READY_FOR_REVIEW",
            "blocker": None,
            "created_at": "2026-01-01T00:00:20Z",
        }

    def _review_record(self) -> dict:
        return {
            "schema_version": 2,
            **self._binding(),
            "reviewer_role": "reviewer",
            "verdict": "PASS",
            "findings": [],
            "verification": [
                {
                    "command": "true",
                    "exit_code": 0,
                    "evidence_record_id": "BGOW-EVIDENCE-002",
                }
            ],
            "evidence": ["BGOW-EVIDENCE-002"],
            "reviewed_at": "2026-01-01T00:00:40Z",
        }

    def _evidence_record(self, record_id: str, producer: str, completed: str) -> dict:
        return {
            "schema_version": 2,
            "record_id": record_id,
            **self._binding(),
            "subject_commit": self.candidate_commit,
            "producer": producer,
            "command": "true",
            "working_directory": ".",
            "exit_code": 0,
            "stdout_digest": ZERO_DIGEST,
            "stderr_digest": ZERO_DIGEST,
            "artifact_digest": None,
            "started_at": "2026-01-01T00:00:01Z",
            "completed_at": completed,
        }

    def _task_done_gate(self) -> dict:
        return {
            "schema_version": 1,
            "kind": "task-done-gate",
            **self._binding(),
            "gate_id": "DOD-001",
            "subject_commit": self.candidate_commit,
            "status": "PASS",
            "evidence_ids": ["BGOW-EVIDENCE-001", "BGOW-EVIDENCE-002"],
            "evaluated_by": "synthetic-test-validator",
            "evaluated_at": "2026-01-01T00:00:50Z",
        }

    def _git(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=self.root,
            check=True,
            capture_output=True,
            text=True,
        )

    def _commit(self, message: str) -> None:
        self._git("add", "-A")
        self._git("commit", "-q", "-m", message)

    def _write(self, relative: str, content: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _write_json(self, relative: str, value: object) -> None:
        self._write(
            relative,
            json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        )

    def _write_markdown(self, relative: str, value: object, body: str) -> None:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
        self._write(relative, f"---\n{encoded}\n---\n\n{body}")

    def record_done_state(self, integration_commit: str) -> None:
        self.task["execution"].update(
            {
                "state": "DONE",
                "review_verdict": "PASS",
                "integration_commit": integration_commit,
                "evidence": ["BGOW-EVIDENCE-001", "BGOW-EVIDENCE-002"],
            }
        )
        self.run["execution"].update(
            {
                "state": "FINAL_VERIFYING",
                "final_commit": self.candidate_commit,
            }
        )
        self._write_markdown(
            "backlog/tasks/BGOW-001.md", self.task, "# Synthetic task\n"
        )
        self._write_markdown(
            "backlog/runs/BGOW-RUN-001.md", self.run, "# Synthetic run\n"
        )
        self._write_json("backlog/records/current.dod.json", self._task_done_gate())
        self._commit("record done state")
        self.state_commit = self._git("rev-parse", "HEAD").stdout.strip()

    def record_planned_state(self) -> None:
        self.task["execution"].update(
            {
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
            }
        )
        self.run["execution"].update(
            {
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
            }
        )
        self._write_markdown(
            "backlog/tasks/BGOW-001.md", self.task, "# Synthetic task\n"
        )
        self._write_markdown(
            "backlog/runs/BGOW-RUN-001.md", self.run, "# Synthetic run\n"
        )
        self._git(
            "rm",
            "backlog/records/current.result.json",
            "backlog/records/current.review.json",
            "backlog/records/worker.evidence.json",
            "backlog/records/reviewer.evidence.json",
        )
        self._commit("record planned state")
        self.state_commit = self._git("rev-parse", "HEAD").stdout.strip()

    def replace_readiness(self, record: dict) -> None:
        old_path = f"backlog/records/{self.readiness_digest[7:]}.readiness.json"
        record["readiness_record_digest"] = readiness_cases.readiness.record_digest(
            record
        )
        self.readiness = record
        self.readiness_digest = record["readiness_record_digest"]
        self.task["execution"]["readiness_record_digest"] = self.readiness_digest
        self.run["manifest"]["readiness_record_digests"][TASK_ID] = (
            self.readiness_digest
        )
        self.run["manifest"]["manifest_digest"] = canonical_digest(
            {
                key: value
                for key, value in self.run["manifest"].items()
                if key != "manifest_digest"
            }
        )
        self.task["immutable"]["manifest_digest"] = self.run["manifest"][
            "manifest_digest"
        ]
        self._git("rm", old_path)
        self._write_json(
            f"backlog/records/{self.readiness_digest[7:]}.readiness.json",
            self.readiness,
        )
        self._write_markdown(
            "backlog/tasks/BGOW-001.md", self.task, "# Synthetic task\n"
        )
        self._write_markdown(
            "backlog/runs/BGOW-RUN-001.md", self.run, "# Synthetic run\n"
        )
        self._commit("replace readiness record")
        self.state_commit = self._git("rev-parse", "HEAD").stdout.strip()


class ManagerCommittedFactsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        self.fixture = CommittedFactsFixture(self.repo)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def compose(self, commit: str = "HEAD") -> dict:
        return facts.compose_committed_facts(self.repo, RUN_ID, commit)

    def test_reads_exact_commit_and_ignores_dirty_forged_record(self) -> None:
        forged = copy.deepcopy(self.fixture.result)
        forged["candidate_commit"] = "f" * 40
        self.fixture._write_json("backlog/records/current.result.json", forged)
        dirty_schema = {
            "type": "object",
            "required": ["dirty_schema_must_not_apply"],
        }
        for name in ("result", "task", "readiness-assessment"):
            self.fixture._write_json(
                f"automation/schemas/{name}.schema.json", dirty_schema
            )

        report = self.compose()

        self.assertEqual(report["source_commit"], self.fixture.state_commit)
        self.assertEqual(
            report["facts"]["results"][0]["candidate_commit"],
            self.fixture.candidate_commit,
        )
        self.assertFalse(report["caller_fact_bundle_authenticated"])
        self.assertFalse(report["state_mutation_authorized"])
        provenance = {item["path"]: item for item in report["provenance"]}
        self.assertIn("automation/schemas/result.schema.json", provenance)

    def test_api_has_no_caller_fact_bundle_parameter(self) -> None:
        parameters = inspect.signature(facts.compose_committed_facts).parameters
        self.assertEqual(list(parameters), ["repo", "run_id", "commit"])
        with self.assertRaises(TypeError):
            facts.compose_committed_facts(  # type: ignore[call-arg]
                self.repo, RUN_ID, facts={"review": "PASS"}
            )

    def test_stale_attempt_is_reported_and_never_selected(self) -> None:
        stale = self.fixture._result_record(attempt=2)
        self.fixture._write_json("backlog/records/stale.result.json", stale)
        self.fixture._commit("retain stale record")

        report = self.compose()

        self.assertEqual(len(report["facts"]["results"]), 1)
        self.assertEqual(
            report["rejected_stale_records"],
            [
                {
                    "path": "backlog/records/stale.result.json",
                    "record_type": "result",
                    "reason": "STALE_ATTEMPT_REJECTED",
                    "task_id": TASK_ID,
                    "attempt": 2,
                    "attempt_id": f"{RUN_ID}/{TASK_ID}/2",
                    "candidate_commit": self.fixture.candidate_commit,
                }
            ],
        )

    def test_duplicate_exact_current_result_is_rejected(self) -> None:
        self.fixture._write_json(
            "backlog/records/duplicate.result.json", self.fixture.result
        )
        self.fixture._commit("duplicate exact result")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "duplicate repository-wide result"
        ):
            self.compose()

    def test_same_attempt_alternate_candidate_result_is_rejected_as_stale(self) -> None:
        duplicate = copy.deepcopy(self.fixture.result)
        duplicate["candidate_commit"] = self.fixture.base_commit
        duplicate["changed_paths"] = []
        self.fixture._write_json("backlog/records/conflicting.result.json", duplicate)
        self.fixture._commit("conflicting candidate for one attempt")

        report = self.compose()

        self.assertEqual(len(report["facts"]["results"]), 1)
        stale = [
            item
            for item in report["rejected_stale_records"]
            if item["path"] == "backlog/records/conflicting.result.json"
        ]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["reason"], "STALE_ATTEMPT_REJECTED")

    def test_same_attempt_alternate_candidate_review_is_rejected_as_stale(self) -> None:
        duplicate = copy.deepcopy(self.fixture.review)
        duplicate["candidate_commit"] = self.fixture.base_commit
        self.fixture._write_json("backlog/records/conflicting.review.json", duplicate)
        self.fixture._commit("conflicting review candidate for one attempt")

        report = self.compose()

        self.assertEqual(len(report["facts"]["reviews"]), 1)
        stale = [
            item
            for item in report["rejected_stale_records"]
            if item["path"] == "backlog/records/conflicting.review.json"
        ]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["reason"], "STALE_ATTEMPT_REJECTED")

    def test_missing_exact_current_evidence_is_rejected(self) -> None:
        self.fixture._git("rm", "backlog/records/worker.evidence.json")
        self.fixture._commit("remove required evidence")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "missing exact current evidence"
        ):
            self.compose()

    def test_verifying_without_current_result_is_rejected(self) -> None:
        self.fixture._git(
            "rm",
            "backlog/records/current.result.json",
            "backlog/records/current.review.json",
            "backlog/records/worker.evidence.json",
            "backlog/records/reviewer.evidence.json",
        )
        self.fixture._commit("remove exact current attempt facts")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "VERIFYING requires one exact current worker result"
        ):
            self.compose()

    def test_worker_result_is_validated_before_review_exists(self) -> None:
        forged = copy.deepcopy(self.fixture.result)
        forged["changed_paths"] = ["packages/testkit/forged.txt"]
        self.fixture._write_json("backlog/records/current.result.json", forged)
        self.fixture._git(
            "rm",
            "backlog/records/current.review.json",
            "backlog/records/reviewer.evidence.json",
        )
        self.fixture._commit("retain forged pre-review result")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "does not exactly equal the sorted Git diff"
        ):
            self.compose()

    def test_running_selects_and_validates_one_pending_candidate_result(self) -> None:
        self.fixture.task["execution"].update(
            {
                "state": "RUNNING",
                "candidate_commit": None,
                "review_verdict": None,
                "integration_commit": None,
                "evidence": [],
            }
        )
        self.fixture._write_markdown(
            "backlog/tasks/BGOW-001.md", self.fixture.task, "# Synthetic task\n"
        )
        self.fixture._git(
            "rm",
            "backlog/records/current.review.json",
            "backlog/records/reviewer.evidence.json",
        )
        self.fixture._commit("checkpoint pending worker result")

        report = self.compose()

        self.assertEqual(
            report["facts"]["results"][0]["candidate_commit"],
            self.fixture.candidate_commit,
        )
        self.assertEqual(
            report["execution_validation"][0]["status"],
            "WORKER_RESULT_FACTS_OK",
        )
        self.assertFalse(report["canonical_state_permitted"])

    def test_running_accepts_only_semantically_valid_blocking_result(self) -> None:
        self.fixture.task["execution"].update(
            {
                "state": "RUNNING",
                "candidate_commit": None,
                "review_verdict": None,
                "integration_commit": None,
                "evidence": [],
            }
        )
        blocker = copy.deepcopy(self.fixture.result)
        blocker.update(
            {
                "candidate_commit": self.fixture.base_commit,
                "changed_paths": [],
                "verification": [],
                "evidence": [],
                "requested_outcome": "BLOCKED",
                "blocker": {
                    "class": "environment",
                    "details": "required tool unavailable",
                },
            }
        )
        self.fixture._write_markdown(
            "backlog/tasks/BGOW-001.md", self.fixture.task, "# Synthetic task\n"
        )
        self.fixture._write_json("backlog/records/current.result.json", blocker)
        self.fixture._git(
            "rm",
            "backlog/records/current.review.json",
            "backlog/records/worker.evidence.json",
            "backlog/records/reviewer.evidence.json",
        )
        self.fixture._commit("record diagnostic blocking result")

        report = self.compose()

        statuses = {item["status"] for item in report["execution_validation"]}
        self.assertIn("BLOCKING_RESULT_FACTS_OK", statuses)
        self.assertFalse(report["canonical_state_permitted"])
        self.assertFalse(report["state_mutation_authorized"])

    def test_semantically_invalid_resealed_readiness_is_rejected(self) -> None:
        forged = copy.deepcopy(self.fixture.readiness)
        forged["gate_results"][0]["evidence_refs"][0]["digest"] = ZERO_DIGEST
        self.fixture.replace_readiness(forged)

        with self.assertRaisesRegex(
            facts.FactCompositionError, "semantic readiness replay failed"
        ):
            self.compose()

    def test_repository_wide_evidence_id_reuse_is_rejected(self) -> None:
        duplicate = copy.deepcopy(self.fixture.worker_evidence)
        self.fixture._write_json("backlog/records/duplicate.evidence.json", duplicate)
        self.fixture._commit("reuse evidence id in another run")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "duplicate repository-wide evidence record_id"
        ):
            self.compose()

    def test_orphan_record_for_unavailable_run_and_task_is_rejected(self) -> None:
        orphan = copy.deepcopy(self.fixture.worker_evidence)
        orphan.update(
            {
                "record_id": "BGOW-EVIDENCE-999",
                "run_id": "BGOW-RUN-999",
                "task_id": "BGOW-999",
                "attempt_id": "BGOW-RUN-999/BGOW-999/1",
            }
        )
        self.fixture._write_json("backlog/records/orphan.evidence.json", orphan)
        self.fixture._commit("record orphan durable evidence")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "references unavailable run"
        ):
            self.compose()

    def test_unknown_durable_record_extension_is_rejected(self) -> None:
        self.fixture._write("backlog/records/ignored.claim.txt", "PASS\n")
        self.fixture._commit("record unknown durable claim extension")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "unexpected durable record-state file"
        ):
            self.compose()

    def test_task_cannot_be_bound_by_another_run_manifest(self) -> None:
        other = copy.deepcopy(self.fixture.run)
        other["manifest"].update(
            {
                "run_id": "BGOW-RUN-999",
                "campaign_branch": "campaign/BGOW-RUN-999",
            }
        )
        other["manifest"]["manifest_digest"] = canonical_digest(
            {
                key: value
                for key, value in other["manifest"].items()
                if key != "manifest_digest"
            }
        )
        other["execution"].update(
            {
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
            }
        )
        self.fixture._write_markdown(
            "backlog/runs/BGOW-RUN-999.md", other, "# Conflicting run\n"
        )
        self.fixture._commit("bind task from another run")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "present in exactly one committed run"
        ):
            self.compose()

    def test_r0_policy_checks_every_committed_run_not_only_target(self) -> None:
        target = copy.deepcopy(self.fixture.run)
        target["execution"].update(
            {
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
            }
        )
        other = copy.deepcopy(target)
        other["execution"]["state"] = "RUNNING"

        findings = facts._r0_policy_findings(  # noqa: SLF001 - exact pure invariant
            runs={RUN_ID: target, "BGOW-RUN-999": other},
            tasks={},
            environment={
                "qualification": self.fixture.qualification,
                "runtime_selection": self.fixture.runtime,
                "activation_lock": self.fixture.lock,
            },
        )

        self.assertEqual(
            {finding["code"] for finding in findings},
            {"R0_RUN_STATE_FORBIDDEN"},
        )
        forbidden = next(
            finding
            for finding in findings
            if finding["code"] == "R0_RUN_STATE_FORBIDDEN"
        )
        self.assertIn("BGOW-RUN-999", forbidden["detail"])
        self.assertEqual(
            facts._operational_findings(  # noqa: SLF001 - exact pure limitation
                {RUN_ID: target, "BGOW-RUN-999": other}
            )[0]["code"],
            "MULTI_RUN_SEMANTIC_REPLAY_UNAVAILABLE",
        )

    def test_r0_environment_shape_rejects_added_authority_field(self) -> None:
        self.fixture.record_planned_state()
        self.fixture.runtime["activation_authorized"] = True
        self.fixture.run["manifest"]["runtime_selection_digest"] = canonical_digest(
            self.fixture.runtime
        )
        self.fixture.run["manifest"]["manifest_digest"] = canonical_digest(
            {
                key: value
                for key, value in self.fixture.run["manifest"].items()
                if key != "manifest_digest"
            }
        )
        self.fixture.task["immutable"]["manifest_digest"] = self.fixture.run[
            "manifest"
        ]["manifest_digest"]
        self.fixture._write_json(
            "automation/environment/runtime-selection.json", self.fixture.runtime
        )
        self.fixture._write_markdown(
            "backlog/tasks/BGOW-001.md", self.fixture.task, "# Synthetic task\n"
        )
        self.fixture._write_markdown(
            "backlog/runs/BGOW-RUN-001.md", self.fixture.run, "# Synthetic run\n"
        )
        self.fixture._commit("forge runtime authority field")

        report = self.compose()

        self.assertFalse(report["canonical_state_permitted"])
        self.assertIn(
            "R0_RUNTIME_RECORD_MALFORMED",
            {item["code"] for item in report["policy_findings"]},
        )

    def test_second_valid_planned_run_is_an_explicit_operational_blocker(self) -> None:
        self.fixture.record_planned_state()
        other_task = copy.deepcopy(self.fixture.task)
        other_task["immutable"].update(
            {
                "id": "BGOW-999",
                "run_id": "BGOW-RUN-999",
                "campaign_branch": "campaign/BGOW-RUN-999",
            }
        )
        other_task["immutable"]["task_contract_digest"] = canonical_digest(
            {
                "immutable": {
                    key: value
                    for key, value in other_task["immutable"].items()
                    if key not in {"task_contract_digest", "manifest_digest"}
                },
                "body": "# Synthetic task\n",
            }
        )
        other_run = copy.deepcopy(self.fixture.run)
        other_run["manifest"].update(
            {
                "run_id": "BGOW-RUN-999",
                "campaign_branch": "campaign/BGOW-RUN-999",
                "task_ids": ["BGOW-999"],
                "task_contract_digests": {
                    "BGOW-999": other_task["immutable"]["task_contract_digest"]
                },
                "readiness_record_digests": {
                    "BGOW-999": other_task["execution"]["readiness_record_digest"]
                },
            }
        )
        other_run["manifest"]["manifest_digest"] = canonical_digest(
            {
                key: value
                for key, value in other_run["manifest"].items()
                if key != "manifest_digest"
            }
        )
        other_task["immutable"]["manifest_digest"] = other_run["manifest"][
            "manifest_digest"
        ]
        self.fixture._write_markdown(
            "backlog/tasks/BGOW-999.md", other_task, "# Synthetic task\n"
        )
        self.fixture._write_markdown(
            "backlog/runs/BGOW-RUN-999.md", other_run, "# Synthetic run\n"
        )
        self.fixture._commit("add second valid planned run")

        composition = self.compose()
        reconciliation = core.reconcile_committed_run(self.repo, RUN_ID)

        self.assertTrue(composition["canonical_state_permitted"])
        self.assertFalse(composition["operational_reconciliation_permitted"])
        self.assertEqual(
            [item["code"] for item in composition["operational_findings"]],
            ["MULTI_RUN_SEMANTIC_REPLAY_UNAVAILABLE"],
        )
        self.assertEqual(reconciliation["status"], "BLOCKED")

    def test_r0_blocked_task_requires_canonical_nonblank_failure(self) -> None:
        task = copy.deepcopy(self.fixture.task)
        task["execution"].update(
            {
                "state": "BLOCKED",
                "attempt": 0,
                "attempt_id": None,
                "base_commit": None,
                "branch": None,
                "candidate_commit": None,
                "review_verdict": None,
                "integration_commit": None,
                "evidence": [],
                "failure_class": " ",
                "failure_details": " ",
            }
        )

        findings = facts._r0_policy_findings(  # noqa: SLF001 - exact pure invariant
            runs={RUN_ID: self.fixture.run},
            tasks={TASK_ID: task},
            environment={
                "qualification": self.fixture.qualification,
                "runtime_selection": self.fixture.runtime,
                "activation_lock": self.fixture.lock,
            },
        )

        self.assertIn(
            "R0_BLOCKED_TASK_FAILURE_MISSING",
            {item["code"] for item in findings},
        )

    def test_missing_exact_bootstrap_plan_is_rejected(self) -> None:
        self.fixture._git(
            "rm",
            f"backlog/bootstrap-plans/{self.fixture.plan['bootstrap_plan_digest'][7:]}.json",
        )
        self.fixture._commit("remove reviewed bootstrap plan")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "bootstrap-plans.*unavailable"
        ):
            self.compose()

    def test_scope_schema_rejects_unbound_authority_fields(self) -> None:
        forged = copy.deepcopy(self.fixture.scope)
        forged["forged_unbound_authority"] = True
        self.fixture._write_json(
            f"backlog/bootstrap-scopes/{self.fixture.scope_digest[7:]}.json",
            forged,
        )
        self.fixture._commit("forge unbound scope authority field")

        with self.assertRaisesRegex(
            facts.FactCompositionError,
            "schema bootstrap-scope: .*additional property is not allowed",
        ):
            self.compose()

    def test_obligations_are_derived_from_exact_scope(self) -> None:
        report = self.compose()

        self.assertEqual(report["facts"]["manifest_obligation_ids"], ["BOOT-001"])
        self.assertEqual(report["facts"]["required_whole_system_gate_ids"], [])
        self.assertEqual(report["facts"]["spec_snapshots"], [self.fixture.snapshot])
        self.assertEqual(report["facts"]["scopes"], [self.fixture.scope])
        self.assertEqual(
            report["facts"]["readiness_records"], [self.fixture.readiness]
        )
        self.assertEqual(
            report["scope"]["assignments"],
            [{"obligation_id": "BOOT-001", "task_id": TASK_ID}],
        )

    def test_composition_digest_and_provenance_are_deterministic(self) -> None:
        first = self.compose()
        second = self.compose(self.fixture.state_commit)

        self.assertEqual(first["composition_digest"], second["composition_digest"])
        self.assertEqual(first["provenance"], second["provenance"])
        paths = [item["path"] for item in first["provenance"]]
        self.assertEqual(paths, sorted(paths))
        self.assertIn("backlog/runs/BGOW-RUN-001.md", paths)
        self.assertTrue(all(item["blob_id"] for item in first["provenance"]))

    def test_integration_and_final_ancestry_are_derived_from_git(self) -> None:
        self.fixture.record_done_state(self.fixture.candidate_commit)

        report = self.compose()

        self.assertEqual(
            report["facts"]["integrations"][0]["integration_commit"],
            self.fixture.candidate_commit,
        )
        self.assertEqual(
            report["facts"]["final_commit_ancestors"],
            [self.fixture.candidate_commit],
        )

    def test_unavailable_integration_commit_fails_closed(self) -> None:
        self.fixture.record_done_state("f" * 40)

        with self.assertRaisesRegex(
            facts.FactCompositionError, "integration.*(?:unavailable|does not exist)"
        ):
            self.compose()

    def test_task_dod_gate_only_evidence_receives_full_semantic_validation(self) -> None:
        self.fixture.record_done_state(self.fixture.candidate_commit)
        gate_evidence = self.fixture._evidence_record(
            "BGOW-EVIDENCE-999", "validator", "2026-01-01T00:00:45Z"
        )
        gate_evidence["command"] = " "
        gate = self.fixture._task_done_gate()
        gate["evidence_ids"] = ["BGOW-EVIDENCE-999"]
        self.fixture._write_json("backlog/records/gate-only.evidence.json", gate_evidence)
        self.fixture._write_json("backlog/records/current.dod.json", gate)
        self.fixture._commit("record malformed gate-only evidence")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "task DoD facts: .*command is not canonical"
        ):
            self.compose()

    def test_task_dod_gate_must_be_green_and_bound_to_accepted_subject(self) -> None:
        self.fixture.record_done_state(self.fixture.candidate_commit)
        gate = self.fixture._task_done_gate()
        gate["status"] = "FAIL"
        self.fixture._write_json("backlog/records/current.dod.json", gate)
        self.fixture._commit("record failing task DoD gate")

        with self.assertRaisesRegex(facts.FactCompositionError, "is not PASS"):
            self.compose()

    def test_done_without_exact_independent_review_is_rejected(self) -> None:
        self.fixture.record_done_state(self.fixture.candidate_commit)
        self.fixture._git(
            "rm",
            "backlog/records/current.review.json",
            "backlog/records/reviewer.evidence.json",
        )
        self.fixture._commit("remove accepted review")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "DONE requires one exact current independent review"
        ):
            self.compose()

    def test_divergent_final_commit_is_rejected(self) -> None:
        branch = self.fixture._git("branch", "--show-current").stdout.strip()
        self.fixture._git("checkout", "-q", "-b", "divergent", self.fixture.base_commit)
        self.fixture._write("divergent.txt", "not durable manager state\n")
        self.fixture._commit("divergent final")
        divergent = self.fixture._git("rev-parse", "HEAD").stdout.strip()
        self.fixture._git("checkout", "-q", branch)
        self.fixture.record_done_state(self.fixture.candidate_commit)
        self.fixture.run["execution"]["final_commit"] = divergent
        self.fixture._write_markdown(
            "backlog/runs/BGOW-RUN-001.md", self.fixture.run, "# Synthetic run\n"
        )
        self.fixture._commit("record divergent final")

        with self.assertRaisesRegex(
            facts.FactCompositionError, "final_commit is not an ancestor"
        ):
            self.compose()


if __name__ == "__main__":
    unittest.main()
