#!/usr/bin/env python3
"""Temp-Git-repository tests for exact execution-fact validation."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import execution_facts  # noqa: E402


RUN_ID = "BGOW-RUN-001"
TASK_ID = "BGOW-001"
ATTEMPT_ID = f"{RUN_ID}/{TASK_ID}/1"
TASK_DIGEST = "sha256:" + "1" * 64
SNAPSHOT_DIGEST = "sha256:" + "2" * 64
SCOPE_DIGEST = "sha256:" + "3" * 64
EMPTY_DIGEST = "sha256:" + "0" * 64
COMMAND = "python -m unittest"


class ExecutionFactsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name).resolve()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Execution Facts Test")
        self.git("config", "user.email", "facts@example.invalid")

        source = self.repo / "components/example/base.txt"
        source.parent.mkdir(parents=True)
        source.write_text("base\n", encoding="utf-8")
        self.git("add", "components/example/base.txt")
        self.git("commit", "-q", "-m", "test: base")
        self.base = self.git("rev-parse", "HEAD")

        feature = self.repo / "components/example/feature.txt"
        feature.write_text("candidate\n", encoding="utf-8")
        self.git("add", "components/example/feature.txt")
        self.git("commit", "-q", "-m", "feat: candidate")
        self.candidate = self.git("rev-parse", "HEAD")

        self.task = self.make_task()
        self.result = self.make_result()
        self.review = self.make_review()
        self.evidence = [
            self.make_evidence(
                "BGOW-EVIDENCE-001",
                producer="worker",
                started_at="2026-01-01T00:00:00Z",
                completed_at="2026-01-01T00:00:10Z",
            ),
            self.make_evidence(
                "BGOW-EVIDENCE-002",
                producer="reviewer",
                started_at="2026-01-01T00:00:30Z",
                completed_at="2026-01-01T00:00:40Z",
            ),
        ]

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def git(self, *arguments: str) -> str:
        environment = dict(os.environ)
        environment["GIT_CONFIG_NOSYSTEM"] = "1"
        result = subprocess.run(
            ["git", *arguments],
            cwd=self.repo,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            self.fail(
                f"git {' '.join(arguments)} failed ({result.returncode}): "
                f"{result.stderr or result.stdout}"
            )
        return result.stdout.strip()

    def make_task(self) -> dict:
        return {
            "schema_version": 4,
            "kind": "task",
            "immutable": {
                "id": TASK_ID,
                "run_id": RUN_ID,
                "task_contract_digest": TASK_DIGEST,
                "spec_snapshot_digest": SNAPSHOT_DIGEST,
                "scope_kind": "BOOTSTRAP",
                "scope_digest": SCOPE_DIGEST,
                "owned_paths": ["components/example/**"],
                "forbidden_paths": [],
                "verification_commands": [COMMAND],
                "reviewer_role": "reviewer",
            },
            "execution": {
                "state": "VERIFYING",
                "attempt": 1,
                "attempt_id": ATTEMPT_ID,
                "base_commit": self.base,
                "candidate_commit": self.candidate,
                "review_verdict": None,
                "evidence": [],
            },
        }

    def common_binding(self) -> dict:
        return {
            "run_id": RUN_ID,
            "task_id": TASK_ID,
            "attempt": 1,
            "attempt_id": ATTEMPT_ID,
            "task_contract_digest": TASK_DIGEST,
            "spec_snapshot_digest": SNAPSHOT_DIGEST,
            "scope_kind": "BOOTSTRAP",
            "scope_digest": SCOPE_DIGEST,
            "base_commit": self.base,
            "candidate_commit": self.candidate,
        }

    def make_result(self) -> dict:
        return {
            "schema_version": 2,
            **self.common_binding(),
            "changed_paths": ["components/example/feature.txt"],
            "verification": [
                {
                    "command": COMMAND,
                    "exit_code": 0,
                    "evidence_record_id": "BGOW-EVIDENCE-001",
                }
            ],
            "evidence": ["BGOW-EVIDENCE-001"],
            "requested_outcome": "READY_FOR_REVIEW",
            "blocker": None,
            "created_at": "2026-01-01T00:00:20Z",
        }

    def make_review(self) -> dict:
        return {
            "schema_version": 2,
            **self.common_binding(),
            "reviewer_role": "reviewer",
            "verdict": "PASS",
            "findings": [],
            "verification": [
                {
                    "command": COMMAND,
                    "exit_code": 0,
                    "evidence_record_id": "BGOW-EVIDENCE-002",
                }
            ],
            "evidence": ["BGOW-EVIDENCE-002"],
            "reviewed_at": "2026-01-01T00:00:50Z",
        }

    def make_evidence(
        self,
        record_id: str,
        *,
        producer: str,
        started_at: str,
        completed_at: str,
    ) -> dict:
        return {
            "schema_version": 2,
            "record_id": record_id,
            **self.common_binding(),
            "subject_commit": self.candidate,
            "producer": producer,
            "command": COMMAND,
            "working_directory": ".",
            "exit_code": 0,
            "stdout_digest": EMPTY_DIGEST,
            "stderr_digest": EMPTY_DIGEST,
            "artifact_digest": None,
            "started_at": started_at,
            "completed_at": completed_at,
        }

    def update_candidate(self, candidate: str, changed_paths: list[str]) -> None:
        self.candidate = candidate
        self.task["execution"]["candidate_commit"] = candidate
        self.result["candidate_commit"] = candidate
        self.result["changed_paths"] = sorted(changed_paths)
        self.review["candidate_commit"] = candidate
        for record in self.evidence:
            record["candidate_commit"] = candidate
            record["subject_commit"] = candidate

    def validate(self) -> dict:
        return execution_facts.validate_execution_facts(
            repo=self.repo,
            task=self.task,
            result=self.result,
            review=self.review,
            evidence=self.evidence,
        )

    def validate_worker_result(self, evidence: list[dict] | None = None) -> dict:
        return execution_facts.validate_worker_result_facts(
            repo=self.repo,
            task=self.task,
            result=self.result,
            evidence=[self.evidence[0]] if evidence is None else evidence,
        )

    def validate_blocking_result(self, evidence: list[dict] | None = None) -> dict:
        return execution_facts.validate_blocking_result_facts(
            repo=self.repo,
            task=self.task,
            result=self.result,
            evidence=[] if evidence is None else evidence,
        )

    def prepare_no_change_blocker(self) -> None:
        self.task["execution"]["candidate_commit"] = self.base
        self.result.update(
            {
                "candidate_commit": self.base,
                "changed_paths": [],
                "verification": [],
                "evidence": [],
                "requested_outcome": "BLOCKED",
                "blocker": {
                    "class": "environment",
                    "details": "required tool is unavailable",
                },
            }
        )

    def write_fact_files(self) -> tuple[Path, Path, Path, list[str]]:
        facts = self.repo / ".qualification-facts"
        facts.mkdir()
        task_path = facts / "task.md"
        task_path.write_text(
            "---\n"
            + json.dumps(self.task, sort_keys=True)
            + "\n---\n\n# Qualification task\n",
            encoding="utf-8",
        )
        result_path = facts / "result.json"
        result_path.write_text(json.dumps(self.result), encoding="utf-8")
        review_path = facts / "review.json"
        review_path.write_text(json.dumps(self.review), encoding="utf-8")
        evidence_paths: list[str] = []
        for index, value in enumerate(self.evidence, start=1):
            path = facts / f"evidence-{index}.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            evidence_paths.append(str(path))
        return task_path, result_path, review_path, evidence_paths

    def test_passes_exact_candidate_without_writing_repository_state(self) -> None:
        before = self.git("status", "--porcelain=v1", "--untracked-files=all")

        summary = self.validate()

        after = self.git("status", "--porcelain=v1", "--untracked-files=all")
        self.assertEqual(summary["status"], "EXECUTION_FACTS_OK")
        self.assertEqual(summary["candidate_commit"], self.candidate)
        self.assertEqual(summary["review_verdict"], "PASS")
        self.assertFalse(summary["activation_authorized"])
        self.assertFalse(summary["writes_performed"])
        self.assertEqual(before, after)

    def test_worker_result_boundary_passes_without_independent_review(self) -> None:
        before = self.git("status", "--porcelain=v1", "--untracked-files=all")

        summary = self.validate_worker_result()

        self.assertEqual(summary["status"], "WORKER_RESULT_FACTS_OK")
        self.assertEqual(summary["attempt_id"], ATTEMPT_ID)
        self.assertEqual(summary["candidate_commit"], self.candidate)
        self.assertEqual(summary["evidence_record_ids"], ["BGOW-EVIDENCE-001"])
        self.assertFalse(summary["independent_review_validated"])
        self.assertFalse(summary["durable_fact_composition_authorized"])
        self.assertFalse(summary["writes_performed"])
        self.assertEqual(
            before,
            self.git("status", "--porcelain=v1", "--untracked-files=all"),
        )

    def test_explicit_pinned_schema_set_cannot_fall_back_to_checkout(self) -> None:
        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "exact pinned schema is unavailable",
        ):
            execution_facts.validate_worker_result_facts(
                repo=self.repo,
                task=self.task,
                result=self.result,
                evidence=[self.evidence[0]],
                schemas={},
            )

    def test_partial_promisor_repository_is_rejected_before_fact_queries(self) -> None:
        self.git("config", "extensions.partialClone", "origin")

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "partial/promisor repositories are forbidden",
        ):
            self.validate()

    def test_worker_result_boundary_rejects_stale_attempt_binding(self) -> None:
        self.result["attempt"] = 2
        self.result["attempt_id"] = f"{RUN_ID}/{TASK_ID}/2"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "result.attempt is not bound to the exact current attempt",
        ):
            self.validate_worker_result()

    def test_worker_result_boundary_rejects_forged_git_diff(self) -> None:
        self.result["changed_paths"] = ["components/example/forged.txt"]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "does not exactly equal the sorted Git diff",
        ):
            self.validate_worker_result()

    def test_worker_result_boundary_rejects_missing_frozen_command(self) -> None:
        self.result["verification"] = []

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "missing frozen verification command",
        ):
            self.validate_worker_result()

    def test_worker_result_boundary_rejects_nonpassing_ready_result(self) -> None:
        self.result["verification"][0]["exit_code"] = 1
        self.evidence[0]["exit_code"] = 1

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "READY_FOR_REVIEW requires every verification claim to pass",
        ):
            self.validate_worker_result()

    def test_worker_result_boundary_rejects_missing_and_extra_evidence(self) -> None:
        with self.subTest(case="missing"):
            with self.assertRaisesRegex(
                execution_facts.ExecutionFactsError,
                "at least one exact command record is required",
            ):
                self.validate_worker_result([])

        with self.subTest(case="extra-reviewer-record"):
            with self.assertRaisesRegex(
                execution_facts.ExecutionFactsError,
                "not part of the exact worker result fact set",
            ):
                self.validate_worker_result(self.evidence)

    def test_worker_result_boundary_rejects_inconsistent_evidence_timing(self) -> None:
        self.evidence[0]["completed_at"] = "2026-01-01T00:00:30Z"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "result.created_at precedes completion of its evidence",
        ):
            self.validate_worker_result()

    def test_worker_result_boundary_rejects_blocked_outcome_as_candidate(self) -> None:
        self.result["requested_outcome"] = "BLOCKED"
        self.result["blocker"] = {"class": "environment", "details": "tool unavailable"}

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "candidate validation requires READY_FOR_REVIEW and blocker null",
        ):
            self.validate_worker_result()

    def test_blocking_result_accepts_exact_no_change_diagnostic_without_authority(self) -> None:
        self.prepare_no_change_blocker()

        summary = self.validate_blocking_result()

        self.assertEqual(summary["status"], "BLOCKING_RESULT_FACTS_OK")
        self.assertEqual(summary["candidate_commit"], self.base)
        self.assertEqual(summary["changed_paths"], [])
        self.assertEqual(summary["evidence_record_ids"], [])
        self.assertFalse(summary["independent_review_validated"])
        self.assertFalse(summary["state_mutation_authorized"])
        self.assertFalse(summary["writes_performed"])

    def test_blocking_result_checks_any_partial_command_and_evidence_claim(self) -> None:
        self.prepare_no_change_blocker()
        partial = copy.deepcopy(self.evidence[0])
        partial.update(
            {
                "candidate_commit": self.base,
                "subject_commit": self.base,
                "exit_code": 17,
            }
        )
        self.result["verification"] = [
            {
                "command": COMMAND,
                "exit_code": 17,
                "evidence_record_id": "BGOW-EVIDENCE-001",
            }
        ]
        self.result["evidence"] = ["BGOW-EVIDENCE-001"]

        summary = self.validate_blocking_result([partial])

        self.assertEqual(summary["status"], "BLOCKING_RESULT_FACTS_OK")
        self.assertEqual(summary["evidence_record_ids"], ["BGOW-EVIDENCE-001"])

    def test_blocking_result_rejects_unknown_command_and_missing_evidence(self) -> None:
        self.prepare_no_change_blocker()
        self.result["verification"] = [
            {
                "command": "unfrozen command",
                "exit_code": 1,
                "evidence_record_id": "BGOW-EVIDENCE-001",
            }
        ]
        self.result["evidence"] = ["BGOW-EVIDENCE-001"]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "outside the frozen task",
        ):
            self.validate_blocking_result()

        self.result["verification"][0]["command"] = COMMAND
        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "references missing evidence",
        ):
            self.validate_blocking_result()

    def test_accepts_legacy_release_scope_task_but_records_generic_binding(self) -> None:
        self.task["schema_version"] = 3
        immutable = self.task["immutable"]
        immutable.pop("scope_kind")
        immutable.pop("scope_digest")
        immutable["release_scope_digest"] = SCOPE_DIGEST
        for record in [self.result, self.review, *self.evidence]:
            record["scope_kind"] = "RELEASE"

        summary = self.validate()

        self.assertEqual(summary["status"], "EXECUTION_FACTS_OK")

    def test_read_only_cli_accepts_pinned_regular_files(self) -> None:
        task_path, result_path, review_path, evidence_paths = self.write_fact_files()
        before = self.git("status", "--porcelain=v1", "--untracked-files=all")
        stdout = io.StringIO()
        stderr = io.StringIO()
        arguments = [
            "--repo",
            str(self.repo),
            "--task",
            str(task_path),
            "--result",
            str(result_path),
            "--review",
            str(review_path),
        ]
        for path in evidence_paths:
            arguments.extend(["--evidence", path])

        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = execution_facts.main(arguments)

        self.assertEqual(exit_code, 0, stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(json.loads(stdout.getvalue())["status"], "EXECUTION_FACTS_OK")
        self.assertEqual(
            before,
            self.git("status", "--porcelain=v1", "--untracked-files=all"),
        )

    def test_rejects_stale_worker_attempt(self) -> None:
        self.result["attempt"] = 2
        self.result["attempt_id"] = f"{RUN_ID}/{TASK_ID}/2"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "result.attempt is not bound to the exact current attempt",
        ):
            self.validate()

    def test_rejects_reviewer_bound_to_another_candidate(self) -> None:
        self.review["candidate_commit"] = self.base

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "review.candidate_commit is not bound to the exact current attempt",
        ):
            self.validate()

    def test_rejects_forged_changed_paths(self) -> None:
        self.result["changed_paths"] = [
            "components/example/feature.txt",
            "components/example/forged.txt",
        ]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "does not exactly equal the sorted Git diff",
        ):
            self.validate()

    def test_rejects_nonexistent_candidate_commit(self) -> None:
        missing = "f" * 40
        self.update_candidate(missing, ["components/example/feature.txt"])

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "does not exist as a commit object",
        ):
            self.validate()

    def test_rejects_candidate_that_does_not_descend_from_exact_base(self) -> None:
        tree = self.git("rev-parse", f"{self.candidate}^{{tree}}")
        environment = dict(os.environ)
        environment.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Execution Facts Test",
                "GIT_AUTHOR_EMAIL": "facts@example.invalid",
                "GIT_COMMITTER_NAME": "Execution Facts Test",
                "GIT_COMMITTER_EMAIL": "facts@example.invalid",
            }
        )
        created = subprocess.run(
            ["git", "commit-tree", tree],
            cwd=self.repo,
            env=environment,
            input="test: unrelated\n",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        # A repository-local replace ref must not be able to forge ancestry.
        self.git("replace", created, self.candidate)
        self.update_candidate(created, ["components/example/feature.txt"])

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "does not descend from the exact base_commit",
        ):
            self.validate()

    def test_rejects_forbidden_changed_path(self) -> None:
        self.task["immutable"]["forbidden_paths"] = [
            "components/example/feature.txt"
        ]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "matches forbidden scope",
        ):
            self.validate()

    def test_rejects_changed_path_outside_owned_scope(self) -> None:
        self.task["immutable"]["owned_paths"] = ["components/other/**"]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "outside owned_paths",
        ):
            self.validate()

    def test_rejects_protected_owned_scope_before_trusting_diff(self) -> None:
        self.task["immutable"]["owned_paths"] = ["automation/**"]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "overlaps protected scope",
        ):
            self.validate()

    def test_rejects_candidate_symlink_even_inside_owned_scope(self) -> None:
        link = self.repo / "components/example/outside-link"
        try:
            link.symlink_to("../../../outside")
        except OSError as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")
        self.git("add", "components/example/outside-link")
        self.git("commit", "-q", "-m", "test: add symlink")
        candidate = self.git("rev-parse", "HEAD")
        self.update_candidate(
            candidate,
            [
                "components/example/feature.txt",
                "components/example/outside-link",
            ],
        )

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "is a symlink in the candidate tree",
        ):
            self.validate()

    def test_rejects_evidence_bound_to_another_subject_commit(self) -> None:
        self.evidence[0]["subject_commit"] = self.base

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "subject_commit is not the exact candidate_commit",
        ):
            self.validate()

    def test_rejects_command_metadata_that_differs_from_claim(self) -> None:
        self.evidence[0]["command"] = "python -m unittest --failfast"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "command differs from verification claim",
        ):
            self.validate()

    def test_rejects_invalid_calendar_timestamp(self) -> None:
        self.evidence[0]["completed_at"] = "2026-02-30T00:00:10Z"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "invalid calendar timestamp",
        ):
            self.validate()

    def test_rejects_noncanonical_ids_shas_digests_timestamps_and_paths(self) -> None:
        mutations = (
            ("run id", lambda result, _review, _evidence: result.__setitem__("run_id", "BGOW-RUN-1")),
            (
                "digest",
                lambda result, _review, _evidence: result.__setitem__(
                    "task_contract_digest", "sha256:" + "A" * 64
                ),
            ),
            (
                "sha",
                lambda _result, review, _evidence: review.__setitem__(
                    "base_commit", "A" * 40
                ),
            ),
            (
                "path",
                lambda result, _review, _evidence: result.__setitem__(
                    "changed_paths", ["../escape"]
                ),
            ),
            (
                "timestamp",
                lambda _result, _review, evidence: evidence[0].__setitem__(
                    "started_at", "2026-01-01T00:00:00+00:00"
                ),
            ),
            (
                "evidence id",
                lambda _result, _review, evidence: evidence[0].__setitem__(
                    "record_id", "evidence-1"
                ),
            ),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                result = copy.deepcopy(self.result)
                review = copy.deepcopy(self.review)
                evidence = copy.deepcopy(self.evidence)
                mutate(result, review, evidence)
                with self.assertRaises(execution_facts.ExecutionFactsError):
                    execution_facts.validate_execution_facts(
                        repo=self.repo,
                        task=self.task,
                        result=result,
                        review=review,
                        evidence=evidence,
                    )

    def test_rejects_nonexistent_candidate_working_directory(self) -> None:
        self.evidence[0]["working_directory"] = "components/missing"

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "is not a directory in the exact candidate tree",
        ):
            self.validate()

    def test_foreign_git_object_database_cannot_substitute_candidate_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            foreign = Path(directory).resolve()

            def foreign_git(*arguments: str) -> str:
                result = subprocess.run(
                    ["git", *arguments],
                    cwd=foreign,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                return result.stdout.strip()

            foreign_git("init", "-q", "-b", "main")
            foreign_git("config", "user.name", "Foreign Object Test")
            foreign_git("config", "user.email", "foreign@example.invalid")
            source = foreign / "components/example/base.txt"
            source.parent.mkdir(parents=True)
            source.write_text("foreign base\n", encoding="utf-8")
            foreign_git("add", "components/example/base.txt")
            foreign_git("commit", "-q", "-m", "test: foreign base")
            foreign_base = foreign_git("rev-parse", "HEAD")
            feature = foreign / "components/example/feature.txt"
            feature.write_text("foreign candidate\n", encoding="utf-8")
            foreign_git("add", "components/example/feature.txt")
            foreign_git("commit", "-q", "-m", "test: foreign candidate")
            foreign_candidate = foreign_git("rev-parse", "HEAD")
            hostile = {"GIT_OBJECT_DIRECTORY": str(foreign / ".git/objects")}

            with mock.patch.dict(os.environ, hostile, clear=False):
                self.assertEqual(self.validate()["candidate_commit"], self.candidate)

                self.task["execution"]["base_commit"] = foreign_base
                self.task["execution"]["candidate_commit"] = foreign_candidate
                for record in (self.result, self.review, *self.evidence):
                    record["base_commit"] = foreign_base
                    record["candidate_commit"] = foreign_candidate
                for record in self.evidence:
                    record["subject_commit"] = foreign_candidate

                with self.assertRaisesRegex(
                    execution_facts.ExecutionFactsError,
                    "base_commit .* does not exist as a commit object",
                ):
                    self.validate()

    def test_git_graft_file_cannot_forge_candidate_ancestry(self) -> None:
        candidate_tree = self.git("rev-parse", f"{self.candidate}^{{tree}}")
        unrelated_candidate = self.git(
            "commit-tree",
            candidate_tree,
            "-m",
            "test: unrelated candidate",
        )
        graft_file = self.repo / "hostile-grafts"
        graft_file.write_text(
            f"{unrelated_candidate} {self.base}\n",
            encoding="utf-8",
        )
        hostile_environment = dict(os.environ)
        hostile_environment["GIT_GRAFT_FILE"] = str(graft_file)
        forged = subprocess.run(
            ["git", "merge-base", "--is-ancestor", self.base, unrelated_candidate],
            cwd=self.repo,
            env=hostile_environment,
            check=False,
            capture_output=True,
        )
        self.assertEqual(forged.returncode, 0, forged.stderr)
        self.update_candidate(
            unrelated_candidate,
            ["components/example/feature.txt"],
        )

        with mock.patch.dict(
            os.environ,
            {"GIT_GRAFT_FILE": str(graft_file)},
            clear=False,
        ):
            with self.assertRaisesRegex(
                execution_facts.ExecutionFactsError,
                "candidate_commit does not descend from the exact base_commit",
            ):
                self.validate()

    def test_rejects_symlinked_record_input(self) -> None:
        task_path, result_path, review_path, evidence_paths = self.write_fact_files()
        linked_result = result_path.parent / "linked-result.json"
        try:
            linked_result.symlink_to(result_path.name)
        except OSError as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "input is not a regular file",
        ):
            execution_facts.validate_files(
                repo=self.repo,
                task_path=str(task_path),
                result_path=str(linked_result),
                review_path=str(review_path),
                evidence_paths=evidence_paths,
            )

    def test_rejects_done_task_with_different_accepted_evidence_set(self) -> None:
        task = copy.deepcopy(self.task)
        task["execution"]["state"] = "DONE"
        task["execution"]["review_verdict"] = "PASS"
        task["execution"]["evidence"] = ["BGOW-EVIDENCE-001"]

        with self.assertRaisesRegex(
            execution_facts.ExecutionFactsError,
            "does not exactly bind the accepted evidence records",
        ):
            execution_facts.validate_execution_facts(
                repo=self.repo,
                task=task,
                result=self.result,
                review=self.review,
                evidence=self.evidence,
            )


if __name__ == "__main__":
    unittest.main()
