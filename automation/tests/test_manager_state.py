from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from automation.manager import facts, state
from automation.manager.repository import acquire_manager_lock
from automation.tests.test_manager_facts import (
    RUN_ID,
    TASK_ID,
    CommittedFactsFixture,
)


class ManagerStateBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        self.fixture = CommittedFactsFixture(self.repo)
        self.fixture.record_planned_state()
        self.composition = facts.compose_committed_facts(self.repo, RUN_ID)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_proposal_is_deterministic_and_exact_state_bound(self) -> None:
        first = state.build_proposal(self.composition, self.composition["state"])
        second = state.build_proposal(self.composition, self.composition["state"])

        self.assertEqual(first, second)
        self.assertEqual(first.source_commit, self.fixture.state_commit)
        self.assertEqual(
            first.previous_state_digest,
            state.canonical_digest(self.composition["state"]),
        )

    def test_diagnostic_pass_never_grants_mutation_authority(self) -> None:
        proposal = state.build_proposal(self.composition, self.composition["state"])

        report = state.evaluate_proposal(self.composition, proposal)

        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["transition_allowed"])
        self.assertFalse(report["canonical_record_provenance_verified"])
        self.assertFalse(report["caller_validation_report_accepted"])
        self.assertFalse(report["state_mutation_authorized"])
        self.assertFalse(report["writes_performed"])

    def test_caller_supplied_pass_is_not_an_api_input(self) -> None:
        proposal = state.build_proposal(self.composition, self.composition["state"])

        with self.assertRaises(TypeError):
            state.attempt_locked_write(  # type: ignore[call-arg]
                repo=self.repo,
                proposal=proposal,
                validation_report={"status": "PASS", "transition_allowed": True},
            )

    def test_locked_write_recomposes_and_always_refuses_r0(self) -> None:
        proposal = state.build_proposal(self.composition, self.composition["state"])
        before = self.fixture._git("status", "--porcelain").stdout

        report = state.attempt_locked_write(repo=self.repo, proposal=proposal)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn(
            "AUTHENTICATED_MUTATION_PATH_NOT_IMPLEMENTED",
            {item["code"] for item in report["blockers"]},
        )
        self.assertFalse(report["checkpoint_created"])
        self.assertFalse(report["external_effect_performed"])
        self.assertFalse(report["writes_performed"])
        self.assertEqual(self.fixture._git("status", "--porcelain").stdout, before)

    def test_commit_advanced_after_proposal_is_rejected_as_stale(self) -> None:
        proposal = state.build_proposal(self.composition, self.composition["state"])
        self.fixture._write("unrelated.txt", "advance\n")
        self.fixture._commit("advance committed state")

        with self.assertRaisesRegex(
            state.StateTransitionError, "source_commit"
        ):
            state.attempt_locked_write(repo=self.repo, proposal=proposal)

    def test_attempt_change_in_same_state_fails_monotonic_checkpoint_rule(self) -> None:
        proposed = copy.deepcopy(self.composition["state"])
        task = next(
            item for item in proposed["tasks"] if item["immutable"]["id"] == TASK_ID
        )
        task["execution"]["attempt"] = 2
        task["execution"]["attempt_id"] = f"{RUN_ID}/{TASK_ID}/2"
        proposed["run"]["execution"]["attempts_used"] = 2
        proposal = state.build_proposal(self.composition, proposed)

        report = state.evaluate_proposal(self.composition, proposal)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn(
            "TASK_SELF_TRANSITION_MUTATES",
            {item["code"] for item in report["findings"]},
        )

    def test_duplicate_manager_is_rejected_before_recomposition_or_write(self) -> None:
        proposal = state.build_proposal(self.composition, self.composition["state"])

        with acquire_manager_lock(self.repo):
            with self.assertRaisesRegex(
                state.StateTransitionError, "another manager"
            ):
                state.attempt_locked_write(repo=self.repo, proposal=proposal)

    def test_r0_forbidden_committed_state_cannot_become_a_proposal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _active_fixture = CommittedFactsFixture(repo)
            composition = facts.compose_committed_facts(repo, RUN_ID)

            self.assertFalse(composition["canonical_state_permitted"])
            with self.assertRaisesRegex(
                state.StateTransitionError, "forbidden by the exact R0"
            ):
                state.build_proposal(composition, composition["state"])


if __name__ == "__main__":
    unittest.main()
