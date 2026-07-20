from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from automation.manager import core
from automation.tests.test_manager_facts import RUN_ID, CommittedFactsFixture


class ManagerReconciliationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        self.fixture = CommittedFactsFixture(self.repo)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_locked_active_state_is_reconstructed_but_blocked(self) -> None:
        forged = copy.deepcopy(self.fixture.review)
        forged["verdict"] = "BLOCKED"
        self.fixture._write_json("backlog/records/current.review.json", forged)

        first = core.reconcile_committed_run(self.repo, RUN_ID)
        second = core.reconcile_committed_run(
            self.repo, RUN_ID, commit=self.fixture.state_commit
        )

        self.assertEqual(first["status"], "BLOCKED")
        self.assertFalse(first["committed_state_consistent"])
        self.assertEqual(
            {item["code"] for item in first["findings"]},
            {"R0_RUN_STATE_FORBIDDEN", "R0_TASK_STATE_FORBIDDEN"},
        )
        self.assertEqual(first["reconciliation_digest"], second["reconciliation_digest"])
        self.assertEqual(first["source_commit"], self.fixture.state_commit)
        self.assertFalse(first["depends_on_chat_history"])
        self.assertFalse(first["depends_on_process_identity"])
        self.assertFalse(first["state_mutation_authorized"])
        self.assertFalse(first["dispatch_authorized"])
        self.assertFalse(first["writes_performed"])

    def test_stale_attempt_is_rejected_but_retained_in_recovery_report(self) -> None:
        stale = self.fixture._result_record(attempt=2)
        self.fixture._write_json("backlog/records/stale.result.json", stale)
        self.fixture._commit("pushed state with stale attempt")

        report = core.reconcile_committed_run(self.repo, RUN_ID)

        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(len(report["rejected_stale_records"]), 1)
        self.assertEqual(
            report["rejected_stale_records"][0]["reason"],
            "STALE_ATTEMPT_REJECTED",
        )

    def test_local_bare_recovery_pins_ref_sha_not_tracking_ref(self) -> None:
        self.fixture.record_planned_state()
        with tempfile.TemporaryDirectory() as remote_directory:
            remote = Path(remote_directory) / "state.git"
            self.fixture._git("init", "--bare", "-q", str(remote))
            self.fixture._git("remote", "add", "origin", str(remote))
            self.fixture._git(
                "push",
                "-q",
                "origin",
                f"{self.fixture.state_commit}:refs/heads/campaign/BGOW-RUN-001",
            )
            # A forged local tracking ref must not affect ls-remote recovery.
            self.fixture._git(
                "update-ref",
                "refs/remotes/origin/campaign/BGOW-RUN-001",
                self.fixture.base_commit,
            )

            report = core.recover_from_remote(
                self.repo,
                RUN_ID,
                remote="origin",
                campaign_branch="campaign/BGOW-RUN-001",
            )

        self.assertEqual(report["status"], "RECONCILED")
        self.assertEqual(report["source_commit"], self.fixture.state_commit)
        self.assertEqual(
            report["recovery_source"]["local_bare_ref_commit"],
            self.fixture.state_commit,
        )
        self.assertEqual(
            report["recovery_source"]["kind"], "LOCAL_BARE_REF_SIMULATION"
        )
        self.assertTrue(report["recovery_source"]["checkout_object_verified"])
        self.assertFalse(report["recovery_source"]["bare_object_verified"])
        self.assertFalse(report["remote_identity_authenticated"])
        self.assertFalse(report["remote_read_performed"])
        self.assertTrue(report["local_bare_ref_read_performed"])
        self.assertFalse(report["external_mutating_effect_performed"])
        self.assertTrue(report["external_effect_performed"])

    def test_remote_branch_must_equal_immutable_campaign_branch(self) -> None:
        self.fixture.record_planned_state()
        with tempfile.TemporaryDirectory() as remote_directory:
            remote = Path(remote_directory) / "state.git"
            self.fixture._git("init", "--bare", "-q", str(remote))
            self.fixture._git("remote", "add", "origin", str(remote))
            self.fixture._git(
                "push",
                "-q",
                "origin",
                f"{self.fixture.state_commit}:refs/heads/campaign/wrong",
            )

            with self.assertRaisesRegex(
                core.ReconciliationError, "immutable campaign_branch"
            ):
                core.recover_from_remote(
                    self.repo,
                    RUN_ID,
                    remote="origin",
                    campaign_branch="campaign/wrong",
                )


if __name__ == "__main__":
    unittest.main()
