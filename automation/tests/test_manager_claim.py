from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from manager_claim import ClaimError, _operate  # noqa: E402
from support import commit_all, git, init_repo, write_task  # noqa: E402


class ManagerClaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        commit_all(self.repo)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_duplicate_manager_rejected_and_expired_lease_recovers(self) -> None:
        first = _operate("acquire", self.repo, "BGOW-001", "manager-one", "token-one", 30, now=100)
        self.assertTrue(first["acquired"])
        with self.assertRaisesRegex(ClaimError, "another manager"):
            _operate("acquire", self.repo, "BGOW-001", "manager-two", "token-two", 30, now=110)
        renewed = _operate("renew", self.repo, "BGOW-001", "manager-one", "token-one", 30, now=120)
        self.assertEqual(renewed["claim"]["expires_at"], 150)
        second = _operate("acquire", self.repo, "BGOW-001", "manager-two", "token-two", 30, now=151)
        self.assertTrue(second["acquired"])
        with self.assertRaisesRegex(ClaimError, "another session"):
            _operate("check", self.repo, "BGOW-001", "manager-one", "token-one", 30, now=152)

    def test_claim_is_shared_by_linked_worktrees(self) -> None:
        linked = Path(self.temp.name + "-linked")
        git(self.repo, "worktree", "add", "-q", "-b", "linked", str(linked))
        try:
            _operate("acquire", self.repo, "BGOW-001", "manager-one", "token-one", 60, now=100)
            with self.assertRaisesRegex(ClaimError, "another manager"):
                _operate("acquire", linked, "BGOW-001", "manager-two", "token-two", 60, now=101)
        finally:
            git(self.repo, "worktree", "remove", "--force", str(linked))


if __name__ == "__main__":
    unittest.main()
