from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import automation.manager_claim as manager_claim
from automation.manager_claim import (
    ManagerClaimError,
    acquire_claim,
    inspect_claim,
    release_claim,
)


OWNER_ONE = "codex-session-0001"
OWNER_TWO = "codex-session-0002"


class ManagerClaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name).resolve()
        self._git("init", "-b", "campaign/test")
        self._git("config", "user.email", "tests@example.invalid")
        self._git("config", "user.name", "Tests")
        (self.repo / "README.md").write_text("fixture\n", encoding="utf-8")
        run = self.repo / "backlog/runs/BGOW-RUN-001.md"
        run.parent.mkdir(parents=True)
        run.write_text(
            '---\n{"kind":"run","manifest":{"run_id":"BGOW-RUN-001",'
            '"campaign_branch":"campaign/test"},"execution":{"state":"PLANNED"}}\n'
            '---\n\n# Fixture\n',
            encoding="utf-8",
        )
        self._git("add", "README.md")
        self._git("add", "backlog/runs/BGOW-RUN-001.md")
        self._git("commit", "-m", "fixture")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _git(self, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(self.repo), *arguments],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        return result.stdout.strip()

    def _claim_path(self) -> Path:
        common = Path(self._git("rev-parse", "--path-format=absolute", "--git-common-dir"))
        return common / "bgow-manager-claims/active.json"

    def test_second_contender_is_rejected_and_exact_owner_can_release(self) -> None:
        first = acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        self.assertEqual(first["status"], "CLAIMED")
        self.assertFalse(first["state_mutation_authorized"])

        with self.assertRaisesRegex(ManagerClaimError, "already exists"):
            acquire_claim(self.repo, "BGOW-RUN-001", OWNER_TWO)
        with self.assertRaisesRegex(ManagerClaimError, "does not match"):
            release_claim(self.repo, "BGOW-RUN-001", OWNER_TWO)

        held = inspect_claim(self.repo, "BGOW-RUN-001")
        self.assertEqual(held["owner"], OWNER_ONE)
        released = release_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        self.assertEqual(released["status"], "RELEASED")
        with self.assertRaisesRegex(ManagerClaimError, "does not exist"):
            inspect_claim(self.repo, "BGOW-RUN-001")

    def test_claim_is_shared_by_linked_worktrees(self) -> None:
        linked = self.repo.parent / f"{self.repo.name}-linked"
        self._git("branch", "campaign/other")
        self._git("worktree", "add", str(linked), "campaign/other")
        try:
            run = linked / "backlog/runs/BGOW-RUN-001.md"
            run.write_text(
                run.read_text(encoding="utf-8").replace(
                    "campaign/test", "campaign/other"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(linked), "add", "backlog/runs/BGOW-RUN-001.md"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(linked), "commit", "-m", "fixture: bind other branch"],
                check=True,
                capture_output=True,
            )
            acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
            with self.assertRaisesRegex(ManagerClaimError, "already exists"):
                acquire_claim(linked, "BGOW-RUN-001", OWNER_TWO)
        finally:
            self._git("worktree", "remove", "--force", str(linked))

    def test_malformed_existing_claim_fails_closed(self) -> None:
        path = self._claim_path()
        path.parent.mkdir(mode=0o700)
        path.write_text('{"owner":"partial"', encoding="utf-8")
        with self.assertRaisesRegex(ManagerClaimError, "malformed claim"):
            acquire_claim(self.repo, "BGOW-RUN-001", OWNER_TWO)
        self.assertTrue(path.exists())

    def test_claim_rejects_hostile_git_environment(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GIT_DIR": "/nonexistent", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.bare"},
        ):
            report = acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        self.assertEqual(report["branch"], "campaign/test")

    def test_claim_requires_exact_committed_run_and_campaign_branch(self) -> None:
        with self.assertRaisesRegex(ManagerClaimError, "requires committed run"):
            acquire_claim(self.repo, "BGOW-RUN-999", OWNER_ONE)
        path = self.repo / "backlog/runs/BGOW-RUN-001.md"
        path.write_text(path.read_text().replace("campaign/test", "campaign/other"))
        self._git("add", "backlog/runs/BGOW-RUN-001.md")
        self._git("commit", "-m", "change: wrong campaign binding")
        with self.assertRaisesRegex(ManagerClaimError, "campaign_branch"):
            acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)

    def test_invalid_identifiers_are_rejected(self) -> None:
        with self.assertRaises(ManagerClaimError):
            acquire_claim(self.repo, "../RUN", OWNER_ONE)
        with self.assertRaises(ManagerClaimError):
            acquire_claim(self.repo, "BGOW-RUN-001", "short")

    def test_release_serializes_read_and_unlink_against_replacement(self) -> None:
        acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        original_read = manager_claim._read_claim
        nested_attempted = False

        def read_with_interleaving(directory_fd: int, filename: str) -> dict:
            nonlocal nested_attempted
            value = original_read(directory_fd, filename)
            if not nested_attempted:
                nested_attempted = True
                with self.assertRaisesRegex(
                    ManagerClaimError,
                    "operation is already in progress",
                ):
                    release_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
            return value

        with mock.patch.object(manager_claim, "_read_claim", side_effect=read_with_interleaving):
            released = release_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        self.assertEqual(released["status"], "RELEASED")
        self.assertFalse(self._claim_path().exists())

    def test_acquire_removes_its_claim_if_head_changes_during_operation(self) -> None:
        root, common, branch, first_head = manager_claim._repository(self.repo)
        (self.repo / "README.md").write_text("changed\n", encoding="utf-8")
        self._git("add", "README.md")
        self._git("commit", "-m", "fixture: advance head")
        second_head = self._git("rev-parse", "HEAD")

        with mock.patch.object(
            manager_claim,
            "_repository",
            side_effect=[
                (root, common, branch, first_head),
                (root, common, branch, second_head),
            ],
        ):
            with self.assertRaisesRegex(ManagerClaimError, "HEAD changed"):
                acquire_claim(self.repo, "BGOW-RUN-001", OWNER_ONE)
        self.assertFalse(self._claim_path().exists())


if __name__ == "__main__":
    unittest.main()
