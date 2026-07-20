from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import BacklogError, load_backlog  # noqa: E402
from support import (  # noqa: E402
    active_notes,
    commit_all,
    done_summary,
    git,
    init_repo,
    write_task,
)
from validate import validate_done_history  # noqa: E402
from verify_candidate import verify  # noqa: E402


class CandidateVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "services/example").mkdir(parents=True)
        (self.repo / "services/example/source.txt").write_text("outside\n", encoding="utf-8")
        self.base = commit_all(self.repo)
        self.active_base = self.base

    def tearDown(self) -> None:
        self.temp.cleanup()

    def candidate(self, path: str) -> str:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n", encoding="utf-8")
        candidate = commit_all(self.repo, "feat: candidate")
        git(self.repo, "reset", "--hard", self.active_base)
        return candidate

    def test_accepts_descendant_inside_committed_scope(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        report = verify(self.repo, "BGOW-001.01", self.base, candidate)
        self.assertEqual(report["changed_paths"], ["packages/example/new.txt"])
        self.assertEqual(report["attempt"], 1)

    def test_rejects_out_of_scope_diff(self) -> None:
        candidate = self.candidate("services/example/new.txt")
        with self.assertRaisesRegex(BacklogError, "outside task scope"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rejects_symlink_candidate_even_inside_scope(self) -> None:
        link = self.repo / "packages/example/[link].txt"
        link.symlink_to("original.txt")
        candidate = commit_all(self.repo, "feat: add in-scope symlink")
        git(self.repo, "reset", "--hard", self.base)
        with self.assertRaisesRegex(BacklogError, "unsupported Git object modes"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rejects_deleting_base_symlink_even_inside_scope(self) -> None:
        link = self.repo / "packages/example/base-link.txt"
        link.symlink_to("original.txt")
        special_base = commit_all(self.repo, "test: add base symlink")
        link.unlink()
        candidate = commit_all(self.repo, "feat: delete in-scope symlink")
        git(self.repo, "reset", "--hard", special_base)

        with self.assertRaisesRegex(BacklogError, "unsupported Git object modes"):
            verify(self.repo, "BGOW-001.01", special_base, candidate)

    def test_rejects_protected_path_even_when_task_claims_it(self) -> None:
        git(self.repo, "reset", "--hard", self.base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("docs",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        protected_base = commit_all(self.repo, "test protected contract")
        self.active_base = protected_base
        candidate = self.candidate("docs/new.md")
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", protected_base, candidate)

    def test_rejects_backlog_configuration_even_when_task_claims_it(self) -> None:
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("backlog.config.yml",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        protected_base = commit_all(self.repo, "test backlog config contract")
        self.active_base = protected_base
        config = self.repo / "backlog.config.yml"
        config.write_text(
            config.read_text(encoding="utf-8").replace('project_name: "Test"', 'project_name: "Changed"'),
            encoding="utf-8",
        )
        candidate = commit_all(self.repo, "feat: mutate backlog configuration")
        git(self.repo, "reset", "--hard", protected_base)
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", protected_base, candidate)

    def test_shared_agent_configuration_requires_controlled_change(self) -> None:
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=(".agents",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        protected_base = commit_all(self.repo, "test shared agent contract")
        self.active_base = protected_base
        candidate = self.candidate(".agents/skills/example/SKILL.md")
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", protected_base, candidate)

        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            controlled_change=True,
            modified_files=(".agents",),
            plan="Update the shared agent procedure.",
            notes=active_notes(branch="manager/BGOW-001.01/attempt-1"),
        )
        controlled_base = commit_all(self.repo, "chore: checkpoint controlled agent task")
        self.active_base = controlled_base
        controlled_candidate = self.candidate(".agents/skills/example/SKILL.md")
        report = verify(
            self.repo,
            "BGOW-001.01",
            controlled_base,
            controlled_candidate,
        )
        self.assertEqual(report["execution_mode"], "manager-controlled")

    def test_manager_controlled_task_can_change_controlled_docs_not_task_state(self) -> None:
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            controlled_change=True,
            modified_files=("docs/evidence/artifacts",),
            plan="Produce the specified evidence artifact.",
            notes=active_notes(branch="manager/BGOW-001.01/attempt-1"),
        )
        controlled_base = commit_all(self.repo, "chore: checkpoint controlled task")
        self.active_base = controlled_base
        candidate = self.candidate("docs/evidence/artifacts/result.md")
        report = verify(self.repo, "BGOW-001.01", controlled_base, candidate)
        self.assertEqual(report["execution_mode"], "manager-controlled")

        state_file = self.repo / "backlog/tasks/bgow-001.01 - task.md"
        state_file.write_text(state_file.read_text(encoding="utf-8") + "\nforged\n", encoding="utf-8")
        state_candidate = commit_all(self.repo, "chore: mutate task state")
        git(self.repo, "reset", "--hard", controlled_base)
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", controlled_base, state_candidate)

        baseline_candidate = self.candidate("baseline/versions.lock")
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", controlled_base, baseline_candidate)

    def test_rejects_empty_or_non_descendant_candidate(self) -> None:
        with self.assertRaisesRegex(BacklogError, "no changes"):
            verify(self.repo, "BGOW-001.01", self.base, self.base)
        candidate = self.candidate("packages/example/new.txt")
        git(self.repo, "reset", "--hard", candidate)
        with self.assertRaisesRegex(BacklogError, "not a descendant"):
            verify(self.repo, "BGOW-001.01", candidate, self.base)

    def test_rejects_multiple_commits_even_when_the_net_diff_is_in_scope(self) -> None:
        git(self.repo, "reset", "--hard", self.base)
        forbidden = self.repo / "docs/forbidden.md"
        forbidden.parent.mkdir(parents=True, exist_ok=True)
        forbidden.write_text("must not enter candidate history\n", encoding="utf-8")
        commit_all(self.repo, "feat: add forbidden intermediate content")
        forbidden.unlink()
        (self.repo / "packages/example/new.txt").write_text("candidate\n", encoding="utf-8")
        candidate = commit_all(self.repo, "feat: leave an in-scope net diff")
        git(self.repo, "reset", "--hard", self.base)

        with self.assertRaisesRegex(BacklogError, "exactly one non-merge commit"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rejects_merge_candidate(self) -> None:
        git(self.repo, "checkout", "-b", "candidate-side", self.base)
        (self.repo / "packages/example/side.txt").write_text("side\n", encoding="utf-8")
        commit_all(self.repo, "feat: side change")
        git(self.repo, "checkout", "master")
        (self.repo / "packages/example/main.txt").write_text("main\n", encoding="utf-8")
        commit_all(self.repo, "feat: main change")
        git(self.repo, "merge", "--no-ff", "candidate-side", "-m", "feat: merge candidate")
        candidate = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "reset", "--hard", self.base)

        with self.assertRaisesRegex(BacklogError, "exactly one non-merge commit"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rejects_late_result_after_campaign_checkpoint_moves(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        (self.repo / "campaign.txt").write_text("next checkpoint\n", encoding="utf-8")
        commit_all(self.repo, "chore: next checkpoint")
        with self.assertRaisesRegex(BacklogError, "candidate is stale"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rejects_dirty_campaign_worktree(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        (self.repo / "uncommitted.txt").write_text("not checkpointed\n", encoding="utf-8")
        with self.assertRaisesRegex(BacklogError, "clean campaign worktree"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_rename_checks_both_old_and_new_paths(self) -> None:
        git(
            self.repo,
            "mv",
            "services/example/source.txt",
            "packages/example/source.txt",
        )
        candidate = commit_all(self.repo, "feat: rename candidate")
        git(self.repo, "reset", "--hard", self.base)
        with self.assertRaisesRegex(BacklogError, "outside task scope"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_reviewed_candidate_fast_forwards_before_done_checkpoint(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        verify(self.repo, "BGOW-001.01", self.base, candidate)

        git(self.repo, "merge", "--ff-only", candidate)
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), candidate)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            modified_files=("packages/example",),
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate, assigned_base=self.base),
        )
        done_head = commit_all(self.repo, "chore: record reviewed task completion")
        ledger = load_backlog(self.repo, ref=done_head)
        self.assertEqual(validate_done_history(self.repo, ledger, done_head), [])

    def test_done_checkpoint_rejects_unreviewed_side_change(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        verify(self.repo, "BGOW-001.01", self.base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            modified_files=("packages/example",),
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate, assigned_base=self.base),
        )
        (self.repo / "unreviewed.txt").write_text("side change\n", encoding="utf-8")
        done_head = commit_all(self.repo, "chore: mix reviewed state and side change")
        ledger = load_backlog(self.repo, ref=done_head)
        errors = validate_done_history(self.repo, ledger, done_head)
        self.assertTrue(any("must change only the task file" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
