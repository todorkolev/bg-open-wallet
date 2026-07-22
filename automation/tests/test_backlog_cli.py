from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import BacklogError, load_backlog  # noqa: E402
from support import CONFIG, active_notes, commit_all, done_summary, init_repo  # noqa: E402
from validate import validate_done_history  # noqa: E402
from verify_candidate import validate_active_checkpoint, verify  # noqa: E402


class BacklogCliSmokeTests(unittest.TestCase):
    def run_cli(self, repo: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        binary = ROOT / "automation/node_modules/.bin/backlog"
        return subprocess.run(
            [str(binary), *arguments],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_pinned_cli_creates_compatible_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            init_repo(repo)
            (repo / "backlog.config.yml").write_text(CONFIG, encoding="utf-8")
            version = self.run_cli(repo, "--version")
            self.assertEqual(version.stdout.strip(), "1.48.0")
            self.run_cli(repo, "milestone", "add", "Full implementation")
            self.run_cli(
                repo,
                "task", "create", "Complete implementation",
                "--labels", "campaign", "--milestone", "Full implementation",
                "--ac", "All current obligations are covered",
                "--dod", "Independent final review passes", "--plain",
            )
            self.run_cli(
                repo,
                "task", "create", "Foundation",
                "--parent", "BGOW-001", "--milestone", "Full implementation",
                "--labels", "foundation",
                "--description", (
                    "Work package: WP-00\n"
                    "Foundation gate: G1\n"
                    "Blocking decisions: none"
                ),
                "--ac", "Foundation works", "--ref", "docs/requirements/wallet.md",
                "--modified-file", "packages/contracts",
                "--plain",
            )
            self.run_cli(
                repo,
                "task", "create", "Dependent work",
                "--parent", "BGOW-001", "--milestone", "Full implementation",
                "--description", "Work package: WP-10\nBlocking decisions: none",
                "--ac", "Dependent work succeeds", "--ref", "docs/requirements/wallet.md",
                "--modified-file", "packages/testkit",
                "--plain",
            )
            self.run_cli(
                repo,
                "task", "edit", "BGOW-001.02",
                "--depends-on", "BGOW-001.01", "--plan", "Implement dependent work",
                "--plain",
            )
            self.run_cli(
                repo,
                "task", "edit", "BGOW-001",
                "--status", "In Progress", "--plan", "Plan the full system", "--plain",
            )
            self.run_cli(
                repo,
                "task", "edit", "BGOW-001.01",
                "--status", "In Progress", "--plan", "Implement foundation",
                "--notes", (
                    "Attempt: 1\n"
                    "Worker branch: worker/BGOW-001.01/attempt-1\n"
                    "Verification commands: make verify"
                ),
                "--plain",
            )
            ledger = load_backlog(repo)
            self.assertEqual(ledger.campaign.id, "BGOW-001")
            self.assertEqual(ledger.campaign.status, "In Progress")
            self.assertEqual(ledger.tasks["BGOW-001.01"].metadata["parent_task_id"], "BGOW-001")
            self.assertEqual(ledger.tasks["BGOW-001.02"].dependencies, ("BGOW-001.01",))

    def test_public_archive_command_is_rejected_by_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            init_repo(repo)
            self.run_cli(repo, "milestone", "add", "Full implementation")
            self.run_cli(
                repo, "task", "create", "Campaign", "--labels", "campaign",
                "--milestone", "Full implementation", "--ac", "Complete", "--plain",
            )
            self.run_cli(
                repo, "task", "create", "Work", "--parent", "BGOW-001",
                "--milestone", "Full implementation", "--ac", "Works", "--plain",
            )
            self.run_cli(repo, "task", "archive", "BGOW-001.01")
            with self.assertRaisesRegex(BacklogError, "must remain under backlog/tasks"):
                load_backlog(repo)

    def test_public_cli_preserves_contract_across_active_candidate_and_done(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            init_repo(repo)
            (repo / "docs/governance").mkdir(parents=True)
            (repo / "docs/governance/decision-register.md").write_text(
                "## Q-01 — Fixture\n\n"
                "- **Приоритет:** P0\n"
                "- **Статус:** DECIDED\n"
                "- **Отговорник:** Test owner\n"
                "- **Decision record:** DEC-001\n",
                encoding="utf-8",
            )
            self.run_cli(repo, "milestone", "add", "Full implementation")
            self.run_cli(
                repo,
                "task",
                "create",
                "Campaign",
                "--labels",
                "campaign",
                "--milestone",
                "Full implementation",
                "--ac",
                "Complete all work",
                "--plain",
            )
            self.run_cli(
                repo,
                "task",
                "edit",
                "BGOW-001",
                "--plan",
                "Complete the exact reviewed campaign.",
                "--plain",
            )
            self.run_cli(
                repo,
                "task",
                "create",
                "CLI transition fixture",
                "--parent",
                "BGOW-001",
                "--milestone",
                "Full implementation",
                "--description",
                "Work package: WP-10\nBlocking decisions: none",
                "--ac",
                "Candidate is reviewed",
                "--ref",
                "docs/requirements/wallet.md",
                "--modified-file",
                "packages/example",
                "--plain",
            )
            self.run_cli(
                repo,
                "task",
                "edit",
                "BGOW-001.01",
                "--plan",
                "Implement and test the exact reviewed scope.",
                "--plain",
            )
            commit_all(repo, "chore: review exact CLI plan")

            notes = active_notes()
            self.run_cli(
                repo,
                "task",
                "edit",
                "BGOW-001.01",
                "--status",
                "In Progress",
                "--assignee",
                "@manager",
                "--notes",
                notes,
                "--plain",
            )
            checkpoint = commit_all(repo, "chore: activate CLI task")
            active = load_backlog(repo, ref=checkpoint).tasks["BGOW-001.01"]
            validate_active_checkpoint(
                repo,
                checkpoint,
                active.id,
                active.path,
                1,
            )

            target = repo / "packages/example/result.txt"
            target.parent.mkdir(parents=True)
            target.write_text("candidate\n", encoding="utf-8")
            candidate = commit_all(repo, "feat: create CLI candidate")
            verify(
                repo,
                "BGOW-001.01",
                checkpoint,
                candidate,
                require_current_head=False,
            )

            summary = done_summary(candidate, assigned_base=checkpoint)
            self.run_cli(
                repo,
                "task",
                "edit",
                "BGOW-001.01",
                "--status",
                "Done",
                "--check-ac",
                "1",
                "--check-dod",
                "1",
                "--check-dod",
                "2",
                "--check-dod",
                "3",
                "--final-summary",
                summary,
                "--plain",
            )
            done_commit = commit_all(repo, "chore: record CLI task completion")
            ledger = load_backlog(repo, ref=done_commit)
            self.assertEqual(validate_done_history(repo, ledger, done_commit), [])

    def test_real_cli_config_drift_cannot_create_a_second_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            init_repo(repo)
            (repo / "backlog.config.yml").write_text(
                CONFIG.replace('backlog_directory: "backlog"', 'backlog_directory: "alternate"'),
                encoding="utf-8",
            )
            self.run_cli(repo, "milestone", "add", "Full implementation")
            self.run_cli(
                repo, "task", "create", "Campaign", "--labels", "campaign",
                "--milestone", "Full implementation", "--ac", "Complete", "--plain",
            )
            self.assertTrue(any((repo / "alternate/tasks").glob("*.md")))
            with self.assertRaisesRegex(BacklogError, "backlog_directory"):
                load_backlog(repo)


if __name__ == "__main__":
    unittest.main()
