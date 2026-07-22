from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import Backlog, Task  # noqa: E402
from decisions import Decision, load_decisions  # noqa: E402
from preflight import _open_p0_questions, check  # noqa: E402


class PreflightTests(unittest.TestCase):
    def test_report_is_explicitly_repository_only(self) -> None:
        with patch("preflight.load_backlog", return_value=Backlog(config={}, tasks={})):
            report = check(ROOT, "plan")
        self.assertTrue(report["repository_checks_only"])
        self.assertFalse(report["provider_toolchain_credentials_environment_checked"])
        self.assertTrue(report["does_not_start_or_dispatch"])

    def test_current_decision_register_has_no_unresolved_p0(self) -> None:
        unresolved = _open_p0_questions(ROOT)
        decisions = load_decisions(ROOT)
        self.assertEqual(unresolved, [])
        self.assertEqual(
            unresolved,
            sorted(
                identifier
                for identifier, decision in decisions.items()
                if decision.priority == "P0" and not decision.resolved
            ),
        )

    def test_open_p0_decisions_are_reported_but_do_not_block_planning(self) -> None:
        controlled_decisions = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—"),
        }
        with patch(
            "preflight.load_backlog", return_value=Backlog(config={}, tasks={})
        ), patch("preflight.load_decisions", return_value=controlled_decisions):
            report = check(ROOT, "plan")
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])
        self.assertNotIn("UNRESOLVED_P0_DECISIONS", report["blockers"])

    def test_campaign_declared_decision_blocks_dispatch_and_runnable_tasks(self) -> None:
        campaign = Task(
            path="backlog/tasks/bgow-001 - campaign.md",
            metadata={
                "id": "BGOW-001",
                "title": "Campaign",
                "status": "To Do",
                "labels": ["campaign"],
                "dependencies": [],
            },
            body="",
            sections={"description": "Blocking decisions: Q-01"},
        )
        work = Task(
            path="backlog/tasks/bgow-001.01 - task.md",
            metadata={
                "id": "BGOW-001.01",
                "title": "Work",
                "status": "To Do",
                "labels": [],
                "dependencies": [],
            },
            body="",
            sections={"description": "Blocking decisions: none"},
        )
        decisions = {"Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")}
        with patch(
            "preflight.load_backlog",
            return_value=Backlog(config={}, tasks={campaign.id: campaign, work.id: work}),
        ), patch("preflight.load_decisions", return_value=decisions), patch(
            "preflight.coverage", return_value={"complete": True}
        ):
            report = check(ROOT, "dispatch")
        self.assertIn("UNRESOLVED_CAMPAIGN_DECISIONS", report["blockers"])
        self.assertEqual(report["runnable_task_ids"], [])

    def test_decided_question_with_owner_and_record_is_not_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "docs/governance"
            target.mkdir(parents=True)
            (target / "decision-register.md").write_text(
                "## Q-01 — Test\n\n"
                "- **Приоритет:** P0\n"
                "- **Статус:** DECIDED\n"
                "- **Отговорник:** Owner\n"
                "- **Decision record:** DEC-001\n",
                encoding="utf-8",
            )
            self.assertEqual(_open_p0_questions(root), [])


if __name__ == "__main__":
    unittest.main()
