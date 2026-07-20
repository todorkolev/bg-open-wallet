from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import Backlog, Task  # noqa: E402
from decisions import (  # noqa: E402
    Decision,
    DecisionError,
    load_decisions,
    runnable_task_ids,
    task_blocking_decisions,
    unresolved_p0,
)


def task(
    task_id: str,
    status: str = "To Do",
    *,
    campaign: bool = False,
    dependencies: tuple[str, ...] = (),
    blocking: str = "none",
) -> Task:
    return Task(
        path=f"backlog/tasks/{task_id.lower()} - task.md",
        metadata={
            "id": task_id,
            "title": task_id,
            "status": status,
            "labels": ["campaign"] if campaign else [],
            "dependencies": list(dependencies),
        },
        body="",
        sections={"description": f"Blocking decisions: {blocking}"},
    )


class DecisionTests(unittest.TestCase):
    def test_current_open_p0_set_is_fail_closed(self) -> None:
        decisions = load_decisions(ROOT)
        blocked = unresolved_p0(decisions)
        self.assertTrue(blocked)
        self.assertIn("Q-01", blocked)
        self.assertEqual(
            blocked,
            sorted(
                identifier
                for identifier, decision in decisions.items()
                if decision.priority == "P0" and not decision.resolved
            ),
        )

        synthetic = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—"),
            "Q-02": Decision("Q-02", "P0", "DECIDED", "Owner", "DEC-002"),
            "Q-03": Decision("Q-03", "P1", "OPEN", "UNASSIGNED", "—"),
        }
        self.assertEqual(unresolved_p0(synthetic), ["Q-01"])

    def test_task_declaration_is_exact_and_unknown_ids_fail(self) -> None:
        decisions = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—"),
        }
        self.assertEqual(task_blocking_decisions(task("BGOW-001.01"), decisions), ())
        self.assertEqual(
            task_blocking_decisions(task("BGOW-001.01", blocking="Q-01"), decisions),
            ("Q-01",),
        )
        with self.assertRaisesRegex(DecisionError, "unknown Blocking decisions"):
            task_blocking_decisions(task("BGOW-001.01", blocking="Q-99"), decisions)
        missing = task("BGOW-001.01")
        missing = Task(missing.path, missing.metadata, missing.body, {"description": "No line"})
        with self.assertRaisesRegex(DecisionError, "exactly one"):
            task_blocking_decisions(missing, decisions)

    def test_runnable_tasks_exclude_open_decisions_and_dependencies(self) -> None:
        decisions = {
            "Q-01": Decision("Q-01", "P1", "OPEN", "UNASSIGNED", "—"),
        }
        campaign = task("BGOW-001", campaign=True)
        blocked = task("BGOW-001.01", "Blocked")
        dependent = task("BGOW-001.02", dependencies=(blocked.id,))
        governance = task("BGOW-001.03", blocking="Q-01")
        ready = task("BGOW-001.04")
        backlog = Backlog(
            config={},
            tasks={
                item.id: item
                for item in (campaign, blocked, dependent, governance, ready)
            },
        )
        self.assertEqual(runnable_task_ids(backlog, decisions), [ready.id])


if __name__ == "__main__":
    unittest.main()
