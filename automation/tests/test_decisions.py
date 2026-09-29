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
from validate import validate_decision_states  # noqa: E402


def task(
    task_id: str,
    status: str = "To Do",
    *,
    campaign: bool = False,
    dependencies: tuple[str, ...] = (),
    blocking: str = "none",
    evidence_gate: str | None = None,
    release_gate: str | None = None,
) -> Task:
    gate = (
        f"\nEvidence gate: {evidence_gate}" if evidence_gate else ""
    ) + (f"\nRelease gate: {release_gate}" if release_gate else "")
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
        sections={"description": f"Blocking decisions: {blocking}{gate}"},
    )


class DecisionTests(unittest.TestCase):
    def test_current_decision_register_has_no_unresolved_p0(self) -> None:
        decisions = load_decisions(ROOT)
        blocked = unresolved_p0(decisions)
        self.assertEqual(blocked, [])
        self.assertEqual(
            blocked,
            sorted(
                identifier
                for identifier, decision in decisions.items()
                if decision.priority == "P0" and not decision.resolved
            ),
        )

    def test_unresolved_p0_is_fail_closed_for_controlled_decisions(self) -> None:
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

        global_campaign = task("BGOW-001", campaign=True, blocking="Q-01")
        globally_blocked = Backlog(
            config={},
            tasks={global_campaign.id: global_campaign, ready.id: ready},
        )
        self.assertEqual(runnable_task_ids(globally_blocked, decisions), [])

    def test_demo_pending_dependencies_are_provisional_except_index_and_final(self) -> None:
        decisions = {}
        campaign = task("BGOW-001", campaign=True)
        pending = task("BGOW-001.01", "Demo Pending")
        ordinary = task("BGOW-001.02", dependencies=(pending.id,))
        rc = task("BGOW-001.03", dependencies=(pending.id,), release_gate="RC")
        index = task("BGOW-001.04", dependencies=(pending.id,), evidence_gate="INDEX")
        final = task("BGOW-001.05", dependencies=(pending.id,), release_gate="FINAL")
        backlog = Backlog(
            config={},
            tasks={item.id: item for item in (campaign, pending, ordinary, rc, index, final)},
        )
        self.assertEqual(runnable_task_ids(backlog, decisions), [ordinary.id, rc.id])

    def test_final_runnability_checks_pending_ancestors_through_done_tasks(self) -> None:
        pending = task("BGOW-001.01", "Demo Pending")
        engineering = task("BGOW-001.02", "Done", dependencies=(pending.id,))
        rc = task("BGOW-001.03", dependencies=(engineering.id,), release_gate="RC")
        index = task("BGOW-001.04", dependencies=(engineering.id,), evidence_gate="INDEX")
        final = task("BGOW-001.05", dependencies=(engineering.id,), release_gate="FINAL")
        ledger = Backlog(config={}, tasks={t.id: t for t in (pending, engineering, rc, index, final)})
        self.assertEqual(runnable_task_ids(ledger, {}), [rc.id])
        pending.metadata["status"] = "Done"
        self.assertEqual(runnable_task_ids(ledger, {}), [rc.id, index.id, final.id])

    def test_active_done_and_campaign_states_reject_declared_open_decisions(self) -> None:
        decisions = {
            "Q-01": Decision("Q-01", "P1", "OPEN", "UNASSIGNED", "—"),
        }
        for status in ("In Progress", "Rework", "Demo Pending", "Done"):
            with self.subTest(status=status):
                campaign = task("BGOW-001", campaign=True)
                work = task("BGOW-001.01", status, blocking="Q-01")
                errors = validate_decision_states(
                    Backlog(config={}, tasks={campaign.id: campaign, work.id: work}),
                    decisions,
                )
                self.assertTrue(any("unresolved declared decisions" in error for error in errors))

        campaign = task("BGOW-001", "Done", campaign=True, blocking="Q-01")
        errors = validate_decision_states(
            Backlog(config={}, tasks={campaign.id: campaign}), decisions
        )
        self.assertTrue(any("unresolved declared decisions" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
