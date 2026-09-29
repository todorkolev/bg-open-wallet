from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import Backlog, Task  # noqa: E402
from backlog_state import BacklogError  # noqa: E402
from completion import check as check_completion  # noqa: E402
from decisions import Decision  # noqa: E402
from status import summarize  # noqa: E402
from support import commit_all, done_summary, init_repo  # noqa: E402
from validate import validate_demo_matrix, validate_done_history  # noqa: E402


def task(
    task_id: str,
    status: str,
    *,
    campaign: bool = False,
    summary: str = "",
    dependencies: tuple[str, ...] = (),
    blocking_decisions: str = "none",
) -> Task:
    return Task(
        path=f"backlog/tasks/{task_id.lower()} - task.md",
        metadata={
            "id": task_id,
            "title": task_id,
            "status": status,
            "labels": ["campaign"] if campaign else [],
            "dependencies": list(dependencies),
            "references": [],
        },
        body="",
        sections={
            "description": f"Blocking decisions: {blocking_decisions}",
            "final summary": summary,
        },
    )


class StatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        commit_all(self.repo)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_empty_is_idle(self) -> None:
        with patch("status.load_backlog", return_value=Backlog(config={}, tasks={})), patch(
            "status.load_decisions", return_value={}
        ):
            self.assertEqual(summarize(self.repo)["state"], "IDLE")

    def test_missing_current_doc_coverage_forces_replan(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        ledger = Backlog(config={}, tasks={campaign.id: campaign})
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": False, "missing_count": 1}
        ), patch(
            "status.load_decisions", return_value={}
        ):
            self.assertEqual(summarize(self.repo)["state"], "REPLAN_REQUIRED")

    def test_done_work_enters_final_review_not_automatic_complete(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        work = task("BGOW-001.01", "Done")
        ledger = Backlog(config={}, tasks={campaign.id: campaign, work.id: work})
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch(
            "status.load_decisions", return_value={}
        ):
            self.assertEqual(summarize(self.repo)["state"], "FINAL_REVIEW")

    def test_ready_requires_an_eligible_task_and_clean_tree(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        blocked = task("BGOW-001.01", "Blocked")
        waiting = task(
            "BGOW-001.02", "To Do", dependencies=("BGOW-001.01",)
        )
        ledger = Backlog(
            config={}, tasks={item.id: item for item in (campaign, blocked, waiting)}
        )
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value={}):
            self.assertEqual(summarize(self.repo)["state"], "WAITING")

        (self.repo / "dirty.txt").write_text("dirty\n", encoding="utf-8")
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value={}):
            self.assertEqual(summarize(self.repo)["state"], "DIRTY")

    def test_demo_pending_is_visible_and_does_not_block_eligible_work(self) -> None:
        campaign = task("BGOW-001", "In Progress", campaign=True)
        pending = task("BGOW-001.01", "Demo Pending")
        ready = task("BGOW-001.02", "To Do", dependencies=(pending.id,))
        ledger = Backlog(
            config={}, tasks={item.id: item for item in (campaign, pending, ready)}
        )
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value={}):
            report = summarize(self.repo)
        self.assertEqual(report["state"], "READY")
        self.assertEqual(report["task_counts"]["Demo Pending"], 1)
        self.assertEqual(report["runnable_task_ids"], [ready.id])

        waiting = Backlog(config={}, tasks={campaign.id: campaign, pending.id: pending})
        with patch("status.load_backlog", return_value=waiting), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value={}):
            self.assertEqual(summarize(self.repo)["state"], "DEMO_PENDING")

    def test_demo_matrix_smoke_checks_format_and_exact_pending_ac_identities(self) -> None:
        candidate = "a" * 40
        pending = Task(
            path="backlog/tasks/bgow-001.01 - task.md",
            metadata={"id": "BGOW-001.01", "status": "Demo Pending", "labels": []},
            body="",
            sections={
                "acceptance criteria": "- [ ] #6 A human demonstrates the result in the demo environment.",
                "final summary": (
                    done_summary(candidate) + "\nDeferred human-demo ACs: #6"
                ),
            },
        )
        ledger = Backlog(config={}, tasks={pending.id: pending})
        row = {
            "sequence": 3,
            "task": pending.id,
            "candidate": candidate,
            "ac_id": 6,
            "selected_profile": "SYNTHETIC_E2E_V1",
            "run_environment": "isolated synthetic demo",
            "command": "make demo-smoke",
            "observation": "evidence/demo-6.json",
        }
        self.assertEqual(validate_demo_matrix([row], ledger), [])
        self.assertTrue(
            any("exactly match the ledger" in error for error in validate_demo_matrix([{
                **row, "ac_id": 7
            }], ledger))
        )
        self.assertTrue(
            any("field set" in error for error in validate_demo_matrix([{
                **row, "unexpected": True
            }], ledger))
        )
        self.assertTrue(
            any("exactly match the ledger" in error for error in validate_demo_matrix([{
                **row, "candidate": "b" * 40
            }], ledger))
        )
        self.assertTrue(
            any("duplicate task/candidate/AC" in error for error in validate_demo_matrix([
                row, {**row, "sequence": 4}
            ], ledger))
        )
        self.assertTrue(
            any("non-increasing sequence" in error for error in validate_demo_matrix([
                {**row, "sequence": 4}, row
            ], ledger))
        )

    def test_unrelated_open_p0_is_diagnostic_at_final_review(self) -> None:
        campaign = task("BGOW-001", "Done", campaign=True)
        work = task("BGOW-001.01", "Done")
        ledger = Backlog(config={}, tasks={campaign.id: campaign, work.id: work})
        open_p0 = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")
        }
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value=open_p0):
            report = summarize(self.repo)
        self.assertEqual(report["state"], "FINAL_REVIEW")
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])

    def test_campaign_declared_open_decision_blocks_final_review(self) -> None:
        campaign = task(
            "BGOW-001", "Done", campaign=True, blocking_decisions="Q-01"
        )
        work = task("BGOW-001.01", "Done")
        ledger = Backlog(config={}, tasks={campaign.id: campaign, work.id: work})
        decisions = {"Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")}
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value=decisions):
            report = summarize(self.repo)
        self.assertEqual(report["state"], "BLOCKED")
        self.assertEqual(report["task_decision_blockers"], {"BGOW-001": ["Q-01"]})

    def test_unrelated_task_decision_does_not_mask_runnable_work(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        decision_blocked = task(
            "BGOW-001.01",
            "To Do",
            blocking_decisions="Q-13",
        )
        runnable = task("BGOW-001.02", "To Do")
        ledger = Backlog(
            config={},
            tasks={item.id: item for item in (campaign, decision_blocked, runnable)},
        )
        decisions = {
            "Q-13": Decision("Q-13", "P1", "OPEN", "UNASSIGNED", "—")
        }
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value=decisions):
            report = summarize(self.repo)
        self.assertEqual(report["state"], "READY")
        self.assertEqual(report["runnable_task_ids"], ["BGOW-001.02"])
        self.assertEqual(report["task_decision_blockers"], {"BGOW-001.01": ["Q-13"]})

    def test_open_p0_does_not_mask_task_with_no_blocking_decisions(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        decision_blocked = task(
            "BGOW-001.01",
            "To Do",
            blocking_decisions="Q-01",
        )
        foundation = task("BGOW-001.02", "To Do")
        ledger = Backlog(
            config={},
            tasks={item.id: item for item in (campaign, decision_blocked, foundation)},
        )
        decisions = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")
        }
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value=decisions):
            report = summarize(self.repo)
        self.assertEqual(report["state"], "READY")
        self.assertEqual(report["runnable_task_ids"], ["BGOW-001.02"])
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])

    def test_unrelated_open_p0_does_not_mask_waiting_dependency_graph(self) -> None:
        campaign = task("BGOW-001", "To Do", campaign=True)
        blocked = task("BGOW-001.01", "Blocked")
        waiting = task("BGOW-001.02", "To Do", dependencies=("BGOW-001.01",))
        ledger = Backlog(
            config={}, tasks={item.id: item for item in (campaign, blocked, waiting)}
        )
        decisions = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")
        }
        with patch("status.load_backlog", return_value=ledger), patch(
            "status.coverage", return_value={"complete": True}
        ), patch("status.load_decisions", return_value=decisions):
            report = summarize(self.repo)

        self.assertEqual(report["state"], "WAITING")
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])


class CompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        campaign_path = self.repo / "backlog/tasks/bgow-001 - task.md"
        campaign_path.parent.mkdir(parents=True, exist_ok=True)
        campaign_path.write_text("planned campaign state\n", encoding="utf-8")
        work_path = self.repo / "backlog/tasks/bgow-001.01 - task.md"
        work_path.write_text("active work state\n", encoding="utf-8")
        self.base = commit_all(self.repo, "chore: initialize test repository")
        (self.repo / "implementation.txt").write_text("complete\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: complete implementation")
        work_path.write_text("done state\n", encoding="utf-8")
        self.reviewed = commit_all(self.repo, "chore: record reviewed task completion")
        campaign_path.write_text("final state\n", encoding="utf-8")
        self.head = commit_all(self.repo, "chore: record final review")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def ledger(self, reviewed: str, work_status: str = "Done") -> Backlog:
        summary = (
            f"Reviewed commit: {reviewed}\n"
            "Specification review: PASS\n"
            "Repository verification: PASS\n"
            "Residual tasks: 0"
        )
        campaign = task("BGOW-001", "Done", campaign=True, summary=summary)
        evidence = done_summary(
            self.candidate,
            assigned_base=self.base,
        )
        work = task("BGOW-001.01", work_status, summary=evidence)
        return Backlog(config={}, tasks={campaign.id: campaign, work.id: work})

    def completion_backlog_loader(self, current: Backlog):
        campaign = current.campaign
        assert campaign is not None
        reviewed_campaign = Task(
            campaign.path,
            {**campaign.metadata, "status": "To Do"},
            campaign.body,
            {**campaign.sections, "final summary": ""},
        )
        reviewed = Backlog(
            config=current.config,
            tasks={
                reviewed_campaign.id: reviewed_campaign,
                **{
                    item.id: item
                    for item in current.tasks.values()
                    if not item.is_campaign
                },
            },
        )

        def load(_root: Path, *, ref: str | None = None) -> Backlog:
            return reviewed if ref == self.reviewed else current

        return load

    @staticmethod
    def passing_gate() -> dict[str, object]:
        return {"command": ["make", "verify"], "exit_code": 0, "passed": True}

    def test_exact_final_review_and_zero_residual_can_close(self) -> None:
        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            self.assertTrue(check_completion(self.repo)["complete"])

    def test_final_campaign_state_cannot_rewrite_the_reviewed_contract(self) -> None:
        reviewed_ledger = self.ledger(self.reviewed)
        campaign = reviewed_ledger.campaign
        assert campaign is not None
        rewritten_campaign = Task(
            campaign.path,
            {**campaign.metadata, "references": ["docs/reduced-scope.md"]},
            campaign.body,
            campaign.sections,
        )
        current = Backlog(
            config={},
            tasks={
                rewritten_campaign.id: rewritten_campaign,
                **{
                    item.id: item
                    for item in reviewed_ledger.tasks.values()
                    if not item.is_campaign
                },
            },
        )
        reviewed_loader = self.completion_backlog_loader(reviewed_ledger)

        def load(root: Path, *, ref: str | None = None) -> Backlog:
            if ref == self.reviewed:
                return reviewed_loader(root, ref=ref)
            return current

        with patch("completion.load_backlog", side_effect=load), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn(
            "FINAL_STATE_REWRITES_PLANNING_CONTRACT", report["blockers"]
        )

    def test_final_campaign_state_rejects_executable_task_file_mode(self) -> None:
        subprocess.run(
            ["git", "-C", str(self.repo), "reset", "--hard", self.reviewed],
            check=True,
            capture_output=True,
        )
        campaign_path = self.repo / "backlog/tasks/bgow-001 - task.md"
        campaign_path.write_text("final state\n", encoding="utf-8")
        campaign_path.chmod(0o755)
        commit_all(self.repo, "chore: record executable final campaign state")
        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn(
            "FINAL_STATE_REWRITES_PLANNING_CONTRACT", report["blockers"]
        )

    def test_final_state_cannot_hide_intermediate_history(self) -> None:
        hidden = self.repo / "hidden.txt"
        hidden.write_text("unreviewed\n", encoding="utf-8")
        commit_all(self.repo, "feat: add unreviewed intermediate content")
        hidden.unlink()
        commit_all(self.repo, "chore: hide unreviewed intermediate content")
        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("FINAL_REVIEW_NOT_BOUND_TO_IMPLEMENTATION_COMMIT", report["blockers"])

    def test_false_complete_rejects_stale_review_missing_coverage_or_unfinished(self) -> None:
        ledger = self.ledger("0" * 40, "Blocked")
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": False, "missing_count": 3}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("FINAL_REVIEW_NOT_BOUND_TO_IMPLEMENTATION_COMMIT", report["blockers"])
        self.assertIn("CURRENT_DOC_COVERAGE_INCOMPLETE", report["blockers"])
        self.assertIn("UNFINISHED_TASKS", report["blockers"])

    def test_demo_pending_always_blocks_campaign_completion(self) -> None:
        ledger = self.ledger(self.reviewed, "Demo Pending")
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("UNFINISHED_TASKS", report["blockers"])

    def test_forged_done_candidate_is_rejected_from_history(self) -> None:
        valid = self.ledger(self.reviewed)
        done_work = valid.tasks["BGOW-001.01"]
        candidate_work = Task(
            done_work.path,
            {**done_work.metadata, "status": "In Progress"},
            done_work.body,
            {**done_work.sections, "final summary": ""},
        )
        candidate_ledger = Backlog(
            config={},
            tasks={valid.campaign.id: valid.campaign, candidate_work.id: candidate_work},
        )
        with patch(
            "validate.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "validate.load_backlog",
            side_effect=lambda _root, *, ref=None: (
                candidate_ledger if ref == self.candidate else valid
            ),
        ):
            self.assertEqual(validate_done_history(self.repo, valid, self.head), [])
        forged_summary = done_summary("f" * 40, assigned_base=self.reviewed)
        forged = task("BGOW-001.01", "Done", summary=forged_summary)
        ledger = Backlog(
            config={},
            tasks={valid.campaign.id: valid.campaign, forged.id: forged},
        )
        with patch(
            "validate.verify_candidate", side_effect=BacklogError("candidate does not exist")
        ):
            errors = validate_done_history(self.repo, ledger, self.head)
        self.assertTrue(any("candidate replay failed" in error for error in errors))

    def test_repository_gate_blocks_while_unrelated_p0_stays_diagnostic(self) -> None:
        open_p0 = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")
        }
        failed_gate = {"command": ["make", "verify"], "exit_code": 1, "passed": False}
        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value=open_p0), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch("completion._repository_gate", return_value=failed_gate):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("REPOSITORY_VERIFICATION_FAILED", report["blockers"])
        self.assertNotIn("UNRESOLVED_P0_DECISIONS", report["blockers"])
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])
        self.assertFalse(report["reviewer_identity_authenticated"])

    def test_campaign_declared_open_decision_blocks_completion(self) -> None:
        ledger = self.ledger(self.reviewed)
        campaign = task(
            "BGOW-001",
            "Done",
            campaign=True,
            summary=ledger.campaign.section("Final Summary"),
            blocking_decisions="Q-01",
        )
        ledger = Backlog(
            config={},
            tasks={campaign.id: campaign, **{
                item.id: item for item in ledger.tasks.values() if not item.is_campaign
            }},
        )
        decisions = {"Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")}
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value=decisions), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch("completion._repository_gate", return_value=self.passing_gate()):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("UNRESOLVED_TASK_DECISIONS", report["blockers"])
        self.assertEqual(report["task_decision_blockers"], {"BGOW-001": ["Q-01"]})

    def test_repository_mutation_during_gate_blocks_completion(self) -> None:
        def mutating_gate(_root: Path) -> dict[str, object]:
            (self.repo / "mutated-during-gate.txt").write_text(
                "unexpected mutation\n", encoding="utf-8"
            )
            return self.passing_gate()

        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch("completion._repository_gate", side_effect=mutating_gate):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertFalse(report["repository_unchanged_during_verification"])
        self.assertIn("REPOSITORY_CHANGED_DURING_VERIFICATION", report["blockers"])

    def test_final_attempt_must_match_assigned_base_attempt(self) -> None:
        ledger = self.ledger(self.reviewed)
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value={}), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 2}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertIn("BGOW-001.01_ATTEMPT_BINDING_MISMATCH", report["blockers"])

    def test_task_specific_open_decision_blocks_completion(self) -> None:
        ledger = self.ledger(self.reviewed)
        work = ledger.tasks["BGOW-001.01"]
        blocked_work = Task(
            work.path,
            work.metadata,
            work.body,
            {**work.sections, "description": "Blocking decisions: Q-13"},
        )
        ledger = Backlog(
            config={},
            tasks={ledger.campaign.id: ledger.campaign, blocked_work.id: blocked_work},
        )
        decisions = {
            "Q-13": Decision("Q-13", "P1", "OPEN", "UNASSIGNED", "—")
        }
        with patch(
            "completion.load_backlog", side_effect=self.completion_backlog_loader(ledger)
        ), patch(
            "completion.coverage", return_value={"complete": True, "missing_count": 0}
        ), patch("completion.load_decisions", return_value=decisions), patch(
            "completion.verify_candidate", return_value={"valid": True, "attempt": 1}
        ), patch(
            "completion._repository_gate", return_value=self.passing_gate()
        ):
            report = check_completion(self.repo)
        self.assertFalse(report["complete"])
        self.assertEqual(report["task_decision_blockers"], {"BGOW-001.01": ["Q-13"]})
        self.assertIn("UNRESOLVED_TASK_DECISIONS", report["blockers"])


if __name__ == "__main__":
    unittest.main()
