from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from support import CONFIG, active_notes, done_summary, write_task

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import Backlog, BacklogError, Task, load_backlog  # noqa: E402
from current_spec import coverage, inventory  # noqa: E402


class BacklogStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "backlog/tasks").mkdir(parents=True)
        (self.root / "backlog.config.yml").write_text(CONFIG, encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_empty_backlog_is_valid(self) -> None:
        self.assertEqual(load_backlog(self.root).tasks, {})

    def test_nonempty_backlog_requires_one_campaign(self) -> None:
        write_task(self.root, "BGOW-002")
        with self.assertRaisesRegex(BacklogError, "exactly one task labelled campaign"):
            load_backlog(self.root)

    def test_unknown_dependency_and_cycle_fail_closed(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", dependencies=("BGOW-999",))
        with self.assertRaisesRegex(BacklogError, "unknown dependencies"):
            load_backlog(self.root)
        write_task(self.root, "BGOW-001.01", dependencies=("BGOW-001.02",))
        write_task(self.root, "BGOW-001.02", dependencies=("BGOW-001.01",))
        with self.assertRaisesRegex(BacklogError, "dependency cycle"):
            load_backlog(self.root)

    def test_done_task_requires_exact_independent_review_evidence(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary="Review verdict: PASS",
        )
        with self.assertRaisesRegex(BacklogError, "lacks attempt"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("1" * 40, reviewed_candidate="2" * 40),
        )
        with self.assertRaisesRegex(BacklogError, "did not bind"):
            load_backlog(self.root)

    def test_done_task_requires_reviewed_commit_to_be_integrated_exactly(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("1" * 40, integration="2" * 40),
        )
        with self.assertRaisesRegex(BacklogError, "differs from the reviewed candidate"):
            load_backlog(self.root)

    def test_duplicate_yaml_key_is_rejected(self) -> None:
        path = write_task(self.root, "BGOW-001", campaign=True)
        path.write_text(path.read_text(encoding="utf-8").replace("title: Task", "title: A\ntitle: B"), encoding="utf-8")
        with self.assertRaisesRegex(BacklogError, "duplicate YAML key"):
            load_backlog(self.root)

    def test_nested_task_is_rooted_at_top_level_campaign(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01")
        write_task(self.root, "BGOW-001.01.01")
        self.assertEqual(set(load_backlog(self.root).tasks), {
            "BGOW-001", "BGOW-001.01", "BGOW-001.01.01"
        })

        write_task(self.root, "BGOW-002")
        with self.assertRaisesRegex(BacklogError, "must be nested under campaign"):
            load_backlog(self.root)

    def test_parent_cycle_and_mismatched_nested_parent_are_rejected(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", parent="BGOW-001.02")
        write_task(self.root, "BGOW-001.02", parent="BGOW-001.01")
        with self.assertRaisesRegex(BacklogError, "parent cycle"):
            load_backlog(self.root)

        write_task(self.root, "BGOW-001.01", parent="BGOW-001")
        write_task(self.root, "BGOW-001.02", parent="BGOW-001")
        write_task(self.root, "BGOW-001.01.01", parent="BGOW-001")
        with self.assertRaisesRegex(BacklogError, "does not match nested task id"):
            load_backlog(self.root)

    def test_active_task_requires_durable_recovery_notes(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(
            self.root,
            "BGOW-001.01",
            status="In Progress",
            plan="Implement and test.",
        )
        with self.assertRaisesRegex(BacklogError, "lacks attempt"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.01",
            status="Rework",
            plan="Repair and retest.",
            notes=active_notes(attempt=2, branch="worker/BGOW-001.01/attempt-2"),
        )
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.01"].status, "Rework")

        write_task(
            self.root,
            "BGOW-001.01",
            status="In Progress",
            plan="Implement and test.",
            notes=active_notes(branch="unsafe..branch"),
        )
        with self.assertRaisesRegex(BacklogError, "safe Git branch"):
            load_backlog(self.root)

    def test_complete_done_evidence_is_accepted(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        candidate = "1" * 40
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate, assigned_base="0" * 40),
        )
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.01"].status, "Done")

    def test_contradictory_duplicate_evidence_is_rejected(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        candidate = "1" * 40
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate) + "\nReview verdict: FAIL",
        )
        with self.assertRaisesRegex(BacklogError, "duplicate review_verdict"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate),
        )
        write_task(
            self.root,
            "BGOW-001",
            campaign=True,
            status="Done",
            checked=True,
            plan="Complete the campaign.",
            summary=(
                f"Reviewed commit: {candidate}\n"
                "Specification review: PASS\n"
                "Repository verification: PASS\n"
                "Residual tasks: 0\n"
                "Residual tasks: 5"
            ),
        )
        with self.assertRaisesRegex(BacklogError, "duplicate residual_tasks"):
            load_backlog(self.root)

    def test_fenced_examples_do_not_supply_or_duplicate_control_fields(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="In Progress",
            plan="Implement and test.",
            notes="```text\nAttempt: 1\nWorker branch: forged/example\nVerification commands: false\n```",
        )
        with self.assertRaisesRegex(BacklogError, "lacks attempt"):
            load_backlog(self.root)

        candidate = "1" * 40
        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=(
                done_summary(candidate)
                + "\n```text\nReview verdict: FAIL\n## Final Summary\n```"
            ),
        )
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.01"].status, "Done")

    def test_serial_workflow_rejects_multiple_active_tasks(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(
            self.root,
            "BGOW-001.01",
            status="In Progress",
            plan="First task.",
            notes=active_notes(branch="worker/BGOW-001.01/attempt-1"),
        )
        write_task(
            self.root,
            "BGOW-001.02",
            status="Rework",
            plan="Second task.",
            notes=active_notes(branch="worker/BGOW-001.02/attempt-1"),
        )
        with self.assertRaisesRegex(BacklogError, "only one active"):
            load_backlog(self.root)

    def test_duplicate_sections_are_rejected(self) -> None:
        path = write_task(self.root, "BGOW-001", campaign=True)
        path.write_text(
            path.read_text(encoding="utf-8") + "\n## Description\n\nDuplicate.\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "duplicate section"):
            load_backlog(self.root)

    def test_tasks_require_exactly_one_existing_milestone(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        (self.root / "backlog/milestones/m-0 - full-implementation.md").unlink()
        with self.assertRaisesRegex(BacklogError, "exactly one active milestone"):
            load_backlog(self.root)

    def test_behavior_critical_config_drift_is_rejected(self) -> None:
        for old, new, field in (
            ('backlog_directory: "backlog"', 'backlog_directory: "alternate"', "backlog_directory"),
            ("zero_padded_ids: 3", "zero_padded_ids: 1", "zero_padded_ids"),
            (
                'statuses: ["To Do", "In Progress", "Rework", "Blocked", "Done"]',
                'statuses: ["To Do", "In Progress", "Review", "Done"]',
                "statuses",
            ),
        ):
            with self.subTest(field=field):
                (self.root / "backlog.config.yml").write_text(
                    CONFIG.replace(old, new), encoding="utf-8"
                )
                with self.assertRaisesRegex(BacklogError, field):
                    load_backlog(self.root)
        (self.root / "backlog.config.yml").write_text(CONFIG, encoding="utf-8")


class CurrentSpecTests(unittest.TestCase):
    def test_inventory_reads_current_canonical_documents(self) -> None:
        spec = inventory(ROOT)
        self.assertEqual(
            set(spec.categories),
            {
                "requirements",
                "acceptance",
                "contracts",
                "capabilities",
                "components",
                "integrations",
                "journeys",
                "risks",
                "work_packages",
                "canonical_files",
            },
        )
        self.assertTrue(all(spec.categories.values()))
        tracked = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "--", "docs", "baseline"],
            check=True,
            capture_output=True,
        ).stdout
        self.assertEqual(
            spec.categories["canonical_files"],
            frozenset(path.decode("utf-8") for path in tracked.split(b"\0") if path),
        )
        for category, identifier in (
            ("requirements", "WAL-001"),
            ("acceptance", "ACC-001"),
            ("contracts", "CTR-001"),
            ("capabilities", "CAP-001"),
            ("journeys", "J-01"),
            ("risks", "R-01"),
            ("work_packages", "WP-00"),
        ):
            self.assertIn(identifier, spec.categories[category])

    def test_coverage_requires_every_current_identifier(self) -> None:
        spec = inventory(ROOT)
        all_ids = "\n".join(sorted(spec.identifiers))
        references = sorted(spec.categories["canonical_files"])
        references[0] += "#covered-anchor"
        campaign = Task(
            path="backlog/tasks/bgow-001 - campaign.md",
            metadata={
                "id": "BGOW-001",
                "title": "Campaign",
                "status": "To Do",
                "labels": ["campaign"],
                "dependencies": [],
                "references": [],
            },
            body="",
            sections={},
        )
        task = Task(
            path="backlog/tasks/bgow-002 - work.md",
            metadata={
                "id": "BGOW-002",
                "title": "Work",
                "status": "To Do",
                "labels": [],
                "dependencies": [],
                "references": references,
            },
            body=all_ids,
            sections={},
        )
        report = coverage(ROOT, Backlog(config={}, tasks={campaign.id: campaign, task.id: task}))
        self.assertTrue(report["complete"])

        fenced_only = Task(task.path, task.metadata, f"```text\n{all_ids}\n```", {})
        report = coverage(
            ROOT,
            Backlog(config={}, tasks={campaign.id: campaign, task.id: fenced_only}),
        )
        self.assertFalse(report["complete"])
        self.assertGreater(report["missing_count"], 200)

        missing_task = Task(task.path, task.metadata, "WAL-001", {})
        report = coverage(
            ROOT,
            Backlog(config={}, tasks={campaign.id: campaign, task.id: missing_task}),
        )
        self.assertFalse(report["complete"])
        self.assertGreater(report["missing_count"], 200)
        self.assertTrue(report["mechanical_smoke_only"])

        missing_reference = Task(
            task.path,
            {**task.metadata, "references": references[1:]},
            all_ids,
            {},
        )
        report = coverage(
            ROOT,
            Backlog(config={}, tasks={campaign.id: campaign, task.id: missing_reference}),
        )
        self.assertIn(references[0].split("#", 1)[0], report["missing_by_category"]["canonical_files"])


if __name__ == "__main__":
    unittest.main()
