from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from support import CONFIG, active_notes, commit_all, done_summary, init_repo, write_task

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import (  # noqa: E402
    FINAL_REVIEW_ARTIFACT_PATHS,
    HUMAN_DEMO_ACTION_RE,
    IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
    Backlog,
    BacklogError,
    NUMBERED_AC_RE,
    Task,
    _human_demo_ids,
    _unchecked_human_demo_ids,
    load_backlog,
)
from current_spec import (  # noqa: E402
    CANONICAL_INPUT_SET_DOMAIN,
    CANONICAL_INPUT_SET_VERSION,
    DERIVED_OUTPUT_ROOTS,
    _canonical_control_ids,
    _control_refs,
    _delivery_gate_ids,
    _jcs_bytes,
    canonical_snapshot_digest,
    canonical_snapshot_descriptor,
    coverage,
    inventory,
)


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

    def test_reviewed_plan_requires_executable_contract_fields(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", plan="")
        with self.assertRaisesRegex(BacklogError, "requires an implementation plan"):
            load_backlog(self.root)

        write_task(self.root, "BGOW-001.01", modified_files=())
        with self.assertRaisesRegex(BacklogError, "requires modified_files"):
            load_backlog(self.root)

        task_path = write_task(self.root, "BGOW-001.01")
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "references: [docs/requirements/wallet.md]",
                "references: [https://example.invalid/spec]",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "local canonical docs/ or baseline"):
            load_backlog(self.root)

        write_task(self.root, "BGOW-001", campaign=True, plan="")
        task_path = write_task(self.root, "BGOW-001.01")
        with self.assertRaisesRegex(BacklogError, "requires an implementation plan"):
            load_backlog(self.root)

        campaign_path = write_task(self.root, "BGOW-001", campaign=True)
        campaign_path.write_text(
            campaign_path.read_text(encoding="utf-8").replace(
                "Execute the exact reviewed task contract.", ""
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "requires an implementation plan"):
            load_backlog(self.root)

    def test_plan_rejects_intrinsically_unexecutable_or_unnormalized_scopes(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        cases = (
            (False, ".gitmodules"),
            (False, "upstream"),
            (False, "docs"),
            (False, "baseline"),
            (False, "automation"),
            (False, ".agents"),
            (False, "backlog/tasks"),
            (True, ".gitmodules"),
            (True, "upstream"),
            (True, "docs"),
            (True, "baseline"),
            (True, "backlog/tasks"),
        )
        for controlled, scope in cases:
            with self.subTest(controlled=controlled, scope=scope):
                write_task(
                    self.root,
                    "BGOW-001.01",
                    controlled_change=controlled,
                    modified_files=(scope,),
                )
                with self.assertRaisesRegex(BacklogError, "intrinsically unexecutable"):
                    load_backlog(self.root)

        for scope in (
            ".",
            "packages//example",
            "packages/./example",
            "packages/example/",
            "packages/example//",
        ):
            with self.subTest(scope=scope):
                write_task(
                    self.root,
                    "BGOW-001.01",
                    modified_files=(scope,),
                )
                with self.assertRaisesRegex(BacklogError, "normalized project-relative"):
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

    def test_demo_pending_requires_only_named_human_demo_ac_and_all_dod_checked(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        candidate = "1" * 40
        summary = done_summary(candidate, assigned_base="0" * 40) + "\nDeferred human-demo ACs: #1"
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=summary,
        )
        original = path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.01"].status, "Demo Pending")

        path.write_text(
            original.replace("#1 A human demonstrates the result", "#1 Observable"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "human-demo acceptance criteria"):
            load_backlog(self.root)

    def test_human_demo_eligibility_requires_a_human_performing_the_demo(self) -> None:
        source_ledger = load_backlog(ROOT)
        source_task = source_ledger.tasks["BGOW-001.163"]
        source_criteria = {
            int(identifier): text
            for _mark, identifier, text in NUMBERED_AC_RE.findall(
                source_task.section("Acceptance Criteria")
            )
        }
        self.assertEqual(_human_demo_ids(source_task), {6})
        self.assertIn(5, _human_demo_ids(source_ledger.tasks["BGOW-001.144"]))
        self.assertIn(6, _human_demo_ids(source_ledger.tasks["BGOW-001.46"]))
        self.assertIn(6, _human_demo_ids(source_ledger.tasks["BGOW-001.150"]))

        write_task(self.root, "BGOW-001", campaign=True)
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=(
                done_summary("6" * 40)
                + "\nDeferred human-demo ACs: #1"
            ),
        )
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                f"- [ ] #1 {source_criteria[1]}",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "deferred identifiers must name human-demo"):
            load_backlog(self.root)

    def test_human_demo_action_accepts_one_interposed_clause_only(self) -> None:
        clause = "x" * 100
        for text in (
            "In the final walkthrough a human, in the declared run environment, reads the wording.",
            "In that walkthrough the human and an independent reviewer, in the declared run environment, repeat it.",
            f"In the walkthrough a human, {clause}, observes the result.",
            "No fake Done until a human demonstrates the result in the final walkthrough.",
            "this task has no surface of its own, so in that walkthrough a human, in the declared run environment, observes its effects only through the live flows",
        ):
            with self.subTest(text=text):
                self.assertIsNotNone(HUMAN_DEMO_ACTION_RE.search(text))
        for text in (
            "A staged handoff, not human-demo PASS; after the final walkthrough the summary is read.",
            "The service, in the declared run environment, reads the walkthrough log.",
            "A human-readable report, in the declared run environment, reads the walkthrough log.",
            "No human, in the declared run environment, reads the walkthrough log.",
            "A human. In the declared run environment the tool reads the walkthrough log.",
            "A human, in the declared run environment; reads the walkthrough log.",
            "A human, in the declared run environment, as owner, reads the walkthrough log.",
            f"A human, {clause}x, reads the walkthrough log.",
        ):
            with self.subTest(text=text):
                self.assertIsNone(HUMAN_DEMO_ACTION_RE.search(text))
        self.assertEqual(_human_demo_ids(load_backlog(ROOT).tasks["BGOW-001.167"]), {6})

    def test_interposed_clause_human_demo_ac_is_guarded_and_deferrable(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("6" * 40, assigned_base="0" * 40) + "\nDeferred human-demo ACs: #1",
        )
        base = path.read_text(encoding="utf-8")
        path.write_text(
            base.replace(
                "- [x] #1 Observable result",
                "- [ ] #1 In the final walkthrough a human, in the declared run environment, reads the result.",
            ),
            encoding="utf-8",
        )
        task = load_backlog(self.root).tasks["BGOW-001.01"]
        self.assertEqual(task.status, "Demo Pending")
        self.assertEqual(_unchecked_human_demo_ids(task), [1])
        path.write_text(
            base.replace(
                "- [x] #1 Observable result",
                "- [ ] #1 A staged handoff, not human-demo PASS; after the final walkthrough the summary is reviewed.",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "deferred identifiers must name human-demo"):
            load_backlog(self.root)

    def test_demo_pending_rejects_unchecked_dod_duplicate_ids_and_demo_evidence(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        candidate = "2" * 40
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate) + "\nDeferred human-demo ACs: #1",
        )
        original = path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        )
        path.write_text(
            original.replace(
                "- [x] #1 Tests and independent review pass",
                "- [ ] #1 Tests and independent review pass",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "every DoD item checked"):
            load_backlog(self.root)

        path.write_text(
            original.replace("Deferred human-demo ACs: #1", "Deferred human-demo ACs: #1, #1"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "unique and ordered"):
            load_backlog(self.root)

        path.write_text(
            original + "\nDemo evidence: #1 PASS forged-demo-proof",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "cannot claim final-demo evidence"):
            load_backlog(self.root)

    def test_demo_pending_rejects_checked_deferred_ac_and_other_unchecked_ac(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("3" * 40) + "\nDeferred human-demo ACs: #1",
        )
        text = path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.\n- [ ] #2 Engineering check",
        )
        path.write_text(text, encoding="utf-8")

        checked_deferred = text.replace(
            "- [ ] #1 A human demonstrates the result",
            "- [x] #1 A human demonstrates the result",
        ).replace("- [ ] #2 Engineering check", "- [x] #2 Engineering check")
        path.write_text(checked_deferred, encoding="utf-8")
        with self.assertRaisesRegex(BacklogError, "only the exact deferred"):
            load_backlog(self.root)

        path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(BacklogError, "only the exact deferred"):
            load_backlog(self.root)

        path.write_text(
            text.replace("- [ ] #2 Engineering check", "- [x] #2 Engineering check"),
            encoding="utf-8",
        )
        load_backlog(self.root)

        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "Deferred human-demo ACs: #1", "Deferred human-demo ACs: #1\nDeferred human-demo ACs: #1"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "invalid or duplicate Deferred"):
            load_backlog(self.root)

    def test_active_ordinary_dependency_can_use_demo_pending_but_index_cannot(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        pending_path = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("4" * 40) + "\nDeferred human-demo ACs: #1",
        )
        pending_path.write_text(
            pending_path.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                "- [ ] #1 A human demonstrates the result in the demo environment.",
            ),
            encoding="utf-8",
        )
        write_task(
            self.root,
            "BGOW-001.02",
            status="In Progress",
            dependencies=("BGOW-001.01",),
            notes=active_notes(),
            plan="Implement and test.",
        )
        load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.02",
            status="In Progress",
            dependencies=("BGOW-001.01",),
            notes=active_notes(),
            plan="Implement and test.",
            evidence_gate="INDEX",
        )
        with self.assertRaisesRegex(BacklogError, "unfinished dependencies"):
            load_backlog(self.root)

    def test_done_campaign_requires_every_non_campaign_task_to_be_done(self) -> None:
        candidate = "1" * 40
        campaign_summary = (
            f"Reviewed commit: {candidate}\n"
            "Specification review: PASS\n"
            "Repository verification: PASS\n"
            "Residual tasks: 0"
        )
        write_task(
            self.root,
            "BGOW-001",
            campaign=True,
            status="Done",
            checked=True,
            plan="Complete the campaign.",
            summary=campaign_summary,
        )
        write_task(self.root, "BGOW-001.01")
        with self.assertRaisesRegex(
            BacklogError, "Done campaign has unfinished non-campaign tasks: BGOW-001.01"
        ):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.01",
            status="Done",
            checked=True,
            plan="Implement and test.",
            summary=done_summary(candidate),
        )
        self.assertEqual(load_backlog(self.root).campaign.status, "Done")

    def test_final_gates_reject_pending_ancestor_behind_done_engineering(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        pending = write_task(
            self.root, "BGOW-001.01", status="Demo Pending", checked=True,
            summary=done_summary("4" * 40) + "\nDeferred human-demo ACs: #1",
        )
        pending.write_text(pending.read_text().replace(
            "- [x] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        ))
        write_task(
            self.root, "BGOW-001.02", status="Done", checked=True,
            dependencies=("BGOW-001.01",), summary=done_summary("5" * 40),
        )
        load_backlog(self.root)
        for gate in ({"evidence_gate": "INDEX"}, {"release_gate": "FINAL"}):
            for status in ("In Progress", "Done"):
                with self.subTest(gate=gate, status=status):
                    write_task(
                        self.root, "BGOW-001.03", status=status,
                        dependencies=("BGOW-001.02",), checked=status == "Done",
                        notes=active_notes(), summary=done_summary("6" * 40), **gate,
                    )
                    with self.assertRaisesRegex(
                        BacklogError, "unfinished dependencies: BGOW-001.01"
                    ):
                        load_backlog(self.root)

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

    def test_feature_plan_requires_transitive_g1_b10_g2_barrier(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", foundation_gate="G1")
        write_task(
            self.root,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
        )
        write_task(
            self.root,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
        )
        feature = write_task(
            self.root,
            "BGOW-001.04",
            dependencies=("BGOW-001.03",),
            feature=True,
        )
        feature.write_text(
            feature.read_text(encoding="utf-8").replace(
                "Implement WAL-001 and ACC-001.",
                "Implement WP-20, WAL-001 and ACC-001.",
            ),
            encoding="utf-8",
        )
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.04"].dependencies, (
            "BGOW-001.03",
        ))

    def test_orphaned_g2_or_feature_task_is_rejected(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", foundation_gate="G1")
        write_task(
            self.root,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
        )
        write_task(
            self.root,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.01",),
        )
        feature = write_task(self.root, "BGOW-001.04", feature=True)
        feature.write_text(
            feature.read_text(encoding="utf-8").replace(
                "Implement WAL-001 and ACC-001.",
                "Implement WP-40, WAL-001 and ACC-001.",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "G2 Foundation gate task"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
        )
        with self.assertRaisesRegex(BacklogError, "feature tasks must depend"):
            load_backlog(self.root)

    def test_feature_plan_requires_unique_labelled_foundation_markers(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        feature = write_task(self.root, "BGOW-001.01", feature=True)
        feature.write_text(
            feature.read_text(encoding="utf-8").replace(
                "Implement WAL-001 and ACC-001.",
                "Implement WP-99, WAL-001 and ACC-001.",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "exactly one G1, B10 and G2"):
            load_backlog(self.root)

        gate = write_task(self.root, "BGOW-001.02")
        gate.write_text(
            gate.read_text(encoding="utf-8").replace(
                "Blocking decisions: none",
                "Blocking decisions: none\n\nFoundation gate: G1",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "foundation label"):
            load_backlog(self.root)

    def test_feature_work_package_requires_explicit_feature_label(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        task = write_task(self.root, "BGOW-001.01", work_package="WP-50")
        task.write_text(
            task.read_text(encoding="utf-8").replace(
                "Implement WAL-001 and ACC-001.",
                "Implement WP-50, WAL-001 and ACC-001.",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "must have the feature label"):
            load_backlog(self.root)

    def test_work_package_marker_is_required_and_cannot_be_spoofed_by_label(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        task = write_task(self.root, "BGOW-001.01")
        task.write_text(
            task.read_text(encoding="utf-8").replace("Work package: WP-10\n", ""),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "exactly one Work package"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.01",
            feature=True,
            work_package="WP-10",
        )
        with self.assertRaisesRegex(BacklogError, "feature-labelled task"):
            load_backlog(self.root)

    def test_post_b10_platform_task_requires_b10_dependency_in_feature_plan(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", foundation_gate="G1")
        write_task(
            self.root,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
        )
        write_task(
            self.root,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
        )
        write_task(
            self.root,
            "BGOW-001.04",
            feature=True,
            work_package="WP-20",
            dependencies=("BGOW-001.03",),
        )
        write_task(self.root, "BGOW-001.05", work_package="WP-10")
        with self.assertRaisesRegex(BacklogError, "post-B10 WP-10 tasks"):
            load_backlog(self.root)

    def test_release_candidate_evidence_index_and_final_gate_order(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01", foundation_gate="G1")
        write_task(
            self.root,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
        )
        write_task(
            self.root,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
        )
        write_task(
            self.root,
            "BGOW-001.04",
            feature=True,
            work_package="WP-20",
            dependencies=("BGOW-001.03",),
        )
        write_task(
            self.root,
            "BGOW-001.05",
            feature=True,
            work_package="WP-90",
            dependencies=("BGOW-001.04",),
        )
        write_task(
            self.root,
            "BGOW-001.06",
            feature=True,
            work_package="WP-99",
            dependencies=("BGOW-001.05",),
        )
        write_task(
            self.root,
            "BGOW-001.07",
            feature=True,
            work_package="WP-99",
            release_gate="RC",
            dependencies=("BGOW-001.06",),
        )
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
        )
        write_task(
            self.root,
            "BGOW-001.09",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.08",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
        )
        self.assertEqual(load_backlog(self.root).tasks["BGOW-001.08"].dependencies, (
            "BGOW-001.07",
        ))

        write_task(
            self.root,
            "BGOW-001.08",
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=("docs/evidence/artifacts",),
        )
        with self.assertRaisesRegex(BacklogError, "intrinsically unexecutable"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=("integration/control-plane",),
        )
        with self.assertRaisesRegex(BacklogError, "exact implementation evidence index"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=(
                "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json",
            ),
        )
        with self.assertRaisesRegex(BacklogError, "index.dsse.json"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS + ("automation",),
        )
        with self.assertRaisesRegex(BacklogError, "must equal the three exact"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
        )

        write_task(
            self.root,
            "BGOW-001.09",
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.08",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
        )
        with self.assertRaisesRegex(BacklogError, "intrinsically unexecutable"):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.09",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.08",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS + ("integration/release",),
        )
        with self.assertRaisesRegex(
            BacklogError, "exact post-RC teardown-observation"
        ):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.09",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.08",),
            modified_files=tuple(reversed(FINAL_REVIEW_ARTIFACT_PATHS)),
        )
        with self.assertRaisesRegex(
            BacklogError, "exact post-RC teardown-observation"
        ):
            load_backlog(self.root)
        write_task(
            self.root,
            "BGOW-001.09",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.08",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
        )

        write_task(
            self.root,
            "BGOW-001.07",
            feature=True,
            work_package="WP-99",
            release_gate="RC",
            dependencies=("BGOW-001.04",),
        )
        with self.assertRaisesRegex(BacklogError, "every other pre-release"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.07",
            feature=True,
            work_package="WP-99",
            release_gate="RC",
            dependencies=("BGOW-001.06",),
        )
        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.06",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
        )
        with self.assertRaisesRegex(BacklogError, "INDEX must depend"):
            load_backlog(self.root)

        write_task(
            self.root,
            "BGOW-001.08",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.07",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
        )
        write_task(
            self.root,
            "BGOW-001.09",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.07",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
        )
        with self.assertRaisesRegex(BacklogError, "FINAL must depend"):
            load_backlog(self.root)

    def test_active_or_done_task_cannot_bypass_unfinished_dependencies(self) -> None:
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01")
        write_task(
            self.root,
            "BGOW-001.02",
            status="In Progress",
            dependencies=("BGOW-001.01",),
            plan="Implement only after the dependency.",
            notes=active_notes(branch="worker/BGOW-001.02/attempt-1"),
        )
        with self.assertRaisesRegex(BacklogError, "unfinished dependencies"):
            load_backlog(self.root)

    def test_duplicate_sections_are_rejected(self) -> None:
        path = write_task(self.root, "BGOW-001", campaign=True)
        path.write_text(
            path.read_text(encoding="utf-8") + "\n## Description\n\nDuplicate.\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "duplicate section"):
            load_backlog(self.root)

    def test_task_body_preamble_is_rejected(self) -> None:
        path = write_task(self.root, "BGOW-001", campaign=True)
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "---\n\n## Description", "---\n\nforged coverage text\n\n## Description"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BacklogError, "before the first H2"):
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
                'statuses: ["To Do", "In Progress", "Rework", "Blocked", "Demo Pending", "Done"]',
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

    def test_legacy_status_config_is_read_only_for_history_and_cannot_enable_demo_pending(self) -> None:
        init_repo(self.root)
        legacy = CONFIG.replace(
            'statuses: ["To Do", "In Progress", "Rework", "Blocked", "Demo Pending", "Done"]',
            'statuses: ["To Do", "In Progress", "Rework", "Blocked", "Done"]',
        )
        (self.root / "backlog.config.yml").write_text(legacy, encoding="utf-8")
        write_task(self.root, "BGOW-001", campaign=True)
        write_task(self.root, "BGOW-001.01")
        historical = commit_all(self.root, "chore: record legacy workflow")
        load_backlog(self.root, ref=historical)
        with self.assertRaisesRegex(BacklogError, "statuses must be"):
            load_backlog(self.root)

        pending = write_task(
            self.root,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            plan="Implement and test.",
            summary=done_summary("5" * 40) + "\nDeferred human-demo ACs: #1",
        )
        pending.write_text(
            pending.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                "- [ ] #1 A human demonstrates the result in the demo environment.",
            ),
            encoding="utf-8",
        )
        invalid_history = commit_all(self.root, "chore: forge pending state in legacy config")
        with self.assertRaisesRegex(BacklogError, "requires the current status configuration"):
            load_backlog(self.root, ref=invalid_history)


class CurrentSpecTests(unittest.TestCase):
    def test_inventory_reads_current_canonical_documents(self) -> None:
        spec = inventory(ROOT)
        self.assertEqual(
            set(spec.categories),
            {
                "requirements",
                "controls",
                "acceptance",
                "contracts",
                "capabilities",
                "components",
                "integrations",
                "journeys",
                "risks",
                "work_packages",
                "delivery_gates",
                "canonical_files",
            },
        )
        self.assertTrue(all(spec.categories.values()))
        tracked = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "--", "docs", "baseline"],
            check=True,
            capture_output=True,
        ).stdout
        tracked_paths = {
            path.decode("utf-8") for path in tracked.split(b"\0") if path
        }
        derived = {
            path
            for path in tracked_paths
            if any(
                path == root or path.startswith(root + "/")
                for root in DERIVED_OUTPUT_ROOTS
            )
        }
        self.assertEqual(spec.categories["canonical_files"], frozenset(tracked_paths - derived))
        self.assertEqual(spec.derived_outputs, frozenset(derived))
        self.assertEqual(len(spec.categories["controls"]), 146)
        self.assertEqual(
            spec.categories["delivery_gates"],
            frozenset(
                {f"DOR-{number:03d}" for number in range(1, 13)}
                | {f"DOD-{number:03d}" for number in range(1, 12)}
            ),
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

    def test_canonical_digest_excludes_derived_outputs_but_detects_input_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(
                ["git", "-C", str(root), "config", "user.name", "Test"], check=True
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "test@example.invalid"],
                check=True,
            )
            (root / "docs/requirements").mkdir(parents=True)
            (root / "baseline").mkdir()
            (root / "upstream/member-states").mkdir(parents=True)
            (root / "docs/requirements/spec.md").write_text("one\n", encoding="utf-8")
            (root / "baseline/versions.lock").write_text("one\n", encoding="utf-8")
            (root / ".gitmodules").write_text("# synthetic fixture\n", encoding="utf-8")
            (root / "upstream/README.md").write_text("owned\n", encoding="utf-8")
            (root / "upstream/member-states/README.md").write_text(
                "owned\n", encoding="utf-8"
            )
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "initial"], check=True
            )
            initial = canonical_snapshot_digest(root)

            derived = root / "docs/evidence/artifacts/synthetic-e2e-v1/index.json"
            derived.parent.mkdir(parents=True)
            derived.write_text("{}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "derived"], check=True
            )
            self.assertEqual(canonical_snapshot_digest(root), initial)

            (root / "docs/requirements/spec.md").write_text("two\n", encoding="utf-8")
            self.assertEqual(canonical_snapshot_digest(root), initial)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            staged = canonical_snapshot_digest(root)
            self.assertNotEqual(staged, initial)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "canonical"], check=True
            )
            self.assertEqual(canonical_snapshot_digest(root), staged)

    def test_canonical_descriptor_binds_gitmodules_modes_and_gitlink_oids(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "test@example.invalid"],
                check=True,
            )
            (root / "docs").mkdir()
            (root / "baseline").mkdir()
            (root / "upstream/member-states").mkdir(parents=True)
            (root / "docs/spec.md").write_text("spec\n", encoding="utf-8")
            (root / "baseline/profile.md").write_text("profile\n", encoding="utf-8")
            (root / ".gitmodules").write_text("# fixture\n", encoding="utf-8")
            (root / "upstream/README.md").write_text("owned\n", encoding="utf-8")
            (root / "upstream/member-states/README.md").write_text(
                "owned\n", encoding="utf-8"
            )
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "initial"], check=True
            )
            source_commit = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            ).stdout.strip()
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "160000",
                    source_commit,
                    "upstream/vendor",
                ],
                check=True,
            )
            descriptor = canonical_snapshot_descriptor(root)
            self.assertEqual(descriptor["domain"], CANONICAL_INPUT_SET_DOMAIN)
            records = descriptor["records"]
            self.assertEqual(
                [record["path"] for record in records],
                sorted(record["path"] for record in records),
            )
            self.assertIn(
                {
                    "git_object_id": source_commit,
                    "kind": "upstream_gitlink",
                    "path": "upstream/vendor",
                },
                records,
            )
            before_mode = canonical_snapshot_digest(root)
            subprocess.run(
                ["git", "-C", str(root), "update-index", "--chmod=+x", ".gitmodules"],
                check=True,
            )
            self.assertNotEqual(canonical_snapshot_digest(root), before_mode)

    def test_canonical_descriptor_jcs_golden_vector(self) -> None:
        descriptor = {
            "domain": "BGOW_CANONICAL_INPUT_SET_V1",
            "records": [
                {
                    "content_sha256": "00" * 32,
                    "kind": "canonical_blob",
                    "mode": "100644",
                    "path": "docs/пример.md",
                }
            ],
            "schema_version": "bgow-canonical-input-set-v1",
        }
        expected = (
            '{"domain":"BGOW_CANONICAL_INPUT_SET_V1","records":['
            '{"content_sha256":"0000000000000000000000000000000000000000000000000000000000000000",'
            '"kind":"canonical_blob","mode":"100644","path":"docs/пример.md"}],'
            '"schema_version":"bgow-canonical-input-set-v1"}'
        ).encode("utf-8")
        self.assertEqual(_jcs_bytes(descriptor), expected)
        self.assertFalse(expected.startswith(b"\xef\xbb\xbf"))
        self.assertFalse(expected.endswith(b"\n"))
        self.assertEqual(
            hashlib.sha256(expected).hexdigest(),
            "7634e2d28924870dbe9f147dab78796003dfb18796ce9f5992b1c8fcf50e9470",
        )
        with self.assertRaisesRegex(ValueError, "only string, list and object"):
            _jcs_bytes({"schema_version": 1.0})

    def test_canonical_descriptor_rejects_unexpected_upstream_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "docs").mkdir()
            (root / "baseline").mkdir()
            (root / "upstream/member-states").mkdir(parents=True)
            (root / "docs/spec.md").write_text("spec\n", encoding="utf-8")
            (root / "baseline/spec.md").write_text("baseline\n", encoding="utf-8")
            (root / ".gitmodules").write_text("# fixture\n", encoding="utf-8")
            (root / "upstream/README.md").write_text("owned\n", encoding="utf-8")
            (root / "upstream/member-states/README.md").write_text(
                "owned\n", encoding="utf-8"
            )
            (root / "upstream/unexpected.txt").write_text("unexpected\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            with self.assertRaisesRegex(ValueError, "non-gitlink under upstream"):
                canonical_snapshot_digest(root)
            with self.assertRaisesRegex(ValueError, "non-gitlink under upstream"):
                coverage(root, Backlog(config={}, tasks={}))

    def test_atomic_control_ranges_and_dynamic_registries_fail_closed(self) -> None:
        self.assertEqual(
            _control_refs(
                "WAL-005-C01–C03 and SRV-010-C01-SRV-010-C03"
            ),
            {
                "WAL-005-C01",
                "WAL-005-C02",
                "WAL-005-C03",
                "SRV-010-C01",
                "SRV-010-C02",
                "SRV-010-C03",
            },
        )
        with self.assertRaisesRegex(ValueError, "crosses parents"):
            _control_refs("WAL-005-C01–SRV-010-C03")
        with self.assertRaisesRegex(ValueError, "reversed"):
            _control_refs("WAL-005-C03–C01")

        trace = "control_id\nWAL-001-C01\nWAL-001-C02\n"
        self.assertEqual(
            _canonical_control_ids("WAL-001-C01 WAL-001-C02", trace),
            frozenset({"WAL-001-C01", "WAL-001-C02"}),
        )
        extended_trace = trace + "WAL-001-C03\n"
        self.assertIn(
            "WAL-001-C03",
            _canonical_control_ids(
                "WAL-001-C01 WAL-001-C02 WAL-001-C03", extended_trace
            ),
        )
        with self.assertRaisesRegex(ValueError, "control mismatch"):
            _canonical_control_ids("WAL-001-C01 WAL-001-C02", trace + "WAL-001-C03\n")

        gates = (
            '| <a id="dor-001"></a>`DOR-001` | ready |\n'
            '| <a id="dod-001"></a>`DOD-001` | done |\n'
        )
        self.assertEqual(
            _delivery_gate_ids(gates), frozenset({"DOR-001", "DOD-001"})
        )
        self.assertIn(
            "DOR-002",
            _delivery_gate_ids(
                gates + '| <a id="dor-002"></a>`DOR-002` | next |\n'
            ),
        )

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
        work_packages = sorted(spec.categories["work_packages"])

        def tasks_with_body(body: str, task_references: list[str]) -> list[Task]:
            return [
                Task(
                    path=f"backlog/tasks/bgow-001.{index:02d} - work.md",
                    metadata={
                        "id": f"BGOW-001.{index:02d}",
                        "title": "Work",
                        "status": "To Do",
                        "labels": [],
                        "dependencies": [],
                        "references": task_references if index == 1 else [],
                    },
                    body=body if index == 1 else "",
                    sections={"description": f"Work package: {work_package}"},
                )
                for index, work_package in enumerate(work_packages, 1)
            ]

        tasks = tasks_with_body(all_ids, references)
        ledger = {campaign.id: campaign, **{item.id: item for item in tasks}}
        report = coverage(ROOT, Backlog(config={}, tasks=ledger))
        self.assertTrue(report["complete"])
        descriptor = canonical_snapshot_descriptor(ROOT)
        self.assertEqual(
            report["canonical_input_set_version"], CANONICAL_INPUT_SET_VERSION
        )
        self.assertEqual(
            report["canonical_input_set_digest"], canonical_snapshot_digest(ROOT)
        )
        self.assertEqual(
            report["canonical_input_record_count"], len(descriptor["records"])
        )

        fenced_tasks = tasks_with_body(f"```text\n{all_ids}\n```", references)
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={campaign.id: campaign, **{item.id: item for item in fenced_tasks}},
            ),
        )
        self.assertFalse(report["complete"])
        self.assertGreater(report["missing_count"], 200)

        missing_tasks = tasks_with_body("WAL-001", references)
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={campaign.id: campaign, **{item.id: item for item in missing_tasks}},
            ),
        )
        self.assertFalse(report["complete"])
        self.assertGreater(report["missing_count"], 200)
        self.assertTrue(report["mechanical_smoke_only"])

        coarse_only = "\n".join(
            sorted(
                spec.identifiers
                - spec.categories["controls"]
                - spec.categories["delivery_gates"]
            )
        )
        coarse_tasks = tasks_with_body(coarse_only, references)
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={campaign.id: campaign, **{item.id: item for item in coarse_tasks}},
            ),
        )
        self.assertEqual(
            set(report["missing_by_category"]["controls"]),
            set(spec.categories["controls"]),
        )
        self.assertEqual(
            set(report["missing_by_category"]["delivery_gates"]),
            set(spec.categories["delivery_gates"]),
        )

        ranged_gate_body = (
            coarse_only
            + "\n"
            + "\n".join(sorted(spec.categories["controls"]))
            + "\nDOR-001–DOR-012\nDOD-001–DOD-011"
        )
        ranged_gate_tasks = tasks_with_body(ranged_gate_body, references)
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={
                    campaign.id: campaign,
                    **{item.id: item for item in ranged_gate_tasks},
                },
            ),
        )
        self.assertTrue(report["complete"])

        missing_reference_tasks = tasks_with_body(all_ids, references[1:])
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={
                    campaign.id: campaign,
                    **{item.id: item for item in missing_reference_tasks},
                },
            ),
        )
        self.assertIn(references[0].split("#", 1)[0], report["missing_by_category"]["canonical_files"])

        spoofed = tasks_with_body(all_ids, references)
        spoofed = [
            Task(
                item.path,
                item.metadata,
                item.body + "\nWP-99" if index == 0 else item.body,
                {"description": "Work package: WP-10"}
                if item.section("Description") == "Work package: WP-99"
                else item.sections,
            )
            for index, item in enumerate(spoofed)
        ]
        report = coverage(
            ROOT,
            Backlog(
                config={},
                tasks={campaign.id: campaign, **{item.id: item for item in spoofed}},
            ),
        )
        self.assertIn("WP-99", report["missing_by_category"]["work_packages"])


if __name__ == "__main__":
    unittest.main()
