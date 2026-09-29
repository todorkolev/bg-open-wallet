from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import (  # noqa: E402
    FINAL_REVIEW_ARTIFACT_PATHS,
    IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
    BacklogError,
    load_backlog,
    load_task_snapshot,
)
from support import (  # noqa: E402
    active_notes,
    commit_all,
    done_summary,
    git,
    init_repo,
    write_task,
)
from validate import validate_active_history, validate_done_history  # noqa: E402
from verify_candidate import verify  # noqa: E402
from decisions import runnable_task_ids  # noqa: E402
from manager_claim import _operate  # noqa: E402


def iam_deferral_line(
    kind: str,
    candidate: str,
    category: str = "test evidence",
    *,
    condition_id: str = "IAM-1-test-condition",
    recorded_candidate: str | None = None,
) -> str:
    result = {"staging": "STAGED", "settlement": "SETTLED"}[kind]
    record = {
        "schema": "bgow.iam-deferral-settlement.v1",
        "owner_task": "BGOW-001.01",
        "reviewed_candidate": recorded_candidate or candidate,
        "artefact_needed": category,
        "conditions": [
            {
                "artefact_needed": category,
                "condition": condition_id,
                "owner": "BGOW-001.01",
                "disposition": "OPEN",
            }
        ],
        "evidence": [
            {
                "kind": "IN_TREE_TEST",
                "selector": "automation/tests/test_candidate.py::final_demo",
                "digest": "a" * 64,
            }
        ],
        "result": result,
    }
    payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return f"IAM deferral {kind}: urn:sha256:{digest} {payload}"


class CandidateVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(
            self.repo,
            "BGOW-001.01",
            modified_files=("packages/example",),
            plan="Implement and test.",
        )
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "services/example").mkdir(parents=True)
        (self.repo / "services/example/source.txt").write_text("outside\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n"
            "- **Приоритет:** P0\n"
            "- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n"
            "- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        self.plan_base = commit_all(self.repo, "chore: commit implementation plan")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        self.base = commit_all(self.repo, "chore: activate task attempt 1")
        self.active_base = self.base

    def tearDown(self) -> None:
        self.temp.cleanup()

    def candidate(self, path: str) -> str:
        return self.candidate_paths((path,))

    def candidate_paths(self, paths: tuple[str, ...]) -> str:
        for path in paths:
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("candidate\n", encoding="utf-8")
        candidate = commit_all(self.repo, "feat: candidate")
        git(self.repo, "reset", "--hard", self.active_base)
        return candidate

    def prepare_scoped_task(
        self,
        scopes: tuple[str, ...],
        *,
        controlled: bool = False,
        plan: str = "Implement and test.",
    ) -> str:
        git(self.repo, "reset", "--hard", self.plan_base)
        write_task(
            self.repo,
            "BGOW-001.01",
            controlled_change=controlled,
            modified_files=scopes,
            plan=plan,
        )
        if git(self.repo, "status", "--porcelain"):
            commit_all(self.repo, "chore: review exact scoped task plan")
        branch = (
            "manager/BGOW-001.01/attempt-1"
            if controlled
            else "worker/BGOW-001.01/attempt-1"
        )
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            controlled_change=controlled,
            modified_files=scopes,
            plan=plan,
            notes=active_notes(branch=branch),
        )
        checkpoint = commit_all(self.repo, "chore: activate exact scoped task")
        self.active_base = checkpoint
        return checkpoint

    def prepare_post_rc_task(self, marker: str) -> tuple[str, str]:
        git(self.repo, "reset", "--hard", self.plan_base)
        accepted = "1" * 40
        common_done = {
            "status": "Done",
            "checked": True,
            "plan": "Implement and test.",
            "summary": done_summary(accepted),
        }
        write_task(self.repo, "BGOW-001.01", foundation_gate="G1", **common_done)
        write_task(
            self.repo,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
            **common_done,
        )
        write_task(
            self.repo,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
            **common_done,
        )
        write_task(
            self.repo,
            "BGOW-001.04",
            feature=True,
            work_package="WP-20",
            dependencies=("BGOW-001.03",),
            **common_done,
        )
        write_task(
            self.repo,
            "BGOW-001.05",
            feature=True,
            work_package="WP-99",
            release_gate="RC",
            dependencies=("BGOW-001.04",),
            **common_done,
        )
        index_state = (
            common_done
            if marker == "FINAL"
            else {"plan": "Aggregate the exact accepted evidence."}
        )
        write_task(
            self.repo,
            "BGOW-001.06",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.05",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
            **index_state,
        )
        write_task(
            self.repo,
            "BGOW-001.07",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.06",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
            plan="Record the exact external-review request.",
        )
        commit_all(self.repo, "chore: plan post-RC gates")

        if marker == "INDEX":
            task_id = "BGOW-001.06"
            write_task(
                self.repo,
                task_id,
                status="In Progress",
                controlled_change=True,
                feature=True,
                work_package="WP-90",
                evidence_gate="INDEX",
                dependencies=("BGOW-001.05",),
                modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
                plan="Aggregate the exact accepted evidence.",
                notes=active_notes(branch="manager/BGOW-001.06/attempt-1"),
            )
        else:
            task_id = "BGOW-001.07"
            write_task(
                self.repo,
                task_id,
                status="In Progress",
                controlled_change=True,
                feature=True,
                work_package="WP-99",
                release_gate="FINAL",
                dependencies=("BGOW-001.06",),
                modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
                plan="Record the exact external-review request.",
                notes=active_notes(branch="manager/BGOW-001.07/attempt-1"),
            )
        checkpoint = commit_all(self.repo, f"chore: activate {marker} task")
        self.active_base = checkpoint
        return task_id, checkpoint

    def prepare_revalidation(
        self, *, accepted: bool = True,
        change: tuple[str, str] | None = None,
        scopes: tuple[str, ...] = ("packages/example",),
        controlled: bool = False,
    ) -> tuple[str | None, str | None]:
        prior_candidate = prior_done = None
        if accepted:
            prior_candidate = self.candidate("packages/example/accepted.txt")
            git(self.repo, "merge", "--ff-only", prior_candidate)
            write_task(
                self.repo, "BGOW-001.01", status="Done", checked=True,
                plan="Implement and test.", notes=active_notes(),
                summary=done_summary(prior_candidate, assigned_base=self.base),
            )
            prior_done = commit_all(self.repo, "chore: accept original task")
        else:
            git(self.repo, "reset", "--hard", self.plan_base)
        for status in ("To Do", "In Progress"):
            path = write_task(
                self.repo, "BGOW-001.01", status=status,
                controlled_change=controlled, modified_files=scopes,
                plan="Revalidate all criteria after the changed dependency.",
                notes=active_notes(attempt=2 if accepted else 1)
                if status == "In Progress" else "",
            )
            text = path.read_text()
            text = text.replace(
                "labels: [", "labels: [revalidation" + (", " if controlled else ""),
                1,
            )
            if change:
                self.assertIn(change[0], text)
                text = text.replace(*change)
            path.write_text(text)
            self.base = commit_all(self.repo, f"chore: revalidation {status}")
        self.active_base = self.base
        return prior_done, prior_candidate

    def empty_candidate(self) -> str:
        git(self.repo, "commit", "--allow-empty", "-m", "chore: revalidate exact task")
        candidate = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "reset", "--hard", self.active_base)
        return candidate

    def test_revalidation_accepts_empty_commit_and_normal_done_replay(self) -> None:
        prior_done, prior_candidate = self.prepare_revalidation()
        candidate = self.empty_candidate()
        report = verify(self.repo, "BGOW-001.01", self.base, candidate)
        self.assertNotEqual(candidate, self.base)
        self.assertEqual(report["changed_paths"], [])
        self.assertEqual(report["execution_mode"], "worker-revalidation")
        self.assertEqual(report["revalidation"], {
            "prior_done_checkpoint": prior_done, "prior_candidate": prior_candidate,
        })
        git(self.repo, "merge", "--ff-only", candidate)
        path = write_task(
            self.repo, "BGOW-001.01", status="Done", checked=True,
            plan="Revalidate all criteria after the changed dependency.",
            notes=active_notes(attempt=2),
            summary=done_summary(candidate, assigned_base=self.base, attempt=2),
        )
        path.write_text(path.read_text().replace("labels: []", "labels: [revalidation]"))
        done = commit_all(self.repo, "chore: accept revalidated task")
        self.assertEqual(validate_done_history(self.repo, load_backlog(self.repo), done), [])
        # A later revalidation must name the latest acceptance, not the original one.
        for status in ("To Do", "In Progress"):
            path = write_task(
                self.repo, "BGOW-001.01", status=status,
                plan="Revalidate again.",
                notes=active_notes(attempt=3) if status == "In Progress" else "",
            )
            path.write_text(path.read_text().replace("labels: []", "labels: [revalidation]"))
            self.base = commit_all(self.repo, f"chore: next revalidation {status}")
        self.active_base = self.base
        next_candidate = self.empty_candidate()
        next_report = verify(self.repo, "BGOW-001.01", self.base, next_candidate)
        self.assertEqual(next_report["revalidation"], {
            "prior_done_checkpoint": done, "prior_candidate": candidate,
        })

    def test_revalidation_requires_prior_done_for_same_task(self) -> None:
        self.prepare_revalidation(accepted=False)
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "requires a prior Done state"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_rejects_changed_historical_description(self) -> None:
        self.prepare_revalidation(change=("Implement WAL-001", "Replace WAL-001"))
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "changes historical description"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_rejects_changed_historical_acceptance(self) -> None:
        self.prepare_revalidation(change=("Observable result", "Different result"))
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "changes historical acceptance criteria"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_rejects_changed_historical_definition_of_done(self) -> None:
        self.prepare_revalidation(change=(
            "Tests and independent review pass", "Only tests pass",
        ))
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "changes historical definition of done"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_rejects_changed_historical_scope(self) -> None:
        self.prepare_revalidation(scopes=("services/example",))
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "changes historical source scope"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_ordinary_task_still_rejects_empty_commit(self) -> None:
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "candidate has no changes"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_rejects_nonempty_candidate(self) -> None:
        self.prepare_revalidation()
        candidate = self.candidate("packages/example/new.txt")
        with self.assertRaisesRegex(BacklogError, "must have an empty tracked diff"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_revalidation_still_rejects_candidate_equal_to_base(self) -> None:
        self.prepare_revalidation()
        with self.assertRaisesRegex(BacklogError, "candidate has no changes"):
            verify(self.repo, "BGOW-001.01", self.base, self.base)

    def test_revalidation_rejects_controlled_change_mode(self) -> None:
        self.prepare_revalidation(scopes=("automation/internal.py",), controlled=True)
        candidate = self.empty_candidate()
        with self.assertRaisesRegex(BacklogError, "revalidation requires an ordinary task"):
            verify(self.repo, "BGOW-001.01", self.base, candidate)

    def test_accepts_descendant_inside_committed_scope(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        report = verify(self.repo, "BGOW-001.01", self.base, candidate)
        self.assertEqual(report["changed_paths"], ["packages/example/new.txt"])
        self.assertEqual(report["attempt"], 1)

    def test_post_rc_candidates_change_only_their_exact_evidence_artifacts(self) -> None:
        task_id, checkpoint = self.prepare_post_rc_task("INDEX")
        index_candidate = self.candidate_paths(IMPLEMENTATION_EVIDENCE_INDEX_PATHS)
        self.assertEqual(
            verify(self.repo, task_id, checkpoint, index_candidate)["changed_paths"],
            sorted(IMPLEMENTATION_EVIDENCE_INDEX_PATHS),
        )

        missing_index_candidate = self.candidate_paths(
            IMPLEMENTATION_EVIDENCE_INDEX_PATHS[:-1]
        )
        with self.assertRaisesRegex(BacklogError, "must change exactly"):
            verify(self.repo, task_id, checkpoint, missing_index_candidate)

        task_id, checkpoint = self.prepare_post_rc_task("FINAL")
        final_candidate = self.candidate_paths(FINAL_REVIEW_ARTIFACT_PATHS)
        self.assertEqual(
            verify(self.repo, task_id, checkpoint, final_candidate)["changed_paths"],
            sorted(FINAL_REVIEW_ARTIFACT_PATHS),
        )

        extra_path_candidate = self.candidate_paths(
            FINAL_REVIEW_ARTIFACT_PATHS + ("automation/post-rc-source.py",)
        )
        with self.assertRaisesRegex(BacklogError, "must change exactly"):
            verify(self.repo, task_id, checkpoint, extra_path_candidate)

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
        git(self.repo, "reset", "--hard", self.plan_base)
        link = self.repo / "packages/example/base-link.txt"
        link.symlink_to("original.txt")
        commit_all(self.repo, "test: add planned base symlink")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        special_base = commit_all(self.repo, "chore: activate symlink task")
        link.unlink()
        candidate = commit_all(self.repo, "feat: delete in-scope symlink")
        git(self.repo, "reset", "--hard", special_base)

        with self.assertRaisesRegex(BacklogError, "unsupported Git object modes"):
            verify(self.repo, "BGOW-001.01", special_base, candidate)

    def test_rejects_protected_path_even_when_task_claims_it(self) -> None:
        protected_base = self.prepare_scoped_task(("packages/example",))
        candidate = self.candidate("docs/new.md")
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", protected_base, candidate)

    def test_rejects_backlog_configuration_even_when_task_claims_it(self) -> None:
        protected_base = self.prepare_scoped_task(("packages/example",))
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
        protected_base = self.prepare_scoped_task(("packages/example",))
        candidate = self.candidate(".agents/skills/example/SKILL.md")
        with self.assertRaisesRegex(BacklogError, "protected paths"):
            verify(self.repo, "BGOW-001.01", protected_base, candidate)

        controlled_base = self.prepare_scoped_task(
            (".agents",),
            controlled=True,
            plan="Update the shared agent procedure.",
        )
        controlled_candidate = self.candidate(".agents/skills/example/SKILL.md")
        report = verify(
            self.repo,
            "BGOW-001.01",
            controlled_base,
            controlled_candidate,
        )
        self.assertEqual(report["execution_mode"], "manager-controlled")

    def test_manager_controlled_task_can_change_controlled_docs_not_task_state(self) -> None:
        controlled_base = self.prepare_scoped_task(
            ("docs/evidence/artifacts",),
            controlled=True,
            plan="Produce the specified evidence artifact.",
        )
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

    def test_upstream_and_gitmodules_are_forbidden_in_every_candidate_mode(self) -> None:
        for controlled in (False, True):
            for scope, path in (
                ("upstream", "upstream/local-file.txt"),
                (".gitmodules", ".gitmodules"),
            ):
                with self.subTest(controlled=controlled, path=path):
                    checkpoint = self.prepare_scoped_task(
                        ("packages/example",),
                        controlled=controlled,
                        plan="Attempt a protected input change.",
                    )
                    candidate = self.candidate(path)
                    with self.assertRaisesRegex(BacklogError, "protected paths"):
                        verify(self.repo, "BGOW-001.01", checkpoint, candidate)

    def test_rejects_mixed_active_checkpoint_in_verify_and_recovery(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        (self.repo / "docs/canonical.md").parent.mkdir(parents=True, exist_ok=True)
        (self.repo / "docs/canonical.md").write_text("mixed\n", encoding="utf-8")
        mixed_base = commit_all(self.repo, "chore: mix active state and canonical input")
        self.active_base = mixed_base
        candidate = self.candidate("packages/example/new.txt")
        with self.assertRaisesRegex(BacklogError, "must change only"):
            verify(self.repo, "BGOW-001.01", mixed_base, candidate)

        backlog = load_backlog(self.repo, ref=mixed_base)
        errors = validate_active_history(self.repo, backlog, mixed_base)
        self.assertTrue(any("must change only" in error for error in errors))

    def test_active_checkpoint_rejects_executable_task_file_mode(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        task_path = write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        task_path.chmod(0o755)
        executable_base = commit_all(self.repo, "chore: activate executable task file")
        self.active_base = executable_base
        candidate = self.candidate("packages/example/new.txt")
        with self.assertRaisesRegex(BacklogError, "Git mode 100644"):
            verify(self.repo, "BGOW-001.01", executable_base, candidate)

    def test_active_checkpoint_cannot_rewrite_the_reviewed_planning_contract(self) -> None:
        cases = (
            ("widen scope", ("packages/example", "services/example"), None),
            (
                "change references",
                ("packages/example",),
                ("references: [docs/requirements/wallet.md]", "references: [baseline/README.md]"),
            ),
            (
                "change blocking decisions",
                ("packages/example",),
                ("Blocking decisions: none", "Blocking decisions: Q-01"),
            ),
            (
                "weaken acceptance text",
                ("packages/example",),
                ("#1 Observable result", "#1 Smaller result"),
            ),
            (
                "change implementation plan",
                ("packages/example",),
                ("Implement and test.", "Implement a different contract."),
            ),
        )
        for label, scopes, replacement in cases:
            with self.subTest(label=label):
                git(self.repo, "reset", "--hard", self.plan_base)
                task_path = write_task(
                    self.repo,
                    "BGOW-001.01",
                    status="In Progress",
                    modified_files=scopes,
                    plan="Implement and test.",
                    notes=active_notes(),
                )
                if replacement is not None:
                    old, new = replacement
                    task_path.write_text(
                        task_path.read_text(encoding="utf-8").replace(old, new),
                        encoding="utf-8",
                    )
                rewritten_base = commit_all(
                    self.repo, f"chore: activate task and {label}"
                )
                self.active_base = rewritten_base
                candidate = self.candidate("packages/example/rewrite.txt")
                with self.assertRaisesRegex(BacklogError, "immutable planning"):
                    verify(
                        self.repo,
                        "BGOW-001.01",
                        rewritten_base,
                        candidate,
                    )

    def test_rejects_merge_active_checkpoint_in_verify_and_recovery(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        campaign_branch = git(self.repo, "branch", "--show-current")
        git(self.repo, "checkout", "-b", "checkpoint-side", self.plan_base)
        (self.repo / "side.txt").write_text("side\n", encoding="utf-8")
        commit_all(self.repo, "test: side parent")
        git(self.repo, "checkout", campaign_branch)
        git(self.repo, "merge", "--no-ff", "--no-commit", "checkpoint-side")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
        )
        merge_base = commit_all(self.repo, "chore: merge active checkpoint")
        self.active_base = merge_base
        candidate = self.candidate("packages/example/new.txt")
        with self.assertRaisesRegex(BacklogError, "one non-merge commit"):
            verify(self.repo, "BGOW-001.01", merge_base, candidate)

        backlog = load_backlog(self.repo, ref=merge_base)
        errors = validate_active_history(self.repo, backlog, merge_base)
        self.assertTrue(any("one non-merge commit" in error for error in errors))

    def test_attempts_start_at_one_and_advance_exactly_once(self) -> None:
        git(self.repo, "reset", "--hard", self.base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Rework",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(attempt=2, branch="worker/BGOW-001.01/attempt-2"),
        )
        second_base = commit_all(self.repo, "chore: activate attempt 2")
        self.active_base = second_base
        candidate = self.candidate("packages/example/second.txt")
        self.assertEqual(
            verify(self.repo, "BGOW-001.01", second_base, candidate)["attempt"],
            2,
        )

        git(self.repo, "reset", "--hard", self.base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Rework",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(attempt=3, branch="worker/BGOW-001.01/attempt-3"),
        )
        skipped_base = commit_all(self.repo, "chore: skip attempt 2")
        self.active_base = skipped_base
        skipped_candidate = self.candidate("packages/example/skipped.txt")
        with self.assertRaisesRegex(BacklogError, "attempt must be exactly 2"):
            verify(self.repo, "BGOW-001.01", skipped_base, skipped_candidate)

        git(self.repo, "reset", "--hard", self.plan_base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(attempt=2, branch="worker/BGOW-001.01/attempt-2"),
        )
        bad_first_base = commit_all(self.repo, "chore: start at attempt 2")
        self.active_base = bad_first_base
        bad_first_candidate = self.candidate("packages/example/bad-first.txt")
        with self.assertRaisesRegex(BacklogError, "attempt must be exactly 1"):
            verify(self.repo, "BGOW-001.01", bad_first_base, bad_first_candidate)

    def test_attempt_history_ignores_unrelated_historical_ledger_rules(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            foundation_gate="G1",
            plan="Implement and test.",
            notes=active_notes(),
        )
        write_task(
            self.repo,
            "BGOW-001.02",
            foundation_gate="B10",
            dependencies=("BGOW-001.01",),
            plan="Implement and test.",
        )
        write_task(
            self.repo,
            "BGOW-001.03",
            foundation_gate="G2",
            dependencies=("BGOW-001.02",),
            plan="Implement and test.",
        )
        write_task(
            self.repo,
            "BGOW-001.04",
            feature=True,
            work_package="WP-20",
            dependencies=("BGOW-001.03",),
            plan="Implement and test.",
        )
        write_task(
            self.repo,
            "BGOW-001.05",
            feature=True,
            work_package="WP-99",
            release_gate="RC",
            dependencies=("BGOW-001.04",),
            plan="Implement and test.",
        )
        write_task(
            self.repo,
            "BGOW-001.06",
            controlled_change=True,
            feature=True,
            work_package="WP-90",
            evidence_gate="INDEX",
            dependencies=("BGOW-001.05",),
            modified_files=IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
            plan="Aggregate the exact accepted evidence.",
        )
        write_task(
            self.repo,
            "BGOW-001.07",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.06",),
            modified_files=(FINAL_REVIEW_ARTIFACT_PATHS[1],),
            plan="Record the exact external-review request.",
        )
        historical_attempt = commit_all(
            self.repo,
            "test: old ledger rule with attempt 1",
        )
        with self.assertRaisesRegex(
            BacklogError,
            "Release gate: FINAL modified_files",
        ):
            load_backlog(self.repo, ref=historical_attempt)

        write_task(
            self.repo,
            "BGOW-001.01",
            foundation_gate="G1",
            plan="Implement and test.",
        )
        write_task(
            self.repo,
            "BGOW-001.07",
            controlled_change=True,
            feature=True,
            work_package="WP-99",
            release_gate="FINAL",
            dependencies=("BGOW-001.06",),
            modified_files=FINAL_REVIEW_ARTIFACT_PATHS,
            plan="Record the exact external-review request.",
        )
        commit_all(self.repo, "chore: adopt current ledger rule")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Rework",
            foundation_gate="G1",
            plan="Implement and test.",
            notes=active_notes(
                attempt=2,
                branch="worker/BGOW-001.01/attempt-2",
            ),
        )
        second_base = commit_all(self.repo, "chore: activate attempt 2")
        self.active_base = second_base
        candidate = self.candidate("packages/example/second.txt")

        self.assertEqual(
            verify(self.repo, "BGOW-001.01", second_base, candidate)["attempt"],
            2,
        )
        backlog = load_backlog(self.repo, ref=second_base)
        self.assertEqual(
            validate_active_history(self.repo, backlog, second_base),
            [],
        )

    def test_historical_task_snapshot_fails_closed(self) -> None:
        missing_path = "backlog/tasks/bgow-001.99 - task.md"
        with self.assertRaisesRegex(BacklogError, "cannot read historical task"):
            load_task_snapshot(self.repo, missing_path, ref=self.plan_base)

        git(self.repo, "reset", "--hard", self.plan_base)
        task_path = self.repo / "backlog/tasks/bgow-001.01 - task.md"
        task_path.write_text("---\nid: BGOW-001.01\n", encoding="utf-8")
        malformed = commit_all(self.repo, "test: malformed historical task")
        with self.assertRaisesRegex(BacklogError, "unterminated YAML front matter"):
            load_task_snapshot(
                self.repo,
                "backlog/tasks/bgow-001.01 - task.md",
                ref=malformed,
            )

        task_path.write_bytes(b"---\nid: BGOW-001.01\n\xff\n")
        non_utf8 = commit_all(self.repo, "test: non-UTF-8 historical task")
        with self.assertRaisesRegex(BacklogError, "historical task is not UTF-8"):
            load_task_snapshot(
                self.repo,
                "backlog/tasks/bgow-001.01 - task.md",
                ref=non_utf8,
            )

    def test_attempt_history_rejects_ambiguous_target_snapshot(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(),
            summary="Attempt: 2",
        )
        commit_all(self.repo, "test: ambiguous historical attempt")
        write_task(
            self.repo,
            "BGOW-001.01",
            modified_files=("packages/example",),
            plan="Implement and test.",
        )
        commit_all(self.repo, "chore: restore reviewed plan")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Rework",
            modified_files=("packages/example",),
            plan="Implement and test.",
            notes=active_notes(
                attempt=2,
                branch="worker/BGOW-001.01/attempt-2",
            ),
        )
        second_base = commit_all(self.repo, "chore: activate attempt 2")
        self.active_base = second_base
        candidate = self.candidate("packages/example/second.txt")
        with self.assertRaisesRegex(BacklogError, "ambiguous attempt history"):
            verify(self.repo, "BGOW-001.01", second_base, candidate)

    def test_rejects_candidate_with_unresolved_declared_decision_at_base(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        register = self.repo / "docs/governance/decision-register.md"
        register.write_text(
            register.read_text(encoding="utf-8").replace(
                "- **Статус:** DECIDED\n"
                "- **Отговорник:** Test owner\n"
                "- **Decision record:** DEC-001",
                "- **Статус:** OPEN\n"
                "- **Отговорник:** UNASSIGNED\n"
                "- **Decision record:** —",
            ),
            encoding="utf-8",
        )
        decision_plan = commit_all(self.repo, "docs: open fixture decision")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            modified_files=("packages/example",),
            plan="Implement after the decision.",
            notes=active_notes(),
        )
        task_path = self.repo / "backlog/tasks/bgow-001.01 - task.md"
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "Blocking decisions: none", "Blocking decisions: Q-01"
            ),
            encoding="utf-8",
        )
        blocked_base = commit_all(self.repo, "chore: activate blocked task")
        self.assertNotEqual(decision_plan, blocked_base)
        self.active_base = blocked_base
        candidate = self.candidate("packages/example/blocked.txt")
        with self.assertRaisesRegex(BacklogError, "unresolved declared decisions"):
            verify(self.repo, "BGOW-001.01", blocked_base, candidate)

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
            notes=active_notes(),
            summary=done_summary(candidate, assigned_base=self.base),
        )
        done_head = commit_all(self.repo, "chore: record reviewed task completion")
        ledger = load_backlog(self.repo, ref=done_head)
        self.assertEqual(validate_done_history(self.repo, ledger, done_head), [])

    def _demo_pending_checkpoint(
        self, *, with_staged_iam_deferral: bool = False
    ) -> tuple[Path, str, str, str]:
        git(self.repo, "reset", "--hard", self.plan_base)
        task_path = write_task(
            self.repo,
            "BGOW-001.01",
            plan="Implement and test.",
            modified_files=("packages/example",),
        )
        planned = task_path.read_text(encoding="utf-8").replace(
            "- [ ] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(planned, encoding="utf-8")
        commit_all(self.repo, "chore: plan final-demo acceptance")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
        )
        active_text = task_path.read_text(encoding="utf-8").replace(
            "- [ ] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(active_text, encoding="utf-8")
        base = commit_all(self.repo, "chore: activate final-demo task")
        self.active_base = base

        candidate = self.candidate("packages/example/final-demo.txt")
        verify(self.repo, "BGOW-001.01", base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        pending_summary = done_summary(candidate, assigned_base=base) + "\nDeferred human-demo ACs: #1"
        if with_staged_iam_deferral:
            pending_summary += "\n" + iam_deferral_line("staging", candidate)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Demo Pending",
            checked=True,
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
            summary=pending_summary,
        )
        pending_text = task_path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [ ] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(pending_text, encoding="utf-8")
        pending = commit_all(self.repo, "chore: record demo-pending checkpoint")
        self.assertEqual(load_backlog(self.repo, ref=pending).tasks["BGOW-001.01"].status, "Demo Pending")
        return task_path, candidate, pending, pending_summary

    def test_demo_pending_and_final_demo_replay_against_the_same_candidate(self) -> None:
        task_path, _candidate, _pending, pending_summary = self._demo_pending_checkpoint()
        downstream_path = self.repo / "services/example/unrelated-downstream-work.txt"
        downstream_path.write_text("downstream engineering continues\n", encoding="utf-8")
        commit_all(self.repo, "feat: continue unrelated downstream engineering")

        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            checked=True,
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
            summary=pending_summary + "\nDemo evidence: #1 PASS final-walkthrough-record.json",
        )
        done_text = task_path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [x] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(done_text, encoding="utf-8")
        done = commit_all(self.repo, "chore: close final-demo acceptance")
        ledger = load_backlog(self.repo, ref=done)
        self.assertEqual(validate_done_history(self.repo, ledger, done), [])

    def test_demo_pending_predecessor_allows_dependent_done_and_claim_recovery(self) -> None:
        pending_path, _, _, _ = self._demo_pending_checkpoint()
        pending_bytes = pending_path.read_bytes()
        contract = {
            "controlled_change": True,
            "dependencies": ("BGOW-001.01",),
            "modified_files": ("automation/status.py",),
            "plan": "Repair the declared control path without a human demonstration.",
        }
        write_task(self.repo, "BGOW-001.02", **contract)
        commit_all(self.repo, "chore: plan dependent engineering")
        self.assertEqual(runnable_task_ids(load_backlog(self.repo), {}), ["BGOW-001.02"])
        notes = active_notes(branch="worker/BGOW-001.02/attempt-1")
        write_task(self.repo, "BGOW-001.02", status="In Progress", notes=notes, **contract)
        base = commit_all(self.repo, "chore: activate dependent engineering")
        self.active_base = base
        candidate = self.candidate("automation/status.py")
        verify(self.repo, "BGOW-001.02", base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        write_task(
            self.repo, "BGOW-001.02", status="Done", checked=True, notes=notes,
            summary=done_summary(candidate, assigned_base=base), **contract,
        )
        completed = commit_all(self.repo, "chore: accept dependent engineering")
        ledger = load_backlog(self.repo, ref=completed)
        self.assertEqual(ledger.tasks["BGOW-001.02"].status, "Done")
        self.assertEqual(pending_path.read_bytes(), pending_bytes)
        self.assertEqual(validate_done_history(self.repo, ledger, completed), [])
        # Exercise the same committed-ledger binding used to recover the real manager.
        claim = _operate("acquire", self.repo, "BGOW-001", "manager-test", "token-test", 60, now=100)
        self.assertTrue(claim["acquired"])
        self.assertEqual(claim["claim"]["acquired_head"], completed)

    def test_final_demo_closure_preserves_and_settles_staged_iam_deferrals(self) -> None:
        task_path, candidate, _pending, pending_summary = self._demo_pending_checkpoint(
            with_staged_iam_deferral=True
        )
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            checked=True,
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
            summary=(
                pending_summary
                + "\nDemo evidence: #1 PASS final-walkthrough-record.json\n"
                + iam_deferral_line("settlement", candidate)
            ),
        )
        done_text = task_path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [x] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(done_text, encoding="utf-8")
        done = commit_all(self.repo, "chore: close demo and settle staged IAM evidence")
        ledger = load_backlog(self.repo, ref=done)
        self.assertEqual(validate_done_history(self.repo, ledger, done), [])

    def test_final_demo_closure_rejects_missing_or_mismatched_iam_settlement(self) -> None:
        task_path, candidate, pending, pending_summary = self._demo_pending_checkpoint(
            with_staged_iam_deferral=True
        )

        def close_with(settlement: str | None) -> list[str]:
            git(self.repo, "reset", "--hard", pending)
            summary = pending_summary + "\nDemo evidence: #1 PASS final-walkthrough-record.json"
            if settlement is not None:
                summary += "\n" + settlement
            write_task(
                self.repo,
                "BGOW-001.01",
                status="Done",
                checked=True,
                notes=active_notes(),
                plan="Implement and test.",
                modified_files=("packages/example",),
                summary=summary,
            )
            done_text = task_path.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                "- [x] #1 A human demonstrates the result in the demo environment.",
            )
            task_path.write_text(done_text, encoding="utf-8")
            done = commit_all(self.repo, "chore: close demo with IAM settlement")
            return validate_done_history(self.repo, load_backlog(self.repo, ref=done), done)

        missing_errors = close_with(None)
        self.assertTrue(
            any("must settle every staged IAM deferral" in error for error in missing_errors)
        )

        changed_record_errors = close_with(
            iam_deferral_line(
                "settlement", candidate, condition_id="IAM-1-changed-condition"
            )
        )
        self.assertTrue(
            any("must preserve each staged IAM deferral" in error for error in changed_record_errors)
        )

        wrong_candidate_errors = close_with(
            iam_deferral_line("settlement", candidate, recorded_candidate="f" * 40)
        )
        self.assertTrue(
            any("invalid settlement IAM deferral carrier" in error for error in wrong_candidate_errors)
        )

    def test_incomplete_final_demo_closure_is_rejected_after_demo_pending(self) -> None:
        task_path, _candidate, _pending, pending_summary = self._demo_pending_checkpoint()
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            checked=True,
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
            summary=pending_summary,
        )
        incomplete_text = task_path.read_text(encoding="utf-8").replace(
            "- [x] #1 Observable result",
            "- [x] #1 A human demonstrates the result in the demo environment.",
        )
        task_path.write_text(incomplete_text, encoding="utf-8")
        incomplete = commit_all(self.repo, "chore: attempt final-demo closure without evidence")
        with self.assertRaisesRegex(
            BacklogError, "Done demo evidence must exactly cover its deferred ACs"
        ):
            load_backlog(self.repo, ref=incomplete)

    def test_direct_done_cannot_skip_pending_human_demo_checkpoint(self) -> None:
        git(self.repo, "reset", "--hard", self.plan_base)
        task_path = write_task(
            self.repo,
            "BGOW-001.01",
            plan="Implement and test.",
            modified_files=("packages/example",),
        )
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "- [ ] #1 Observable result",
                "- [ ] #1 A human demonstrates the result in the demo environment.",
            ),
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: plan final-demo acceptance")
        write_task(
            self.repo,
            "BGOW-001.01",
            status="In Progress",
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
        )
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "- [ ] #1 Observable result",
                "- [ ] #1 A human demonstrates the result in the demo environment.",
            ),
            encoding="utf-8",
        )
        base = commit_all(self.repo, "chore: activate final-demo task")
        self.active_base = base
        candidate = self.candidate("packages/example/final-demo.txt")
        verify(self.repo, "BGOW-001.01", base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            checked=True,
            notes=active_notes(),
            plan="Implement and test.",
            modified_files=("packages/example",),
            summary=done_summary(candidate, assigned_base=base),
        )
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                "- [x] #1 A human demonstrates the result in the demo environment.",
            ),
            encoding="utf-8",
        )
        done = commit_all(self.repo, "chore: forge direct final-demo completion")
        ledger = load_backlog(self.repo, ref=done)
        errors = validate_done_history(self.repo, ledger, done)
        self.assertTrue(any("pending human-demo ACs require a Demo Pending checkpoint" in error for error in errors))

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
            notes=active_notes(),
            summary=done_summary(candidate, assigned_base=self.base),
        )
        (self.repo / "unreviewed.txt").write_text("side change\n", encoding="utf-8")
        done_head = commit_all(self.repo, "chore: mix reviewed state and side change")
        ledger = load_backlog(self.repo, ref=done_head)
        errors = validate_done_history(self.repo, ledger, done_head)
        self.assertTrue(any("must change only the task file" in error for error in errors))

    def test_done_checkpoint_cannot_rewrite_the_reviewed_planning_contract(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        verify(self.repo, "BGOW-001.01", self.base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        task_path = write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            modified_files=("packages/example", "services/example"),
            checked=True,
            plan="Implement and test.",
            notes=active_notes(),
            summary=done_summary(candidate, assigned_base=self.base),
        )
        task_path.write_text(
            task_path.read_text(encoding="utf-8").replace(
                "#1 Observable result", "#1 Reduced result"
            ),
            encoding="utf-8",
        )
        done_head = commit_all(self.repo, "chore: rewrite contract while marking Done")
        ledger = load_backlog(self.repo, ref=done_head)
        errors = validate_done_history(self.repo, ledger, done_head)
        self.assertTrue(
            any("rewrites the reviewed planning contract" in error for error in errors)
        )

    def test_done_checkpoint_rejects_executable_task_file_mode(self) -> None:
        candidate = self.candidate("packages/example/new.txt")
        verify(self.repo, "BGOW-001.01", self.base, candidate)
        git(self.repo, "merge", "--ff-only", candidate)
        task_path = write_task(
            self.repo,
            "BGOW-001.01",
            status="Done",
            modified_files=("packages/example",),
            checked=True,
            plan="Implement and test.",
            notes=active_notes(),
            summary=done_summary(candidate, assigned_base=self.base),
        )
        task_path.chmod(0o755)
        done_head = commit_all(self.repo, "chore: mark executable task Done")
        ledger = load_backlog(self.repo, ref=done_head)
        errors = validate_done_history(self.repo, ledger, done_head)
        self.assertTrue(any("Git mode 100644" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
