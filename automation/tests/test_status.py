#!/usr/bin/env python3
"""Focused tests for the committed, diagnostic-only campaign status view."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from automation import status  # noqa: E402


RUN_ID = "BGOW-RUN-001"


def git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", *arguments], cwd=root, check=True, capture_output=True, text=True
    )


def write_frontmatter(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "---\n" + json.dumps(value, indent=2, sort_keys=True) + "\n---\n\n# fixture\n",
        encoding="utf-8",
    )


def run_record(task_ids: list[str], state: str = "PLANNED", run_id: str = RUN_ID) -> dict:
    return {
        "kind": "run",
        "manifest": {"run_id": run_id, "task_ids": task_ids},
        "execution": {"state": state},
    }


def task_record(task_id: str, state: str, dependencies: list[str] | None = None) -> dict:
    return {
        "kind": "task",
        "immutable": {"id": task_id, "run_id": RUN_ID, "depends_on": dependencies or []},
        "execution": {"state": state},
    }


def write_environment(root: Path) -> None:
    directory = root / "automation/environment"
    directory.mkdir(parents=True, exist_ok=True)
    records = {
        "activation-lock.json": {
            "schema_version": 1,
            "status": "LOCKED",
            "unlock_implementation": "NOT_IMPLEMENTED",
            "reason": "fixture remains locked",
        },
        "runtime-selection.json": {
            "schema_version": 1,
            "status": "UNSELECTED",
            "provider": None,
            "client_version": None,
            "model_policy_ref": None,
            "invocation_policy_ref": None,
            "reason": "fixture runtime is not selected",
        },
        "qualification.json": {
            "schema_version": 1,
            "status": "UNQUALIFIED",
            "level": None,
            "environment_ref": None,
            "qualified_at": None,
            "evidence": [],
            "reason": "fixture environment is not qualified",
        },
    }
    for filename, value in records.items():
        (directory / filename).write_text(
            json.dumps(value, sort_keys=True) + "\n", encoding="utf-8"
        )


class StatusTests(unittest.TestCase):
    def fixture(self) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        (root / "backlog/runs").mkdir(parents=True)
        (root / "backlog/tasks").mkdir(parents=True)
        write_environment(root)
        git(root, "init", "--quiet")
        git(root, "config", "user.name", "Automation Test")
        git(root, "config", "user.email", "automation-test@example.invalid")
        return temporary, root

    def inspect(self, root: Path, run_id: str | None = None) -> dict:
        git(root, "add", ".")
        git(root, "commit", "-m", "test: checkpoint fixture", "--allow-empty")
        return status.inspect_status(root, run_id)

    def test_no_runs_needs_plan_but_does_not_clear_prerequisites(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            report = self.inspect(root)
            self.assertEqual(report["status"], "NEEDS_PLAN")
            self.assertEqual(report["next_action"], "CREATE_PLAN")
            self.assertEqual(len(report["blockers"]), 3)
            self.assertTrue(any("LOCKED" in item for item in report["blockers"]))
            self.assertTrue(any("UNQUALIFIED" in item for item in report["blockers"]))
            self.assertTrue(any("UNSELECTED" in item for item in report["blockers"]))
            self.assertTrue(report["diagnostic_only"])
            self.assertFalse(report["activation_authorized"])
            self.assertFalse(report["state_mutation_authorized"])
            self.assertRegex(report["commit"], r"^[0-9a-f]{40}$")
            self.assertFalse(report["working_tree_dirty"])

    def test_label_only_future_environment_is_rejected(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            directory = root / "automation/environment"
            lock = json.loads((directory / "activation-lock.json").read_text())
            runtime = json.loads((directory / "runtime-selection.json").read_text())
            qualification = json.loads((directory / "qualification.json").read_text())
            lock["status"] = "SUPERVISED_TRIAL_ONLY"
            runtime["status"] = "SELECTED"
            qualification["status"] = "TRIAL_READY"
            for filename, value in (
                ("activation-lock.json", lock),
                ("runtime-selection.json", runtime),
                ("qualification.json", qualification),
            ):
                (directory / filename).write_text(json.dumps(value) + "\n", encoding="utf-8")

            report = self.inspect(root)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual(report["next_action"], "RUN_REPOSITORY_VALIDATION")
            self.assertEqual(sum("unsupported by the current R0 validator" in item for item in report["blockers"]), 3)
            self.assertFalse(report["activation_authorized"])

    def test_environment_shape_drift_is_rejected(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            path = root / "automation/environment/runtime-selection.json"
            value = json.loads(path.read_text())
            value["caller_pass"] = True
            path.write_text(json.dumps(value) + "\n", encoding="utf-8")
            report = self.inspect(root)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertIn("unexpected keys: caller_pass", "\n".join(report["blockers"]))

    def test_missing_explicit_run_is_blocked(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            report = self.inspect(root, RUN_ID)
            self.assertEqual(report["blockers"], [f"run {RUN_ID} does not exist"])

    def test_multiple_runs_require_explicit_selection(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            for suffix in ("001", "002"):
                run_id = f"BGOW-RUN-{suffix}"
                write_frontmatter(
                    root / f"backlog/runs/{run_id}.md",
                    run_record([f"BGOW-{suffix}"], run_id=run_id),
                )
            report = self.inspect(root)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertIn("select RUN_ID", report["blockers"][0])

    def test_malformed_and_duplicate_json_fail_closed(self) -> None:
        for frontmatter, expected in (
            ('{"kind":', "invalid JSON"),
            ('{"kind":"run","kind":"run"}', "duplicate JSON key"),
        ):
            with self.subTest(frontmatter=frontmatter):
                temporary, root = self.fixture()
                with temporary:
                    (root / f"backlog/runs/{RUN_ID}.md").write_text(
                        f"---\n{frontmatter}\n---\n", encoding="utf-8"
                    )
                    report = self.inspect(root)
                    self.assertEqual(report["status"], "BLOCKED")
                    self.assertIn(expected, report["blockers"][0])

    def test_uncommitted_state_is_ignored(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            first = self.inspect(root)
            write_frontmatter(
                root / f"backlog/runs/{RUN_ID}.md",
                run_record(["BGOW-001"]),
            )
            report = status.inspect_status(root)
            self.assertEqual(report["commit"], first["commit"])
            self.assertEqual(report["status"], "NEEDS_PLAN")
            self.assertTrue(report["working_tree_dirty"])

    def test_git_environment_cannot_redirect_committed_state(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            expected = self.inspect(root)
            with mock.patch.dict(
                os.environ,
                {"GIT_DIR": "/nonexistent/hostile", "GIT_OBJECT_DIRECTORY": "/tmp/hostile"},
                clear=False,
            ):
                report = status.inspect_status(root)
            self.assertEqual(report["commit"], expected["commit"])
            self.assertEqual(report["status"], "NEEDS_PLAN")

    def test_planned_run_names_preflight_but_remains_blocked(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001"]))
            write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", "PLANNED"))
            report = self.inspect(root)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual(report["next_action"], "RUN_PREFLIGHT")
            self.assertIsNone(report["task_id"])
            self.assertIn("have not been replayed", "\n".join(report["blockers"]))

    def test_blocked_task_is_reported_without_resume_action(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001"]))
            write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", "BLOCKED"))
            report = self.inspect(root)
            self.assertEqual((report["status"], report["next_action"]), ("BLOCKED", "RUN_PREFLIGHT"))
            self.assertIn("manifest contains BLOCKED tasks: BGOW-001", report["blockers"])

    def test_every_post_planned_run_state_is_rejected(self) -> None:
        for run_state in sorted(status.RUN_STATES - status.R0_RUN_STATES):
            with self.subTest(run_state=run_state):
                temporary, root = self.fixture()
                with temporary:
                    write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001"], run_state))
                    write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", "PLANNED"))
                    report = self.inspect(root)
                    self.assertEqual(report["status"], "BLOCKED")
                    self.assertEqual(report["next_action"], "RUN_REPOSITORY_VALIDATION")
                    self.assertIn("not permitted by the current R0 validator", "\n".join(report["blockers"]))
                    self.assertNotIn(report["status"], {"READY", "RESUME", "COMPLETE"})

    def test_every_post_planned_task_state_is_rejected(self) -> None:
        for task_state in sorted(status.TASK_STATES - status.R0_TASK_STATES):
            with self.subTest(task_state=task_state):
                temporary, root = self.fixture()
                with temporary:
                    write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001"]))
                    write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", task_state))
                    report = self.inspect(root)
                    self.assertEqual(report["status"], "BLOCKED")
                    self.assertEqual(report["next_action"], "RUN_REPOSITORY_VALIDATION")
                    self.assertIn(f"BGOW-001={task_state}", "\n".join(report["blockers"]))
                    self.assertIsNone(report["task_id"])

    def test_dependency_cycle_fails_closed(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001", "BGOW-002"]))
            write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", "PLANNED", ["BGOW-002"]))
            write_frontmatter(root / "backlog/tasks/BGOW-002.md", task_record("BGOW-002", "PLANNED", ["BGOW-001"]))
            report = self.inspect(root)
            self.assertEqual(report["next_action"], "RUN_REPOSITORY_VALIDATION")
            self.assertIn("dependency cycle", report["blockers"][0])

    def test_recorded_complete_never_becomes_success_or_resume(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            write_frontmatter(root / f"backlog/runs/{RUN_ID}.md", run_record(["BGOW-001"], "COMPLETE"))
            write_frontmatter(root / "backlog/tasks/BGOW-001.md", task_record("BGOW-001", "DONE"))
            report = self.inspect(root)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual(report["next_action"], "RUN_REPOSITORY_VALIDATION")
            self.assertFalse(report["activation_authorized"])
            self.assertFalse(report["state_mutation_authorized"])

    def test_cli_accepts_optional_run_and_repo(self) -> None:
        temporary, root = self.fixture()
        with temporary:
            self.inspect(root)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = status.main([RUN_ID, "--repo", str(root)])
            self.assertEqual(exit_code, 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
