from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from automation.manager import cli
from automation.manager.repository import acquire_manager_lock
from automation.tests.test_manager_facts import RUN_ID, CommittedFactsFixture


class ManagerCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        self.fixture = CommittedFactsFixture(self.repo)
        self.fixture.record_planned_state()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def invoke(self, *arguments: str) -> tuple[int, dict, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(list(arguments))
        output = stdout.getvalue() if stdout.getvalue() else stderr.getvalue()
        return code, json.loads(output), stderr.getvalue()

    def test_compose_accepts_no_caller_fact_file(self) -> None:
        code, report, _stderr = self.invoke(
            "compose", RUN_ID, "--repo", str(self.repo)
        )

        self.assertEqual(code, 0)
        self.assertEqual(report["kind"], "committed-fact-composition")
        self.assertFalse(report["caller_fact_bundle_authenticated"])
        self.assertFalse(report["state_mutation_authorized"])

    def test_reconcile_is_read_only(self) -> None:
        before = self.fixture._git("status", "--porcelain").stdout

        code, report, _stderr = self.invoke(
            "reconcile", RUN_ID, "--repo", str(self.repo)
        )

        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "RECONCILED")
        self.assertFalse(report["writes_performed"])
        self.assertEqual(self.fixture._git("status", "--porcelain").stdout, before)

    def test_step_is_a_nonzero_locked_refusal_with_no_write(self) -> None:
        before = self.fixture._git("status", "--porcelain").stdout

        code, report, _stderr = self.invoke(
            "step", RUN_ID, "--repo", str(self.repo)
        )

        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["state_mutation_authorized"])
        self.assertFalse(report["writes_performed"])
        self.assertEqual(self.fixture._git("status", "--porcelain").stdout, before)

    def test_duplicate_manager_returns_fail_closed_error(self) -> None:
        with acquire_manager_lock(self.repo):
            code, report, stderr = self.invoke(
                "step", RUN_ID, "--repo", str(self.repo)
            )

        self.assertEqual(code, 2)
        self.assertTrue(stderr)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("another manager", report["error"])
        self.assertFalse(report["writes_performed"])

    def test_swarm_routes_locked_step_and_preserves_nonzero_refusal(self) -> None:
        project_root = Path(cli.__file__).resolve().parents[2]

        result = subprocess.run(
            [
                str(project_root / "automation/bin/swarm"),
                "manager-step",
                RUN_ID,
                "--repo",
                str(self.repo),
            ],
            cwd=project_root,
            check=False,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["state_mutation_authorized"])
        self.assertFalse(report["writes_performed"])


if __name__ == "__main__":
    unittest.main()
