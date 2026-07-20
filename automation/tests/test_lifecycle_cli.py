#!/usr/bin/env python3
"""Focused tests for the read-only lifecycle operator interface."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "automation/validators/lifecycle_cli.py"
SWARM = ROOT / "automation/bin/swarm"
sys.path.insert(0, str(ROOT))

from automation.tests import test_lifecycle_oracle as fixtures  # noqa: E402


class LifecycleCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.environment = os.environ.copy()
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_json(self, name: str, value: object) -> Path:
        path = self.directory / name
        path.write_text(
            json.dumps(value, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        return path

    def run_cli(self, *arguments: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(CLI), *(str(value) for value in arguments)],
            cwd=ROOT,
            env=self.environment,
            check=False,
            capture_output=True,
            text=True,
        )

    def test_transition_pass_is_deterministic_and_does_not_write(self) -> None:
        ready = fixtures.task(fixtures.TASK_1, "READY")
        previous = fixtures.state("RUNNING", [ready])
        running = fixtures.task(fixtures.TASK_1, "RUNNING", attempt=1)
        proposed = fixtures.state("RUNNING", [running])
        paths = [
            self.write_json("previous.json", previous),
            self.write_json("proposed.json", proposed),
            self.write_json("facts.json", fixtures.empty_facts()),
        ]
        names_before = sorted(path.name for path in self.directory.iterdir())
        bytes_before = {path.name: path.read_bytes() for path in paths}

        first = self.run_cli("transition", *paths)
        second = self.run_cli("transition", *paths)

        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout)["status"], "PASS")
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()), names_before
        )
        self.assertEqual(
            {path.name: path.read_bytes() for path in paths}, bytes_before
        )

    def test_blocked_transition_prints_report_and_exits_one(self) -> None:
        ready = fixtures.task(fixtures.TASK_1, "READY")
        previous = fixtures.state("RUNNING", [ready])
        invalid = fixtures.task(fixtures.TASK_1, "RUNNING", attempt=2)
        proposed = fixtures.state("RUNNING", [invalid])
        paths = [
            self.write_json("previous.json", previous),
            self.write_json("proposed.json", proposed),
            self.write_json("facts.json", fixtures.empty_facts()),
        ]

        result = self.run_cli("transition", *paths)

        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertFalse(report["transition_allowed"])

    def test_completion_pass_and_blocked_exit_codes(self) -> None:
        candidate, facts = fixtures.complete_candidate()
        state_path = self.write_json("state.json", candidate)
        facts_path = self.write_json("facts.json", facts)

        accepted = self.run_cli("completion", state_path, facts_path)

        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertTrue(json.loads(accepted.stdout)["completion_allowed"])

        blocked_facts = copy.deepcopy(facts)
        blocked_facts["residual_manifest"]["task_ids"] = [fixtures.TASK_2]
        blocked_path = self.write_json("blocked-facts.json", blocked_facts)
        rejected = self.run_cli("completion", state_path, blocked_path)

        self.assertEqual(rejected.returncode, 1, rejected.stderr)
        report = json.loads(rejected.stdout)
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn(
            "RESIDUAL_SCOPE_PRESENT",
            {finding["code"] for finding in report["findings"]},
        )

    def test_duplicate_key_is_rejected_before_oracle_evaluation(self) -> None:
        ready = fixtures.task(fixtures.TASK_1, "READY")
        previous_path = self.write_json(
            "previous.json", fixtures.state("RUNNING", [ready])
        )
        proposed_path = self.write_json(
            "proposed.json",
            fixtures.state(
                "RUNNING", [fixtures.task(fixtures.TASK_1, "RUNNING", attempt=1)]
            ),
        )
        facts_path = self.directory / "facts.json"
        facts_path.write_text('{"results":[],"results":[]}', encoding="utf-8")

        result = self.run_cli(
            "transition", previous_path, proposed_path, facts_path
        )

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("duplicate JSON key 'results'", result.stderr)

    def test_swarm_surface_has_valid_shell_and_delegated_help(self) -> None:
        syntax = subprocess.run(
            ["sh", "-n", str(SWARM)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        for command in (
            "check-readiness",
            "verify-execution",
            "check-transition",
            "check-completion",
            "check-activation",
        ):
            with self.subTest(command=command):
                result = subprocess.run(
                    [str(SWARM), command, "--help"],
                    cwd=ROOT,
                    env=self.environment,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("usage:", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
