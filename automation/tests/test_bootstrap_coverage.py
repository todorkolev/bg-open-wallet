#!/usr/bin/env python3
"""Tests for exact BOOTSTRAP obligation-to-task coverage."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import bootstrap_coverage as coverage  # noqa: E402


SCOPE_DIGEST = "sha256:" + "2" * 64
SNAPSHOT_DIGEST = "sha256:" + "1" * 64


def bootstrap_scope() -> dict:
    return {
        "schema_version": 1,
        "kind": "bootstrap-scope",
        "status": "READY",
        "scope_class": "PREPARATION_ONLY",
        "authorizes_release": False,
        "bootstrap_scope_digest": SCOPE_DIGEST,
        "spec_snapshot_digest": SNAPSHOT_DIGEST,
        "blockers": [],
        "obligations": [
            {
                "id": "BOOT-001",
                "component_id": "PKG-TESTKIT",
                "work_package_id": "WP-00",
                "ownership_roots": ["packages/testkit/core"],
                "referenced_ids": ["ACC-001", "GOV-001", "GOV-001-C01", "PKG-TESTKIT", "WP-00"],
                "depends_on": [],
                "acceptance_checks": [
                    {"id": "CHECK-001", "command": "make verify-core"}
                ],
            },
            {
                "id": "BOOT-002",
                "component_id": "PKG-TESTKIT",
                "work_package_id": "WP-00",
                "ownership_roots": ["packages/testkit/adapter"],
                "referenced_ids": ["ACC-002", "CTR-001", "GOV-002", "PKG-TESTKIT", "WP-00"],
                "depends_on": ["BOOT-001"],
                "acceptance_checks": [
                    {"id": "CHECK-002", "command": "make verify-adapter"}
                ],
            },
        ],
    }


def task(
    task_id: str,
    obligation_id: str,
    *,
    root: str,
    references: list[str],
    command: str,
    depends_on: list[str],
) -> dict:
    requirement_ids = sorted(
        item
        for item in references
        if item.startswith(("WAL-", "SRV-", "INC-", "GOV-", "DAT-", "SEC-", "SUP-", "OPS-"))
        and "-C" not in item
    )
    return {
        "immutable": {
            "id": task_id,
            "run_id": "BGOW-RUN-001",
            "scope_kind": "BOOTSTRAP",
            "scope_digest": SCOPE_DIGEST,
            "spec_snapshot_digest": SNAPSHOT_DIGEST,
            "obligation_ids": [obligation_id],
            "component_id": "PKG-TESTKIT",
            "work_package": "WP-00",
            "referenced_ids": references,
            "requirement_ids": requirement_ids,
            "acceptance_ids": sorted(item for item in references if item.startswith("ACC-")),
            "contract_ids": sorted(item for item in references if item.startswith("CTR-")),
            "control_ids": sorted(item for item in references if "-C" in item),
            "blocking_decisions": sorted(
                item for item in references if item.startswith(("Q-", "DEC-"))
            ),
            "whole_release_gate_ids": [],
            "enforced_disabled_capability_ids": [],
            "owned_paths": [root + "/**"],
            "verification_commands": [command],
            "depends_on": depends_on,
        },
        "execution": {"state": "PLANNED"},
    }


def valid_tasks() -> dict[str, dict]:
    return {
        "BGOW-001": task(
            "BGOW-001",
            "BOOT-001",
            root="packages/testkit/core",
            references=["ACC-001", "GOV-001", "GOV-001-C01", "PKG-TESTKIT", "WP-00"],
            command="make verify-core",
            depends_on=[],
        ),
        "BGOW-002": task(
            "BGOW-002",
            "BOOT-002",
            root="packages/testkit/adapter",
            references=["ACC-002", "CTR-001", "GOV-002", "PKG-TESTKIT", "WP-00"],
            command="make verify-adapter",
            depends_on=["BGOW-001"],
        ),
    }


class BootstrapCoverageTests(unittest.TestCase):
    def test_exact_coverage_is_ready_and_deterministic(self) -> None:
        first = coverage.validate_bootstrap_coverage(
            bootstrap_scope(), valid_tasks(), expected_run_id="BGOW-RUN-001"
        )
        second = coverage.validate_bootstrap_coverage(
            bootstrap_scope(), dict(reversed(list(valid_tasks().items()))), expected_run_id="BGOW-RUN-001"
        )
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "READY")
        self.assertRegex(first["coverage_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            first["assignments"],
            [
                {"obligation_id": "BOOT-001", "task_id": "BGOW-001"},
                {"obligation_id": "BOOT-002", "task_id": "BGOW-002"},
            ],
        )

    def test_coverage_is_invariant_across_mutable_task_states(self) -> None:
        expected = coverage.validate_bootstrap_coverage(
            bootstrap_scope(), valid_tasks(), expected_run_id="BGOW-RUN-001"
        )
        self.assertEqual(expected["status"], "READY")
        for state in ("READY", "RUNNING", "VERIFYING", "REWORK", "BLOCKED", "DONE"):
            with self.subTest(state=state):
                tasks = valid_tasks()
                for item in tasks.values():
                    item["execution"]["state"] = state
                self.assertEqual(
                    coverage.validate_bootstrap_coverage(
                        bootstrap_scope(), tasks, expected_run_id="BGOW-RUN-001"
                    ),
                    expected,
                )

    def test_missing_and_multiple_owners_fail_closed(self) -> None:
        tasks = valid_tasks()
        duplicate = copy.deepcopy(tasks["BGOW-001"])
        duplicate["immutable"]["id"] = "BGOW-003"
        tasks["BGOW-003"] = duplicate
        del tasks["BGOW-002"]
        report = coverage.validate_bootstrap_coverage(bootstrap_scope(), tasks)
        codes = {item["code"] for item in report["errors"]}
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn("OBLIGATION_MULTIPLE_OWNERS", codes)
        self.assertIn("OBLIGATION_UNCOVERED", codes)
        self.assertIsNone(report["coverage_digest"])

    def test_derived_fields_must_be_exact(self) -> None:
        mutations = {
            "component": lambda value: value["BGOW-001"]["immutable"].__setitem__("component_id", "OPS-OTHER"),
            "work_package": lambda value: value["BGOW-001"]["immutable"].__setitem__("work_package", "WP-10"),
            "references": lambda value: value["BGOW-001"]["immutable"]["referenced_ids"].append("ACC-999"),
            "paths": lambda value: value["BGOW-001"]["immutable"]["owned_paths"].append("packages/extra/**"),
            "checks": lambda value: value["BGOW-001"]["immutable"]["verification_commands"].append("make unrelated"),
            "dependencies": lambda value: value["BGOW-002"]["immutable"].__setitem__("depends_on", []),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                tasks = valid_tasks()
                mutate(tasks)
                report = coverage.validate_bootstrap_coverage(bootstrap_scope(), tasks)
                self.assertEqual(report["status"], "BLOCKED")
                self.assertIsNone(report["coverage_digest"])

    def test_grouped_obligations_collapse_internal_dependency(self) -> None:
        grouped = task(
            "BGOW-001",
            "BOOT-001",
            root="packages/testkit/core",
            references=[
                "ACC-001",
                "ACC-002",
                "CTR-001",
                "GOV-001",
                "GOV-001-C01",
                "GOV-002",
                "PKG-TESTKIT",
                "WP-00",
            ],
            command="make verify-core",
            depends_on=[],
        )
        immutable = grouped["immutable"]
        immutable["obligation_ids"] = ["BOOT-001", "BOOT-002"]
        immutable["owned_paths"] = [
            "packages/testkit/adapter/**",
            "packages/testkit/core/**",
        ]
        immutable["verification_commands"] = [
            "make verify-adapter",
            "make verify-core",
        ]
        report = coverage.validate_bootstrap_coverage(
            bootstrap_scope(), {"BGOW-001": grouped}
        )
        self.assertEqual(report["status"], "READY", report)

    def test_blocked_or_release_authorizing_scope_never_has_digest(self) -> None:
        for mutation in (
            {"status": "BLOCKED", "blockers": [{"code": "X"}]},
            {"authorizes_release": True},
        ):
            with self.subTest(mutation=mutation):
                scope = bootstrap_scope()
                scope.update(mutation)
                report = coverage.validate_bootstrap_coverage(scope, valid_tasks())
                self.assertEqual(report["status"], "BLOCKED")
                self.assertIsNone(report["coverage_digest"])


if __name__ == "__main__":
    unittest.main()
