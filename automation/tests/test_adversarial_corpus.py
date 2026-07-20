#!/usr/bin/env python3
"""Execute the versioned R0-06 adversarial mutation corpus."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "automation/tests/fixtures"
CORPUS_DIRECTORY = FIXTURES / "adversarial"
sys.path.insert(0, str(ROOT / "automation/validators"))
sys.path.insert(0, str(ROOT / "tools/spec_bridge"))

import compile_scope  # noqa: E402
import export_spec_snapshot as snapshot_exporter  # noqa: E402
import scope_coverage  # noqa: E402
import validate_automation as validator  # noqa: E402


Failure = dict[str, str]
Scenario = dict[str, object]


def load_object(path: Path) -> dict:
    value = validator.strict_json_loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise AssertionError(f"fixture must contain one JSON object: {path}")
    return value


def load_array(path: Path) -> list[dict]:
    value = validator.strict_json_loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise AssertionError(f"fixture must contain one JSON object array: {path}")
    return value


def mutation(scenario: Scenario) -> dict:
    value = scenario.get("mutation")
    if not isinstance(value, dict):
        raise AssertionError(f"scenario {scenario.get('id')!r} has no mutation object")
    return value


def validator_failures(errors: list[str]) -> list[Failure]:
    """Normalize the two string-only validator failures used by this corpus."""

    failure_ids = {
        "canonical file must remain inside the repository": "CANONICAL_PATH_ESCAPE",
        "snapshot_digest does not match canonical snapshot content": "SNAPSHOT_DIGEST_MISMATCH",
    }
    failures: list[Failure] = []
    for item in errors:
        for message, failure_id in failure_ids.items():
            if item.endswith(": " + message):
                failures.append({"failure_id": failure_id, "message": message})
    return failures


def run_path_escape(scenario: Scenario) -> list[Failure]:
    change = mutation(scenario)
    raw_path = change.get("path")
    if not isinstance(raw_path, str):
        raise AssertionError("path_escape mutation requires path")
    escaped = (ROOT / raw_path).resolve()
    errors: list[str] = []
    if validator.require_regular_file(escaped, errors):
        raise AssertionError("path escape was accepted")
    return validator_failures(errors)


def run_forged_snapshot(scenario: Scenario) -> list[Failure]:
    class PinnedWorkingTreeReader(snapshot_exporter.WorkingTreeReader):
        def require_commit(self, ref: str) -> None:
            if ref != "a" * 40:
                raise ValueError("unexpected test ref")

    reader = PinnedWorkingTreeReader(ROOT)
    snapshot = snapshot_exporter.build_snapshot(
        reader,
        spec_ref="a" * 40,
        baseline_ref="a" * 40,
        assurance_policy_ref="a" * 40,
    )
    change = mutation(scenario)
    catalog = change.get("catalog")
    record_id = change.get("record_id")
    field = change.get("field")
    replacement = change.get("value")
    catalogs = snapshot.get("catalogs")
    if not all(isinstance(item, str) for item in (catalog, record_id, field, replacement)) or not isinstance(catalogs, dict):
        raise AssertionError("forged_snapshot mutation is malformed")
    target = catalogs.get(catalog)
    if not isinstance(target, list):
        raise AssertionError(f"snapshot catalog is not an array: {catalog}")
    row = next((item for item in target if isinstance(item, dict) and item.get("id") == record_id), None)
    if row is None:
        raise AssertionError(f"snapshot catalog has no record: {record_id}")
    row[field] = replacement
    snapshot["snapshot_digest"] = snapshot_exporter.canonical_digest(
        {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    )

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / (
            str(snapshot["snapshot_digest"]).removeprefix("sha256:") + ".json"
        )
        path.write_text(snapshot_exporter.serialized_snapshot(snapshot), encoding="utf-8")
        try:
            snapshot_exporter.validate_snapshot_file(path, reader)
        except ValueError as exc:
            if "does not match replay from source_refs" in str(exc):
                return [{
                    "failure_id": "SNAPSHOT_PROVENANCE_MISMATCH",
                    "message": "snapshot does not match replay from source_refs",
                }]
            raise
    raise AssertionError("self-consistent forged snapshot provenance was accepted")


def ready_scope_and_tasks() -> tuple[dict, list[dict]]:
    snapshot = load_object(FIXTURES / "scope_coverage/valid/snapshot-v2.json")
    scope = compile_scope.compile_scope(snapshot, "PILOT")
    if scope.get("status") != "READY":
        raise AssertionError(f"shared valid scope fixture is not READY: {scope.get('blockers')}")
    tasks = load_array(FIXTURES / "scope_coverage/valid/tasks.json")
    for task in tasks:
        immutable = task.get("immutable")
        if not isinstance(immutable, dict):
            raise AssertionError("shared task fixture has no immutable object")
        immutable["release_scope_digest"] = scope["release_scope_digest"]
    return scope, tasks


def coverage_failures(report: dict) -> list[Failure]:
    result: list[Failure] = []
    for item in report.get("errors", []):
        if isinstance(item, dict) and isinstance(item.get("code"), str) and isinstance(item.get("detail"), str):
            result.append({"failure_id": item["code"], "message": item["detail"]})
    return result


def run_cross_run_dependency(scenario: Scenario) -> list[Failure]:
    scope, tasks = ready_scope_and_tasks()
    change = mutation(scenario)
    task_id = change.get("task_id")
    dependency_id = change.get("dependency_task_id")
    dependency_run_id = change.get("dependency_run_id")
    if not all(isinstance(item, str) for item in (task_id, dependency_id, dependency_run_id)):
        raise AssertionError("cross_run_dependency mutation is malformed")
    if dependency_run_id == "BGOW-RUN-001":
        raise AssertionError("cross-run fixture must name a different run")
    target = next(task for task in tasks if task["immutable"]["id"] == task_id)
    target["immutable"]["depends_on"] = [dependency_id]
    foreign = copy.deepcopy(tasks[-1])
    foreign["immutable"]["id"] = dependency_id
    foreign["immutable"]["run_id"] = dependency_run_id
    foreign["immutable"]["obligation_ids"] = []
    foreign["immutable"]["whole_release_gate_ids"] = []
    tasks.append(foreign)
    report = scope_coverage.validate_scope_coverage(
        scope,
        tasks,
        expected_run_id="BGOW-RUN-001",
    )
    if report.get("status") != "BLOCKED":
        raise AssertionError("cross-run dependency was accepted")
    return coverage_failures(report)


def run_unresolved_capability(scenario: Scenario) -> list[Failure]:
    snapshot = load_object(FIXTURES / "scope_coverage/valid/snapshot-v2.json")
    change = mutation(scenario)
    capability_id = change.get("capability_id")
    pilot_state = change.get("pilot_state")
    if not isinstance(capability_id, str) or not isinstance(pilot_state, str):
        raise AssertionError("unresolved_capability mutation is malformed")
    profiles = snapshot["catalogs"]["release_profiles"]
    profile = next(item for item in profiles if item["id"] == capability_id)
    profile["pilot_state"] = pilot_state
    result = compile_scope.compile_scope(snapshot, "PILOT")
    if result.get("status") != "BLOCKED":
        raise AssertionError("unresolved capability was accepted")
    return [
        {"failure_id": item["code"], "message": item["detail"]}
        for item in result.get("blockers", [])
        if isinstance(item, dict)
        and isinstance(item.get("code"), str)
        and isinstance(item.get("detail"), str)
    ]


def run_missing_obligation(scenario: Scenario) -> list[Failure]:
    scope, tasks = ready_scope_and_tasks()
    change = mutation(scenario)
    task_id = change.get("task_id")
    obligation_id = change.get("obligation_id")
    field = change.get("semantic_field")
    semantic_id = change.get("semantic_id")
    if not all(isinstance(item, str) for item in (task_id, obligation_id, field, semantic_id)):
        raise AssertionError("missing_obligation mutation is malformed")
    target = next(task for task in tasks if task["immutable"]["id"] == task_id)
    target["immutable"]["obligation_ids"].remove(obligation_id)
    target["immutable"][field].remove(semantic_id)
    report = scope_coverage.validate_scope_coverage(
        scope,
        tasks,
        expected_run_id="BGOW-RUN-001",
    )
    if report.get("status") != "BLOCKED":
        raise AssertionError("missing obligation was accepted")
    return coverage_failures(report)


HANDLERS: dict[str, Callable[[Scenario], list[Failure]]] = {
    "path_escape": run_path_escape,
    "forged_snapshot": run_forged_snapshot,
    "cross_run_dependency": run_cross_run_dependency,
    "unresolved_capability": run_unresolved_capability,
    "missing_obligation": run_missing_obligation,
}


class AdversarialCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = load_object(CORPUS_DIRECTORY / "corpus.json")

    def test_corpus_has_exact_versioned_r0_scenarios(self) -> None:
        self.assertEqual(self.corpus.get("schema_version"), 1)
        self.assertEqual(self.corpus.get("kind"), "r0-adversarial-corpus")
        scenarios = self.corpus.get("scenarios")
        self.assertIsInstance(scenarios, list)
        self.assertEqual(
            [scenario.get("operation") for scenario in scenarios],
            list(HANDLERS),
        )
        ids = [scenario.get("id") for scenario in scenarios]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_mutation_fails_with_its_stable_contract(self) -> None:
        scenarios = copy.deepcopy(self.corpus["scenarios"])
        for scenario in scenarios:
            with self.subTest(scenario=scenario["id"]):
                expected = scenario.get("expected")
                self.assertIsInstance(expected, dict)
                observed = HANDLERS[scenario["operation"]](scenario)
                self.assertIn(expected, observed)


if __name__ == "__main__":
    unittest.main()
