#!/usr/bin/env python3
"""Focused tests for checked-in schema enforcement at public boundaries."""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "automation/validators"))

import validate_automation as automation_validator  # noqa: E402
from tools.spec_bridge import compile_scope as compiler  # noqa: E402
from tools.spec_bridge import export_spec_snapshot as exporter  # noqa: E402


FIXTURE = ROOT / "automation/tests/fixtures/scope_coverage/valid/snapshot-v2.json"


class CompilerBoundaryTests(unittest.TestCase):
    def test_cli_rejects_synthetic_snapshot_outside_public_schema(self) -> None:
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            result = compiler.main(["compile", str(FIXTURE)])

        self.assertEqual(result, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("snapshot does not satisfy checked-in schema", stderr.getvalue())

    def test_export_rejects_noncanonical_snapshot_before_compilation(self) -> None:
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout), mock.patch.object(
            compiler,
            "compile_scope",
        ) as compile_mock:
            result = compiler.main(["export", str(FIXTURE)])

        self.assertEqual(result, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("requires a canonical snapshot", stderr.getvalue())
        compile_mock.assert_not_called()

    def test_export_loader_delegates_to_git_provenance_replay(self) -> None:
        digest = "0" * 64
        path = ROOT / "backlog/snapshots" / f"{digest}.json"
        expected = {"snapshot_digest": "sha256:" + digest}
        with mock.patch.object(
            compiler,
            "_load_json",
            return_value=expected,
        ) as boundary, mock.patch.object(
            exporter,
            "validate_snapshot_file",
            return_value=expected,
        ) as replay:
            self.assertEqual(compiler.load_canonical_export_snapshot(path), expected)

        boundary.assert_called_once_with(path)
        replay.assert_called_once()
        self.assertEqual(replay.call_args.args[0], path)
        self.assertIsInstance(replay.call_args.args[1], exporter.GitReader)

    def test_scope_verification_replays_snapshot_git_provenance(self) -> None:
        snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
        scope = compiler.compile_scope(snapshot, "PILOT")
        self.assertEqual(scope["status"], "READY", scope["blockers"])
        reader = object()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshots = root / "snapshots"
            scopes = root / "scopes"
            snapshots.mkdir()
            scopes.mkdir()
            snapshot_path = snapshots / (
                snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
            )
            snapshot_path.write_text("{}\n", encoding="utf-8")
            scope_path = scopes / (
                scope["release_scope_digest"].removeprefix("sha256:") + ".json"
            )
            scope_path.write_text(compiler.serialized_scope(scope), encoding="utf-8")
            with mock.patch.object(
                exporter,
                "validate_snapshot_file",
                return_value=snapshot,
            ) as replay:
                self.assertEqual(
                    compiler.validate_scope_file(
                        scope_path,
                        snapshot_directory=snapshots,
                        snapshot_reader=reader,
                    ),
                    scope,
                )

        replay.assert_called_once_with(snapshot_path, reader)

    def test_stored_scope_rejects_schema_field_not_checked_semantically(self) -> None:
        snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
        scope = compiler.compile_scope(snapshot, "PILOT")
        self.assertEqual(scope["status"], "READY", scope["blockers"])
        mutated = copy.deepcopy(scope)
        mutated["obligations"][0]["unexpected"] = True
        material = {
            key: mutated[key]
            for key in (
                "schema_version",
                "spec_snapshot_digest",
                "release_profile_id",
                "capability_dispositions",
                "obligations",
            )
        }
        mutated["release_scope_digest"] = compiler.canonical_digest(material)

        with self.assertRaisesRegex(
            ValueError,
            "release scope does not satisfy checked-in schema",
        ):
            compiler.validate_ready_scope(mutated)


class AutomationBoundaryTests(unittest.TestCase):
    def test_task_schema_rejects_parent_requirement_as_atomic_control(self) -> None:
        path = ROOT / "automation/templates/task.example.md"
        text = path.read_text(encoding="utf-8")
        front_matter = text[4:].split("\n---\n", 1)[0]
        task = json.loads(front_matter)
        task["immutable"]["control_ids"] = ["GOV-001"]
        errors: list[str] = []

        self.assertFalse(
            automation_validator.validate_schema_instance(
                task,
                ROOT / "automation/schemas/task.schema.json",
                path,
                errors,
            )
        )
        self.assertTrue(any("does not match pattern" in item for item in errors), errors)

    def test_snapshot_consumer_accepts_exact_atomic_control_row_source(self) -> None:
        ref = "a" * 40
        snapshot = exporter.build_snapshot(
            exporter.WorkingTreeReader(ROOT),
            spec_ref=ref,
            baseline_ref=ref,
            assurance_policy_ref=ref,
        )
        traceability = snapshot["catalogs"]["traceability"][0]
        control_id = traceability["requirement_id"] + "-C01"
        row_digest = traceability["row_digest"]
        for existing_control in snapshot["catalogs"]["controls"]:
            snapshot["sources"].pop(existing_control["id"], None)
        snapshot["catalogs"]["controls"] = [
            {
                "id": control_id,
                "parent_requirement_ids": [traceability["requirement_id"]],
                "component_ids": traceability["component_ids"],
                "acceptance_ids": [
                    item
                    for item in traceability["test_ids"]
                    if item.startswith("ACC-")
                ],
                "test_ids": traceability["test_ids"],
                "status": "PLANNED",
                "row_digests": [row_digest],
            }
        ]
        snapshot["sources"][control_id] = {
            "ref": "assurance_policy_ref",
            "path": exporter.TRACEABILITY_PATH,
            "anchor": "row:" + row_digest.removeprefix("sha256:"),
            "content_digest": exporter.bytes_digest(
                (ROOT / exporter.TRACEABILITY_PATH).read_bytes()
            ),
        }
        snapshot["sources"] = dict(sorted(snapshot["sources"].items()))
        snapshot["snapshot_digest"] = exporter.canonical_digest(
            {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
        )
        path = ROOT / "backlog/snapshots" / (
            snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
        )
        errors: list[str] = []

        self.assertIsNotNone(
            automation_validator.validate_spec_snapshot(path, snapshot, errors)
        )
        self.assertEqual(errors, [])

        snapshot["sources"][control_id]["anchor"] = control_id.lower()
        snapshot["snapshot_digest"] = exporter.canonical_digest(
            {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
        )
        path = ROOT / "backlog/snapshots" / (
            snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
        )
        errors = []
        self.assertIsNone(
            automation_validator.validate_spec_snapshot(path, snapshot, errors)
        )
        self.assertTrue(any("invalid anchor" in item for item in errors), errors)

    def test_schema_findings_are_deterministic_and_do_not_raise(self) -> None:
        schema_path = ROOT / "automation/schemas/result.schema.json"
        instance_path = ROOT / "backlog/records/invalid-result.json"
        value = {"schema_version": 1, "unexpected": True}

        first: list[str] = []
        second: list[str] = []
        self.assertFalse(
            automation_validator.validate_schema_instance(
                value, schema_path, instance_path, first
            )
        )
        self.assertFalse(
            automation_validator.validate_schema_instance(
                value, schema_path, instance_path, second
            )
        )

        self.assertEqual(first, second)
        self.assertTrue(first)
        self.assertTrue(all("schema automation/schemas/result.schema.json" in item for item in first))

    def test_unsupported_checked_schema_is_reported_not_raised(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            schema_path = Path(directory) / "unsupported.schema.json"
            schema_path.write_text('{"oneOf": [{"type": "string"}]}\n', encoding="utf-8")
            errors: list[str] = []

            self.assertFalse(
                automation_validator.validate_schema_instance(
                    "value", schema_path, schema_path, errors
                )
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("unsupported or invalid checked-in schema", errors[0])

    def test_durable_record_is_validated_against_its_schema(self) -> None:
        value = json.loads(
            (ROOT / "automation/templates/result.example.json").read_text(
                encoding="utf-8"
            )
        )
        value["unexpected"] = True
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            backlog = Path(directory)
            records = backlog / "records"
            records.mkdir()
            (records / "result.json").write_text(
                json.dumps(value), encoding="utf-8"
            )
            errors: list[str] = []
            with mock.patch.object(automation_validator, "BACKLOG", backlog):
                self.assertEqual(automation_validator.validate_records(errors), 1)

        self.assertTrue(errors)
        self.assertTrue(any("additional property is not allowed" in item for item in errors))

    def test_content_addressed_readiness_record_is_recognized(self) -> None:
        value = json.loads(
            (ROOT / "automation/templates/readiness-assessment.example.json").read_text(
                encoding="utf-8"
            )
        )
        digest = automation_validator.readiness.record_digest(value)
        value["readiness_record_digest"] = digest
        with tempfile.TemporaryDirectory(dir=ROOT / "automation/tests") as directory:
            backlog = Path(directory)
            records = backlog / "records"
            records.mkdir()
            (records / (digest.removeprefix("sha256:") + ".readiness.json")).write_text(
                json.dumps(value), encoding="utf-8"
            )
            errors: list[str] = []
            with mock.patch.object(automation_validator, "BACKLOG", backlog):
                self.assertEqual(automation_validator.validate_records(errors), 1)
                loaded = automation_validator.load_readiness_records(errors)

        self.assertEqual(set(loaded), {digest})
        self.assertEqual(errors, [])

    def test_disabled_obligation_uses_profile_negative_gate_not_positive_acceptance(self) -> None:
        snapshot = json.loads(FIXTURE.read_text(encoding="utf-8"))
        disabled_capability = next(
            row for row in snapshot["catalogs"]["capabilities"] if row["id"] == "CAP-002"
        )
        disabled_capability["acceptance_ids"] = ["ACC-001"]
        scope = compiler.compile_scope(snapshot, "PILOT")
        self.assertEqual(scope["status"], "READY", scope["blockers"])
        obligation = next(
            row
            for row in scope["obligations"]
            if row["kind"] == compiler.ENFORCE_DISABLED
        )
        obligation["acceptance_id"] = "ACC-001"
        obligation["id"] = "ENFORCE_DISABLED:CAP-002:ACC-001"
        scope["obligations"].sort(key=lambda row: row["id"])
        material = {
            key: scope[key]
            for key in (
                "schema_version",
                "spec_snapshot_digest",
                "release_profile_id",
                "capability_dispositions",
                "obligations",
            )
        }
        scope["release_scope_digest"] = automation_validator.canonical_digest(material)
        path = ROOT / "backlog/scopes" / (
            scope["release_scope_digest"].removeprefix("sha256:") + ".json"
        )
        errors: list[str] = []

        automation_validator.validate_release_scope(
            path,
            scope,
            {snapshot["snapshot_digest"]: snapshot},
            errors,
        )

        self.assertTrue(
            any("selected release-profile disabled_acceptance_ids" in item for item in errors),
            errors,
        )


if __name__ == "__main__":
    unittest.main()
