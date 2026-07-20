from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.spec_bridge import compile_scope as compiler
from tools.spec_bridge import verify_repository as verifier


class RepositoryBoundaryPatternTests(unittest.TestCase):
    def test_direct_executable_source_literals_are_detected(self) -> None:
        examples = (
            'ROOT / "docs/requirements/wallet.md"',
            'ROOT.joinpath("baseline", "versions.lock")',
            'subprocess.run(["git", "grep", "GOV-001", "docs/"])',
        )
        for example in examples:
            with self.subTest(example=example):
                self.assertTrue(verifier.contains_direct_system_source_reference(example))

    def test_snapshot_driven_resolution_is_not_detected_as_direct_coupling(self) -> None:
        example = 'locator = snapshot["sources"][identifier]'
        self.assertFalse(verifier.contains_direct_system_source_reference(example))
        self.assertIsNone(verifier.INSTRUCTION_SYSTEM_SOURCE_RE.search(example))

    def test_aggregate_verification_rejects_self_consistent_incomplete_scope(self) -> None:
        fixture = (
            verifier.ROOT
            / "automation/tests/fixtures/scope_coverage/valid/snapshot-v2.json"
        )
        snapshot = json.loads(fixture.read_text(encoding="utf-8"))
        canonical = compiler.compile_scope(snapshot, "PILOT")
        self.assertEqual(canonical["status"], "READY", canonical["blockers"])
        forged = copy.deepcopy(canonical)
        forged["obligations"] = [
            obligation
            for obligation in forged["obligations"]
            if obligation["id"] != "VERIFY_ACCEPTANCE:CAP-001:ACC-001"
        ]
        material = {
            key: forged[key]
            for key in (
                "schema_version",
                "spec_snapshot_digest",
                "release_profile_id",
                "capability_dispositions",
                "obligations",
            )
        }
        forged["release_scope_digest"] = compiler.canonical_digest(material)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            snapshots = root / "backlog/snapshots"
            scopes = root / "backlog/scopes"
            snapshots.mkdir(parents=True)
            scopes.mkdir(parents=True)
            snapshot_path = snapshots / (
                snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
            )
            snapshot_path.write_text("{}\n", encoding="utf-8")
            scope_path = scopes / (
                forged["release_scope_digest"].removeprefix("sha256:") + ".json"
            )
            scope_path.write_text(compiler.serialized_scope(forged), encoding="utf-8")
            errors: list[str] = []
            reader = object()
            with mock.patch.object(verifier, "ROOT", root), mock.patch.object(
                verifier.exporter,
                "GitReader",
                return_value=reader,
            ), mock.patch.object(
                verifier.exporter,
                "validate_snapshot_file",
                return_value=snapshot,
            ):
                verifier.validate_stored_scopes(errors)

        self.assertTrue(any("does not match deterministic replay" in item for item in errors), errors)


if __name__ == "__main__":
    unittest.main()
