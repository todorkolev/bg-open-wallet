from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from tools.spec_bridge import export_spec_snapshot as exporter


class SpecificationBridgeTests(unittest.TestCase):
    def build(self) -> dict:
        ref = "a" * 40
        return exporter.build_snapshot(
            exporter.WorkingTreeReader(exporter.ROOT),
            spec_ref=ref,
            baseline_ref=ref,
            assurance_policy_ref=ref,
        )

    @staticmethod
    def working_tree_commit_reader() -> exporter.WorkingTreeReader:
        class WorkingTreeCommitReader(exporter.WorkingTreeReader):
            def require_commit(self, ref: str) -> None:
                if ref != "a" * 40:
                    raise ValueError("unexpected ref")

        return WorkingTreeCommitReader(exporter.ROOT)

    def test_working_tree_catalog_has_expected_controlled_surface(self) -> None:
        snapshot = self.build()
        catalogs = snapshot["catalogs"]
        self.assertEqual(len(catalogs["requirements"]), 82)
        self.assertEqual(len(catalogs["acceptance_criteria"]), 61)
        self.assertEqual(len(catalogs["contracts"]), 41)
        self.assertEqual(len(catalogs["work_packages"]), 12)
        self.assertEqual(len(catalogs["questions"]), 27)
        self.assertEqual(catalogs["decisions"], [])
        self.assertEqual(len(snapshot["baseline_artifacts"]), 7)
        self.assertEqual(len(snapshot["sources"]), 246)

    def test_snapshot_is_deterministic(self) -> None:
        self.assertEqual(self.build(), self.build())

    def test_digest_detects_catalog_drift(self) -> None:
        snapshot = copy.deepcopy(self.build())
        snapshot["catalogs"]["contracts"][0]["status"] = "PLANNED"
        with self.assertRaisesRegex(ValueError, "snapshot_digest"):
            exporter.validate_snapshot(snapshot)

    def test_nested_catalog_shape_is_rejected_even_with_recomputed_digest(self) -> None:
        snapshot = copy.deepcopy(self.build())
        snapshot["catalogs"]["requirements"] = None
        material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
        snapshot["snapshot_digest"] = exporter.canonical_digest(material)
        with self.assertRaisesRegex(ValueError, "requirements must be a string list"):
            exporter.validate_snapshot(snapshot)

    def test_replay_rejects_forged_self_consistent_snapshot(self) -> None:
        snapshot = copy.deepcopy(self.build())
        snapshot["catalogs"]["contracts"][0]["status"] = "PLANNED"
        material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
        snapshot["snapshot_digest"] = exporter.canonical_digest(material)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / (snapshot["snapshot_digest"].removeprefix("sha256:") + ".json")
            path.write_text(exporter.serialized_snapshot(snapshot), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match replay"):
                exporter.validate_snapshot_file(
                    path, self.working_tree_commit_reader()
                )

    def test_replay_accepts_canonical_snapshot_from_pinned_reader(self) -> None:
        snapshot = self.build()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / (snapshot["snapshot_digest"].removeprefix("sha256:") + ".json")
            path.write_text(exporter.serialized_snapshot(snapshot), encoding="utf-8")
            self.assertEqual(
                exporter.validate_snapshot_file(path, self.working_tree_commit_reader()),
                snapshot,
            )

    def test_replay_rejects_nonexistent_source_ref(self) -> None:
        snapshot = self.build()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / (snapshot["snapshot_digest"].removeprefix("sha256:") + ".json")
            path.write_text(exporter.serialized_snapshot(snapshot), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown revision|bad object"):
                exporter.validate_snapshot_file(path, exporter.GitReader(exporter.ROOT))

    def test_quality_gate_ids_are_stable_and_explicit(self) -> None:
        gates = self.build()["quality_gates"]
        self.assertEqual(gates["definition_of_ready"]["ids"], [f"DOR-{number:03d}" for number in range(1, 13)])
        self.assertEqual(gates["definition_of_done"]["ids"], [f"DOD-{number:03d}" for number in range(1, 12)])


if __name__ == "__main__":
    unittest.main()
