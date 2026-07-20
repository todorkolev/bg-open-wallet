from __future__ import annotations

import copy
import csv
import io
import json
import subprocess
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
        self.assertEqual(snapshot["schema_version"], 2)
        self.assertEqual(len(catalogs["requirements"]), 86)
        self.assertEqual(len(catalogs["acceptance_criteria"]), 70)
        self.assertEqual(len(catalogs["contracts"]), 42)
        self.assertEqual(len(catalogs["work_packages"]), 12)
        self.assertEqual(len(catalogs["questions"]), 28)
        self.assertEqual(
            [decision["id"] for decision in catalogs["decisions"]],
            ["DEC-028"],
        )
        self.assertEqual(catalogs["decisions"][0]["question_id"], "Q-28")
        self.assertEqual(len(catalogs["release_profiles"]), 57)
        self.assertEqual(len(catalogs["capabilities"]), 57)
        self.assertEqual(len(catalogs["components"]), 38)
        self.assertEqual(len(catalogs["integrations"]), 20)
        self.assertEqual(len(catalogs["risks"]), 28)
        self.assertEqual(len(catalogs["controls"]), 54)
        self.assertEqual(len(catalogs["traceability"]), 260)
        self.assertEqual(catalogs["whole_release_gates"], [f"DOD-{number:03d}" for number in range(1, 12)])
        self.assertEqual(
            [blocker["code"] for blocker in snapshot["blockers"]],
            [
                "ATOMIC_CONTROLS_MISSING",
                "INTEGRATION_BLOCKED",
                "INTEGRATION_BLOCKED",
                "INTEGRATION_BLOCKED",
                "INTEGRATION_BLOCKED",
                "RISK_BLOCKED",
                "TRACEABILITY_NOT_IMPLEMENTABLE",
            ],
        )
        integration_blockers = [
            blocker
            for blocker in snapshot["blockers"]
            if blocker["code"] == "INTEGRATION_BLOCKED"
        ]
        self.assertEqual(
            [blocker["ids"] for blocker in integration_blockers],
            [
                ["EXT-CAB-SUPERVISOR"],
                ["EXT-DEVICE"],
                ["EXT-DISTRIBUTION"],
                ["EXT-EUDI-WALLET"],
            ],
        )
        risk_blocker = next(
            blocker
            for blocker in snapshot["blockers"]
            if blocker["code"] == "RISK_BLOCKED"
        )
        self.assertEqual(
            risk_blocker["ids"], [f"R-{number:02d}" for number in range(1, 29)]
        )
        self.assertEqual(len(snapshot["baseline_artifacts"]), 7)
        self.assertEqual(len(snapshot["sources"]), 459)

    def test_disabled_profile_does_not_infer_positive_acceptance_as_negative_gate(self) -> None:
        catalogs = self.build()["catalogs"]
        for profile in catalogs["release_profiles"]:
            self.assertEqual(profile["disabled_acceptance_ids"], [])
        text = (
            "| Capability | Target profile | Pilot state | Governing decision / profile gate | Reason |\n"
            "|---|---|---|---|---|\n"
            "| [`CAP-001`](capabilities.md#cap-001) | `CORE` | `DISABLED` | "
            "ordinary positive `ACC-001` reference | excluded |\n"
        )
        self.assertEqual(
            exporter.release_profile_catalog(text, {"ACC-001"})[0][
                "disabled_acceptance_ids"
            ],
            [],
        )

    def test_disabled_profile_maps_only_exact_declared_negative_gates(self) -> None:
        text = (
            "| Capability | Target profile | Pilot state | Governing decision / profile gate | Reason |\n"
            "|---|---|---|---|---|\n"
            "| [`CAP-001`](capabilities.md#cap-001) | `CORE` | `DISABLED` | "
            "`DISABLED-GATE: ACC-002`; `DISABLED-GATE: ACC-001` | excluded |\n"
        )
        profiles = exporter.release_profile_catalog(text, {"ACC-001", "ACC-002"})
        self.assertEqual(
            profiles[0]["disabled_acceptance_ids"], ["ACC-001", "ACC-002"]
        )

    def test_disabled_gate_marker_is_fail_closed(self) -> None:
        row = (
            "| [`CAP-001`](capabilities.md#cap-001) | `CORE` | `{state}` | "
            "{gate} | reason |\n"
        )
        header = (
            "| Capability | Target profile | Pilot state | Governing decision / profile gate | Reason |\n"
            "|---|---|---|---|---|\n"
        )
        cases = (
            ("ENABLED", "DISABLED-GATE: ACC-001", "pilot state is ENABLED"),
            ("DISABLED", "DISABLED-GATE: ACC-999", "unknown disabled acceptance"),
            ("DISABLED", "DISABLED-GATE:ACC-001", "malformed disabled gate"),
            (
                "DISABLED",
                "DISABLED-GATE: ACC-001; DISABLED-GATE: ACC-001",
                "repeats a disabled acceptance gate",
            ),
        )
        for state, gate, error in cases:
            with self.subTest(state=state, gate=gate), self.assertRaisesRegex(
                ValueError, error
            ):
                exporter.release_profile_catalog(
                    header + row.format(state=state, gate=gate), {"ACC-001"}
                )

    def test_snapshot_requires_catalog_reasons_in_top_level_blockers(self) -> None:
        snapshot = copy.deepcopy(self.build())
        snapshot["blockers"] = [
            blocker
            for blocker in snapshot["blockers"]
            if blocker["code"] != "INTEGRATION_BLOCKED"
        ]
        material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
        snapshot["snapshot_digest"] = exporter.canonical_digest(material)
        with self.assertRaisesRegex(ValueError, "top-level catalog blockers differ"):
            exporter.validate_snapshot(snapshot)

    def test_traceability_preserves_only_controlled_component_selectors(self) -> None:
        traceability = self.build()["catalogs"]["traceability"]
        selectors = {
            identifier
            for row in traceability
            for identifier in row["component_ids"]
            if identifier in exporter.COMPONENT_SELECTORS
        }
        self.assertEqual(selectors, exporter.COMPONENT_SELECTORS)

    def test_planned_atomic_controls_are_exported_with_source_locators(self) -> None:
        class ControlledTraceReader(exporter.WorkingTreeReader):
            def __init__(self, root: Path) -> None:
                super().__init__(root)
                original = exporter.WorkingTreeReader.read_bytes(
                    self, "ignored", exporter.TRACEABILITY_PATH
                ).decode("utf-8")
                rows = list(csv.DictReader(io.StringIO(original, newline="")))
                buffer = io.StringIO(newline="")
                writer = csv.DictWriter(
                    buffer,
                    fieldnames=exporter.TRACEABILITY_FIELDS,
                    lineterminator="\n",
                    quoting=csv.QUOTE_ALL,
                )
                writer.writeheader()
                for index, row in enumerate(rows, start=1):
                    row["control_id"] = f"{row['requirement_id']}-C{index:03d}"
                    row["status"] = "PLANNED"
                    if index == 1:
                        row["test_id"] += "/TST-001"
                    writer.writerow(row)
                self.traceability = buffer.getvalue().encode("utf-8")

            def read_bytes(self, ref: str, path: str) -> bytes:
                if path == exporter.TRACEABILITY_PATH:
                    return self.traceability
                return super().read_bytes(ref, path)

        ref = "a" * 40
        reader = ControlledTraceReader(exporter.ROOT)
        snapshot = exporter.build_snapshot(
            reader,
            spec_ref=ref,
            baseline_ref=ref,
            assurance_policy_ref=ref,
        )
        controls = snapshot["catalogs"]["controls"]
        self.assertEqual(len(controls), 260)
        self.assertEqual(
            {blocker["code"] for blocker in snapshot["blockers"]},
            {"INTEGRATION_BLOCKED", "RISK_BLOCKED"},
        )
        first = next(row for row in controls if row["id"] == "WAL-001-C001")
        self.assertIn("TST-001", first["test_ids"])
        self.assertNotIn("TST-001", first["acceptance_ids"])
        locator = snapshot["sources"][first["id"]]
        self.assertEqual(locator["path"], exporter.TRACEABILITY_PATH)
        self.assertEqual(
            locator["anchor"],
            "row:" + first["row_digests"][0].removeprefix("sha256:"),
        )
        self.assertEqual(locator["content_digest"], exporter.bytes_digest(reader.traceability))
        resolved = exporter.resolved_identifier(snapshot, first["id"], reader)
        self.assertEqual(resolved["records"]["controls"], first)
        self.assertEqual(
            resolved["source"]["fragment"]["row_digest"], first["row_digests"][0]
        )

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

    def test_git_reader_ignores_replace_refs_for_pinned_commit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args: str) -> str:
                result = subprocess.run(
                    ["git", "-C", str(root), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                return result.stdout

            git("init", "--quiet")
            git("config", "user.email", "spec-bridge@example.invalid")
            git("config", "user.name", "Spec Bridge Test")
            source = root / "source.md"
            source.write_text("original\n", encoding="utf-8")
            git("add", "source.md")
            git("commit", "--quiet", "-m", "original")
            original_commit = git("rev-parse", "HEAD").strip()

            source.write_text("replacement\n", encoding="utf-8")
            git("commit", "--quiet", "-am", "replacement")
            replacement_commit = git("rev-parse", "HEAD").strip()
            git("replace", original_commit, replacement_commit)

            self.assertEqual(
                git("show", f"{original_commit}:source.md"),
                "replacement\n",
            )
            reader = exporter.GitReader(root)
            reader.require_commit(original_commit)
            self.assertEqual(
                reader.read_text(original_commit, "source.md"),
                "original\n",
            )

    def test_quality_gate_ids_are_stable_and_explicit(self) -> None:
        gates = self.build()["quality_gates"]
        self.assertEqual(gates["definition_of_ready"]["ids"], [f"DOR-{number:03d}" for number in range(1, 13)])
        self.assertEqual(gates["definition_of_done"]["ids"], [f"DOD-{number:03d}" for number in range(1, 12)])

    def test_resolver_returns_catalog_records_and_verified_source_fragment(self) -> None:
        snapshot = self.build()
        resolved = exporter.resolved_identifier(
            snapshot, "CAP-001", self.working_tree_commit_reader()
        )
        self.assertEqual(set(resolved["records"]), {"capabilities", "release_profiles"})
        self.assertIn("CAP-001", resolved["source"]["fragment"])
        self.assertEqual(
            resolved["source"]["locator"]["content_digest"],
            snapshot["sources"]["CAP-001"]["content_digest"],
        )

        question = exporter.resolved_identifier(
            snapshot, "Q-01", self.working_tree_commit_reader()
        )
        self.assertIn("## Q-01", question["source"]["fragment"])
        self.assertIn("**Статус:**", question["source"]["fragment"])
        self.assertNotIn("## Q-02", question["source"]["fragment"])

    def test_resolver_rejects_source_content_drift(self) -> None:
        snapshot = copy.deepcopy(self.build())
        snapshot["sources"]["CAP-001"]["content_digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "source content digest mismatch"):
            exporter.resolved_identifier(
                snapshot, "CAP-001", self.working_tree_commit_reader()
            )

    def test_baseline_reader_returns_exact_manifested_bytes(self) -> None:
        snapshot = self.build()
        content = exporter.read_baseline_artifact(
            snapshot, "baseline/versions.lock", self.working_tree_commit_reader()
        )
        self.assertEqual(
            exporter.bytes_digest(content),
            next(
                item["digest"]
                for item in snapshot["baseline_artifacts"]
                if item["path"] == "baseline/versions.lock"
            ),
        )

    def test_baseline_reader_rejects_unmanifested_or_noncanonical_path(self) -> None:
        snapshot = self.build()
        reader = self.working_tree_commit_reader()
        with self.assertRaisesRegex(ValueError, "not exported"):
            exporter.read_baseline_artifact(snapshot, "baseline/missing.md", reader)
        for path in (
            "../baseline/versions.lock",
            "./baseline/versions.lock",
            "baseline\\versions.lock",
            "baseline//versions.lock",
            "baseline/versions.lock\nother",
        ):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "unsafe|canonical"):
                exporter.read_baseline_artifact(snapshot, path, reader)

    def test_working_tree_reader_rejects_symlink_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.md"
            target.write_text("content", encoding="utf-8")
            link = root / "source.md"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlink"):
                exporter.WorkingTreeReader(root).read_bytes("ignored", "source.md")

    def test_formal_decision_requires_complete_non_placeholder_metadata(self) -> None:
        values = {
            "Decision ID": "DEC-001",
            "Question ID": "Q-01",
        }
        text = "\n".join(
            f"{label}: {values.get(label, 'controlled value')}"
            for label in exporter.DECISION_FIELDS
        )
        decision = exporter.parse_formal_decision("DEC-001", text)
        self.assertEqual(decision["question_id"], "Q-01")
        with self.assertRaisesRegex(ValueError, "non-placeholder Decision field"):
            exporter.parse_formal_decision(
                "DEC-001", text.replace("Decision: controlled value", "Decision: TBD")
            )


if __name__ == "__main__":
    unittest.main()
