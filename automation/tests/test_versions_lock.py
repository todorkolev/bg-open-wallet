from __future__ import annotations

import copy
import runpy
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECK_DOCS = runpy.run_path(str(ROOT / "scripts/check-docs"))


class VersionsLockSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        with (ROOT / "baseline/versions.lock").open("rb") as handle:
            self.lock = tomllib.load(handle)

    def validate(self, lock: dict[str, object]) -> list[str]:
        errors: list[str] = []
        CHECK_DOCS["validate_versions_lock_schema"](lock, errors)
        return errors

    def validate_profile(self, lock: dict[str, object]) -> list[str]:
        errors: list[str] = []
        CHECK_DOCS["validate_synthetic_implementation_profile"](lock, errors)
        return errors

    def test_current_lock_has_exact_controlled_schema(self) -> None:
        self.assertEqual(self.validate(copy.deepcopy(self.lock)), [])

    def test_unknown_fields_fail_closed_in_every_repeated_table(self) -> None:
        for table in ("upstream", "standard", "technology_product", "tooling"):
            with self.subTest(table=table):
                mutated = copy.deepcopy(self.lock)
                mutated[table][0]["unreviewed_field"] = "unsafe"
                self.assertTrue(
                    any(
                        "controlled schema" in error
                        or "controlled standard schema" in error
                        for error in self.validate(mutated)
                    )
                )

    def test_unknown_top_level_and_mapping_fields_fail_closed(self) -> None:
        mutated = copy.deepcopy(self.lock)
        mutated["unreviewed_table"] = {}
        mutated["workspace"]["unreviewed_field"] = "unsafe"
        errors = "\n".join(self.validate(mutated))
        self.assertIn("top-level fields differ", errors)
        self.assertIn("workspace fields differ", errors)

    def test_candidate_commit_metadata_cannot_be_partial(self) -> None:
        mutated = copy.deepcopy(self.lock)
        upstream = next(
            row
            for row in mutated["upstream"]
            if "candidate_release_commit" in row
        )
        del upstream["candidate_verification"]
        errors = "\n".join(self.validate(mutated))
        self.assertIn("candidate commit metadata is incomplete", errors)

    def test_c2sp_wire_pins_cannot_be_removed_or_changed(self) -> None:
        c2sp_ids = {
            "c2sp-signed-note",
            "c2sp-tlog-checkpoint",
            "c2sp-tlog-cosignature",
        }
        for standard_id in sorted(c2sp_ids):
            with self.subTest(standard_id=standard_id, mutation="checksum"):
                mutated = copy.deepcopy(self.lock)
                row = next(
                    item
                    for item in mutated["standard"]
                    if item["id"] == standard_id
                )
                row["artifact_checksum"] = "sha256:" + "0" * 64
                errors = "\n".join(self.validate_profile(mutated))
                self.assertIn(f"{standard_id}.artifact_checksum", errors)

            with self.subTest(standard_id=standard_id, mutation="removed"):
                mutated = copy.deepcopy(self.lock)
                mutated["standard"] = [
                    item
                    for item in mutated["standard"]
                    if item["id"] != standard_id
                ]
                errors = "\n".join(self.validate_profile(mutated))
                self.assertIn("active wire-standard pin set is incomplete", errors)

    def test_abca_draft_07_pin_cannot_be_removed_or_changed(self) -> None:
        standard_id = "oauth-attestation-based-client-auth-07"

        mutated = copy.deepcopy(self.lock)
        row = next(
            item for item in mutated["standard"] if item["id"] == standard_id
        )
        row["artifact_checksum"] = "sha256:" + "0" * 64
        errors = "\n".join(self.validate_profile(mutated))
        self.assertIn(f"{standard_id}.artifact_checksum", errors)

        mutated = copy.deepcopy(self.lock)
        mutated["standard"] = [
            item for item in mutated["standard"] if item["id"] != standard_id
        ]
        errors = "\n".join(self.validate_profile(mutated))
        self.assertIn("active wire-standard pin set is incomplete", errors)


if __name__ == "__main__":
    unittest.main()
