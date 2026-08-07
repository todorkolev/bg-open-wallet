from __future__ import annotations

import json
import re
import unittest

from scripts.platform.bootstrap import (
    BOOTSTRAP_EVIDENCE_FIELDS,
    BOOTSTRAP_IGNORED_OBSERVATIONS,
    BOOTSTRAP_REMOVED_SUMMARIES,
    State,
    positive_evidence,
)
from scripts.platform.common import ROOT, load_profile
from scripts.platform.obligations import (
    BOOTSTRAP_CONDITIONS,
    BOOTSTRAP_ROWS,
    TLS_CONDITIONS,
    TLS_ROWS,
)
from scripts.platform.tls_matrix import (
    IMPLEMENTED_ROWS,
    TLS_IGNORED_OBSERVATIONS,
    TLS_REMOVED_SUMMARIES,
    evidence_fields,
)


class EvidenceRepresentationContractTest(unittest.TestCase):
    @staticmethod
    def _pinned_counts() -> tuple[dict[str, int], dict[str, int]]:
        task = next((ROOT / "backlog/tasks").glob("bgow-001.05 - *.md"))
        plan = task.read_text(encoding="utf-8")
        section = plan.split("## Pinned obligation counts", 1)[1].split(
            "## Coverage audit", 1
        )[0]

        def table(heading: str, following: str) -> dict[str, int]:
            body = section.split(heading, 1)[1].split(following, 1)[0]
            return {
                row: int(count)
                for row, count in re.findall(r"(?:^-\s*|\|\s*)([0-9]+[A-Z]?)\s*=\s*([0-9]+)", body, re.MULTILINE)
            }

        return (
            table("**TLS proof matrix", "**Bootstrap transition table"),
            table("**Bootstrap transition table", "Total pinned:"),
        )

    def test_declared_condition_counts_equal_manager_pinned_plan_counts(self) -> None:
        """The implementation row source and the ledger must remain bijective."""

        pinned_tls, pinned_bootstrap = self._pinned_counts()
        self.assertEqual(set(TLS_ROWS), set(pinned_tls))
        self.assertEqual(set(BOOTSTRAP_ROWS), set(pinned_bootstrap))
        self.assertEqual(
            {row: len(TLS_CONDITIONS[row]) for row in TLS_ROWS}, pinned_tls
        )
        self.assertEqual(
            {row: len(BOOTSTRAP_CONDITIONS[row]) for row in BOOTSTRAP_ROWS},
            pinned_bootstrap,
        )
        self.assertEqual(sum(pinned_tls.values()), 356)
        self.assertEqual(sum(pinned_bootstrap.values()), 150)
        self.assertEqual(sum(pinned_tls.values()) + sum(pinned_bootstrap.values()), 506)

    def test_condition_names_are_row_local_decisions_and_unique(self) -> None:
        for contract, rows in (
            ("TLS", TLS_CONDITIONS),
            ("BOOTSTRAP", BOOTSTRAP_CONDITIONS),
        ):
            for row, names in rows.items():
                with self.subTest(contract=contract, row=row):
                    self.assertEqual(len(names), len(set(names)))
                    self.assertTrue(all(re.fullmatch(r"[a-z][a-z0-9_]*", name) for name in names))

        self.assertEqual(TLS_CONDITIONS["44"], ())
        self.assertEqual(TLS_CONDITIONS["45"], ())
        self.assertEqual(TLS_CONDITIONS["68"], ())
        self.assertEqual(BOOTSTRAP_CONDITIONS["21"], ())

    def test_every_accepted_field_has_only_one_observation_representation(self) -> None:
        """Enumerate every row field and keep concrete-plus-summary pairs impossible."""

        profile = load_profile()
        tls_fields = evidence_fields(profile)
        fixture = json.loads(
            (
                ROOT
                / "infra/platform/local/fixtures/tls-positive-observations.json"
            ).read_text(encoding="utf-8")
        )["rows"]

        self.assertEqual(set(tls_fields), set(IMPLEMENTED_ROWS))
        self.assertEqual(set(fixture), set(IMPLEMENTED_ROWS))
        for row, fields in tls_fields.items():
            with self.subTest(contract="TLS", row=row):
                ignored = TLS_IGNORED_OBSERVATIONS.get(row, frozenset())
                self.assertEqual(set(fixture[row]), set(fields - ignored))
                self.assertFalse(set(fixture[row]) & ignored)
                self.assertFalse(
                    fields & TLS_REMOVED_SUMMARIES.get(row, frozenset())
                )

        expected_bootstrap_rows = {
            "1", "2", "3", "4", "5", "5A", "6", "7", "8", "9A", "9B",
            "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21",
        }
        self.assertEqual(set(BOOTSTRAP_EVIDENCE_FIELDS), expected_bootstrap_rows)
        for row, fields in BOOTSTRAP_EVIDENCE_FIELDS.items():
            with self.subTest(contract="BOOTSTRAP", row=row):
                ignored = BOOTSTRAP_IGNORED_OBSERVATIONS.get(row, frozenset())
                self.assertFalse(fields & ignored)
                self.assertFalse(
                    fields & BOOTSTRAP_REMOVED_SUMMARIES.get(row, frozenset())
                )
                if row in {
                    "1", "2", "3", "4", "5", "6", "7", "8", "9A",
                    "10", "11", "12", "13", "14", "15", "16", "17", "18",
                }:
                    self.assertEqual(
                        set(positive_evidence(row, State())), set(fields)
                    )

        accepted_bootstrap_fields = {
            row: fields | BOOTSTRAP_IGNORED_OBSERVATIONS.get(row, frozenset())
            for row, fields in BOOTSTRAP_EVIDENCE_FIELDS.items()
        }
        enumerated = {
            (contract, row, field)
            for contract, rows in (
                ("BOOTSTRAP", accepted_bootstrap_fields),
                ("TLS", tls_fields),
            )
            for row, fields in rows.items()
            for field in fields
        }
        expected_count = sum(map(len, accepted_bootstrap_fields.values())) + sum(
            map(len, tls_fields.values())
        )
        self.assertEqual(len(enumerated), expected_count)


if __name__ == "__main__":
    unittest.main()
