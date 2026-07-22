from __future__ import annotations

import copy
import csv
import re
import runpy
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECK_DOCS = runpy.run_path(str(ROOT / "scripts/check-docs"))


class ConjunctiveRequirementControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.requirements_text = "\n".join(
            (ROOT / path).read_text(encoding="utf-8")
            for path in (
                "docs/requirements/wallet.md",
                "docs/requirements/services.md",
                "docs/requirements/cross-cutting.md",
                "docs/requirements/incidents.md",
            )
        )
        with (ROOT / "docs/evidence/traceability.csv").open(
            encoding="utf-8", newline=""
        ) as handle:
            self.rows = list(csv.DictReader(handle))
        component_text = (ROOT / "docs/components/README.md").read_text(
            encoding="utf-8"
        )
        self.component_ids = set(
            CHECK_DOCS["catalog_component_ids"](
                component_text,
                "## Каноничен каталог",
                "## Spec status",
            )
        )
        acceptance_text = (
            ROOT / "docs/requirements/acceptance-criteria.md"
        ).read_text(encoding="utf-8")
        self.acceptance_ids = set(
            CHECK_DOCS["ACCEPTANCE_RE"].findall(acceptance_text)
        )

    def validate(
        self,
        requirements_text: str | None = None,
        rows: list[dict[str, str]] | None = None,
    ) -> list[str]:
        errors: list[str] = []
        CHECK_DOCS["validate_conjunctive_parent_controls"](
            (
                self.requirements_text
                if requirements_text is None
                else requirements_text
            ),
            self.rows if rows is None else rows,
            self.component_ids,
            self.acceptance_ids,
            errors,
        )
        return errors

    def child_row(self, control_id: str) -> dict[str, str]:
        return next(row for row in self.rows if row["control_id"] == control_id)

    def test_current_registry_and_trace_rows_are_exact(self) -> None:
        self.assertEqual(self.validate(), [])
        registry = CHECK_DOCS["CONJUNCTIVE_PARENT_CONTROLS"]
        self.assertEqual(len(registry), 38)
        self.assertEqual(sum(map(len, registry.values())), 146)

    def test_undeclared_parent_and_non_contiguous_children_fail_closed(self) -> None:
        undeclared = self.requirements_text.replace(
            "За нов PID/attestation wallet unit заявя нов key pair",
            "`WAL-002-C01`: За нов PID/attestation wallet unit заявя нов key pair",
            1,
        )
        errors = "\n".join(self.validate(requirements_text=undeclared))
        self.assertIn("conjunctive parent registry differs", errors)
        self.assertIn("WAL-002", errors)

        gap = self.requirements_text.replace("WAL-005-C02", "WAL-005-C04", 1)
        errors = "\n".join(self.validate(requirements_text=gap))
        self.assertIn("WAL-005 must define the exact ordered, contiguous", errors)

    def test_missing_duplicate_and_extra_child_rows_fail_closed(self) -> None:
        missing = [
            row for row in self.rows if row["control_id"] != "WAL-024-C02"
        ]
        errors = "\n".join(self.validate(rows=missing))
        self.assertIn("missing=['WAL-024-C02']", errors)
        self.assertIn("WAL-024-C02 must have exactly one canonical child row", errors)

        duplicate = copy.deepcopy(self.rows)
        duplicate.append(copy.deepcopy(self.child_row("SRV-025-C03")))
        errors = "\n".join(self.validate(rows=duplicate))
        self.assertIn("SRV-025-C03 must have exactly one canonical child row", errors)

        extra = copy.deepcopy(self.rows)
        extra_row = copy.deepcopy(self.child_row("WAL-024-C02"))
        extra_row["requirement_id"] = "WAL-999"
        extra_row["control_id"] = "WAL-999-C01"
        extra_row["source_clause"] = "WAL-999-C01; unexpected"
        extra.append(extra_row)
        errors = "\n".join(self.validate(rows=extra))
        self.assertIn("extra=['WAL-999-C01']", errors)

    def test_child_row_requires_canonical_source_and_accountability(self) -> None:
        mutations = {
            "source_reference": "docs/requirements/services.md",
            "source_clause": "unbound clause",
            "component_id": "APP-AND;APP-IOS",
            "test_id": "PENDING",
            "owner": "PENDING",
        }
        expected_messages = {
            "source_reference": "must map canonical source",
            "source_clause": "source_clause must begin",
            "component_id": "requires exactly one concrete accountable component",
            "test_id": "requires at least one acceptance ID",
            "owner": "requires resolved owner",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                rows = copy.deepcopy(self.rows)
                row = next(
                    item for item in rows if item["control_id"] == "WAL-024-C02"
                )
                row[field] = value
                errors = "\n".join(self.validate(rows=rows))
                self.assertIn(expected_messages[field], errors)

    def test_every_inline_child_occurs_once_in_its_parent_row(self) -> None:
        registry = CHECK_DOCS["CONJUNCTIVE_PARENT_CONTROLS"]
        for parent, expected_controls in registry.items():
            with self.subTest(parent=parent):
                row = next(
                    line
                    for line in self.requirements_text.splitlines()
                    if re.match(
                        rf'^\|\s*<a id="{parent.lower()}"', line
                    )
                )
                self.assertEqual(
                    tuple(CHECK_DOCS["ATOMIC_CONTROL_RE"].findall(row)),
                    expected_controls,
                )


if __name__ == "__main__":
    unittest.main()
