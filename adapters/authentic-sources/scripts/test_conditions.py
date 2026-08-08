from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
import unittest

from contract_oracle import Decision
from condition_catalog import (
    ADAPTER_ROOT,
    DECLARED_COUNTS,
    OBSERVED_SOURCES,
    catalogue,
    task_metadata,
)
from condition_harness import (
    build_observed_cases,
    canon_anchor_errors,
    deferral_errors,
    evaluate_observation,
    run_deferral_proofs,
    run_observed_proofs,
)


class ConditionLedgerTest(unittest.TestCase):
    def test_exact_pinned_counts_and_two_valued_classification(self) -> None:
        document = catalogue()
        rows = document["conditions"]
        self.assertEqual(document["pinned_counts"], DECLARED_COUNTS)
        self.assertEqual(len(rows), sum(DECLARED_COUNTS.values()))
        self.assertEqual(Counter(row["block"] for row in rows), DECLARED_COUNTS)
        self.assertTrue(all(row["status"] in {"OBSERVED", "DEFERRED"} for row in rows))
        for block, pinned_total in DECLARED_COUNTS.items():
            statuses = Counter(row["status"] for row in rows if row["block"] == block)
            self.assertEqual(statuses["OBSERVED"] + statuses["DEFERRED"], pinned_total)

    def test_generated_catalogue_is_byte_identical(self) -> None:
        expected = json.dumps(catalogue(), ensure_ascii=False, indent=2, sort_keys=True).encode() + b"\n"
        self.assertEqual((ADAPTER_ROOT / "condition-catalog.json").read_bytes(), expected)

    def test_every_condition_has_exact_anchor_predicate_and_isolated_case(self) -> None:
        rows = catalogue()["conditions"]
        required = {"identifier", "block", "title", "canon", "status", "predicate", "isolated_failing_case"}
        self.assertTrue(all(required <= set(row) for row in rows))
        self.assertEqual(canon_anchor_errors(), ())
        self.assertTrue(all(row["canon"]["phrase"] for row in rows))
        self.assertTrue(all(row["predicate"] for row in rows))
        self.assertFalse(any("refusal_reason" in row for row in rows))

    def test_observed_sources_use_only_plan_admissible_path_authorities(self) -> None:
        admissible = {
            "packages/contracts/authentic-source/v1/contract.schema.json",
            "RFC 8785 JCS canonicalisation",
            "RFC 8785 section 3.2.4 UTF-8 generation",
        }
        self.assertTrue(all(source["schema"] in admissible for source in OBSERVED_SOURCES.values()))
        self.assertFalse(any("condition-catalog" in source["artefact"] for source in OBSERVED_SOURCES.values()))
        self.assertFalse(any("authority" in source for source in OBSERVED_SOURCES.values()))

    def test_all_deferrals_name_existing_open_nonself_owners(self) -> None:
        rows = [row for row in catalogue()["conditions"] if row["status"] == "DEFERRED"]
        self.assertEqual(deferral_errors(), ())
        self.assertFalse(any(row["owner"] == "BGOW-001.12" for row in rows))

    def test_each_observed_condition_has_disable_restore_proof(self) -> None:
        outcomes = run_observed_proofs()
        self.assertEqual([row for row in outcomes if row.result != "PROVED"], [])

    def test_each_deferred_condition_has_disable_restore_proof(self) -> None:
        outcomes = run_deferral_proofs()
        self.assertEqual([row for row in outcomes if row.result != "PROVED"], [])

    def test_neutralised_one_predicate_is_reported_unproven(self) -> None:
        target = build_observed_cases()[0].identifier

        def neutralised(identifier: str, artefact: object) -> Decision:
            return Decision(True) if identifier == target else evaluate_observation(identifier, artefact)

        outcomes = run_observed_proofs(neutralised)
        self.assertEqual(next(row.result for row in outcomes if row.identifier == target), "UNPROVEN_CASE_ADMITTED")
        self.assertEqual([row for row in outcomes if row.identifier != target and row.result != "PROVED"], [])

    def test_refusal_text_cannot_replace_actual_refusal(self) -> None:
        outcomes = run_observed_proofs(lambda _identifier, _artefact: Decision(True, "REJECTED"))
        self.assertTrue(outcomes)
        self.assertTrue(all(row.result == "UNPROVEN_CASE_ADMITTED" for row in outcomes))

    def test_missing_emitted_artefact_cannot_pass_an_observation(self) -> None:
        observed = [row["identifier"] for row in catalogue()["conditions"] if row["status"] == "OBSERVED"]
        self.assertTrue(observed)
        self.assertTrue(all(not evaluate_observation(identifier, {}).accepted for identifier in observed))

    def _assert_owner_rejected_for_only_t01(self, owner: str) -> None:
        document = catalogue()
        target = next(row for row in document["conditions"] if row["identifier"] == "T-01")
        failing = deepcopy(document)
        next(row for row in failing["conditions"] if row["identifier"] == target["identifier"])["owner"] = owner
        self.assertEqual(deferral_errors(failing), (target["identifier"],))

    def test_nonexistent_deferral_owner_fails_exactly_one_row(self) -> None:
        self.assertIsNone(task_metadata("BGOW-999.999"))
        self._assert_owner_rejected_for_only_t01("BGOW-999.999")

    def test_done_deferral_owner_fails_exactly_one_row(self) -> None:
        metadata = task_metadata("BGOW-001.01")
        self.assertIsNotNone(metadata)
        assert metadata is not None
        self.assertEqual(metadata.status, "Done")
        self._assert_owner_rejected_for_only_t01("BGOW-001.01")

    def test_self_deferral_owner_fails_exactly_one_row(self) -> None:
        self._assert_owner_rejected_for_only_t01("BGOW-001.12")


if __name__ == "__main__":
    unittest.main()
