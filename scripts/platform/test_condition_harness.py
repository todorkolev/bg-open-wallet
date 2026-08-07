from __future__ import annotations

import unittest
from unittest.mock import patch

import scripts.platform.condition_harness as harness
from scripts.platform.condition_harness import (
    build_cases,
    case_passes,
    run_exhaustive_proof,
    unread_accepted_fields_audit,
)


CASES = build_cases()


class TLSConditionCaseTest(unittest.TestCase):
    def test_tls_condition_cases(self) -> None:
        for case in (item for item in CASES if item.table == "TLS"):
            with self.subTest(condition=case.identifier):
                passed, detail = case_passes(case)
                self.assertTrue(passed, detail)


class BootstrapConditionCaseTest(unittest.TestCase):
    def test_bootstrap_condition_cases(self) -> None:
        for case in (item for item in CASES if item.table == "BOOTSTRAP"):
            with self.subTest(condition=case.identifier):
                passed, detail = case_passes(case)
                self.assertTrue(passed, detail)


class ExhaustiveConditionMutationProofTest(unittest.TestCase):
    def test_condition_cases_use_the_public_entry_points(self) -> None:
        tls_cases = tuple(case for case in CASES if case.table == "TLS")
        with patch.object(
            harness, "validate_rule", wraps=harness.validate_rule
        ) as public_tls:
            for case in tls_cases:
                self.assertTrue(case_passes(case)[0])
            self.assertEqual(public_tls.call_count, 2 * len(tls_cases))

        bootstrap_cases = tuple(case for case in CASES if case.table == "BOOTSTRAP")
        with patch.object(
            harness, "transition", wraps=harness.transition
        ) as public_bootstrap:
            for case in bootstrap_cases:
                self.assertTrue(case_passes(case)[0])
            self.assertEqual(public_bootstrap.call_count, 2 * len(bootstrap_cases))

    def test_accepted_field_reader_audit_finds_no_unread_fields(self) -> None:
        self.assertEqual(unread_accepted_fields_audit(CASES), {})

    def test_all_506_conditions_have_unique_controlled_mutation_proof(self) -> None:
        self.assertEqual(len(CASES), 506)
        outcomes = run_exhaustive_proof(CASES)
        failures = [item for item in outcomes if item.outcome != "PROVED"]
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
