from __future__ import annotations

import unittest

from condition_catalog import DEFERRALS, DEFERRALS_BY_BLOCK, TASK_ID
from condition_harness import deferral_errors, owner_checks, run_deferral_proofs


class ConditionLedgerTest(unittest.TestCase):
    def test_exact_pinned_counts_and_all_conditions_are_deferred(self) -> None:
        self.assertEqual(tuple(map(len, DEFERRALS_BY_BLOCK)), (24, 40, 9, 38))
        self.assertEqual(len(DEFERRALS), 111)

    def test_all_111_deferrals_name_existing_open_nonself_owners(self) -> None:
        self.assertEqual(deferral_errors(), ())

    def test_each_deferral_has_disable_restore_proof_for_all_three_owner_attacks(self) -> None:
        outcomes = run_deferral_proofs()
        self.assertEqual(len(outcomes), 333)
        self.assertEqual([row for row in outcomes if row.result != "PROVED"], [])

    def _assert_only_first_row_rejected(self, owner: str) -> None:
        failing = list(DEFERRALS)
        failing[0] = (failing[0][0], owner)
        self.assertEqual(deferral_errors(tuple(failing)), (failing[0][0],))

    def test_nonexistent_owner_attack(self) -> None:
        self.assertEqual(owner_checks("BGOW-999.999"), (False, False, True))
        self._assert_only_first_row_rejected("BGOW-999.999")

    def test_done_owner_attack(self) -> None:
        self.assertEqual(owner_checks("BGOW-001.01"), (True, False, True))
        self._assert_only_first_row_rejected("BGOW-001.01")

    def test_self_owner_attack(self) -> None:
        self.assertEqual(owner_checks(TASK_ID), (True, True, False))
        self._assert_only_first_row_rejected(TASK_ID)


if __name__ == "__main__":
    unittest.main()
