from __future__ import annotations

import unittest

from scripts.platform import synthetic_e2e
from scripts.release import finalization
from scripts.release.canonical import CanonicalError


class SyntheticE2eCommandTests(unittest.TestCase):
    def test_offline_material_executes_and_unresolved_state_remains_enforced(self) -> None:
        rows = synthetic_e2e.evaluate()
        self.assertIn("PHYSICAL_IPA", rows)
        self.assertIn("OSV_ACQUISITION_RUN", rows)
        self.assertIn("ANDROID_DIAGNOSTICS_RUN", rows)
        self.assertIn("IOS_UPGRADE_ROLLBACK_RUN", rows)
        self.assertIn("KEYCLOAK_IMAGE_PULL_RUN", rows)

    def test_no_pass_or_candidate_freeze_claim_can_escape_unresolved_state(self) -> None:
        with self.assertRaisesRegex(CanonicalError, "FINALIZATION_UNRESOLVED_QUALIFICATION"):
            finalization.assert_candidate_freeze()


if __name__ == "__main__":
    unittest.main()
