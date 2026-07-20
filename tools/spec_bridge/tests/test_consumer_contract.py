from __future__ import annotations

import sys
import unittest

from tools.spec_bridge import export_spec_snapshot as exporter


sys.path.insert(0, str(exporter.ROOT / "automation/validators"))
import validate_automation as consumer  # noqa: E402


class ConsumerContractTests(unittest.TestCase):
    def test_exported_snapshot_is_accepted_by_automation(self) -> None:
        ref = "a" * 40
        snapshot = exporter.build_snapshot(
            exporter.WorkingTreeReader(exporter.ROOT),
            spec_ref=ref,
            baseline_ref=ref,
            assurance_policy_ref=ref,
        )
        path = (
            exporter.ROOT
            / "backlog/snapshots"
            / f"{snapshot['snapshot_digest'].removeprefix('sha256:')}.json"
        )
        errors: list[str] = []
        self.assertIsNotNone(consumer.validate_spec_snapshot(path, snapshot, errors))
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
