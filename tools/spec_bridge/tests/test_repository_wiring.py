from __future__ import annotations

import unittest

from tools.spec_bridge import verify_repository as verifier


class RepositoryBoundaryPatternTests(unittest.TestCase):
    def test_direct_executable_source_literals_are_detected(self) -> None:
        examples = (
            'ROOT / "docs/requirements/wallet.md"',
            'ROOT.joinpath("baseline", "versions.lock")',
            'subprocess.run(["git", "grep", "GOV-001", "docs/"])',
        )
        for example in examples:
            with self.subTest(example=example):
                self.assertTrue(verifier.contains_direct_system_source_reference(example))

    def test_snapshot_driven_resolution_is_not_detected_as_direct_coupling(self) -> None:
        example = 'locator = snapshot["sources"][identifier]'
        self.assertFalse(verifier.contains_direct_system_source_reference(example))
        self.assertIsNone(verifier.INSTRUCTION_SYSTEM_SOURCE_RE.search(example))


if __name__ == "__main__":
    unittest.main()
