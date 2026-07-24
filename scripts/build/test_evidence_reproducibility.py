#!/usr/bin/env python3

from __future__ import annotations

import unittest

import generate_evidence


class EvidenceReproducibilityTest(unittest.TestCase):
    def test_same_inputs_produce_byte_identical_evidence(self) -> None:
        first = generate_evidence.artifacts("sha256:" + "1" * 64, "sha256:" + "2" * 64)
        second = generate_evidence.artifacts("sha256:" + "1" * 64, "sha256:" + "2" * 64)
        self.assertEqual(first, second)
        self.assertEqual(set(first), {"input-manifest.json", "licence-report.json", "provenance.intoto.json", "sbom.cdx.json"})


if __name__ == "__main__":
    unittest.main()
