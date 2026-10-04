#!/usr/bin/env python3
"""Cheap guards of the gate and registry harness: the one parent pin and the accepted superseded registry naming (AC 9).

Run from this directory: python3 -m unittest test_registry_pins. Nothing here builds an image or touches Docker.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

import registry_smoke as rs

HERE = Path(__file__).resolve().parent
CANDIDATE = "c" * 40
A2 = "739746a421e2a9a345201df0530162dae196cf2c"
SHA = re.compile(r"\b[0-9a-f]{40}\b")


class ParentGuard(unittest.TestCase):
    def test_accepts_exact_pinned_parent_to_c(self):
        rs.require_exact_parent(CANDIDATE, CANDIDATE, rs.BASE)

    def test_refuses_wrong_parent(self):
        for parent in (A2, rs.SUPERSEDED["base"], CANDIDATE, ""):
            with self.assertRaisesRegex(ValueError, "not exact pinned parent -> C"):
                rs.require_exact_parent(CANDIDATE, CANDIDATE, parent)

    def test_refuses_head_that_is_not_the_candidate(self):
        with self.assertRaisesRegex(ValueError, "not exact pinned parent -> C"):
            rs.require_exact_parent(CANDIDATE, "d" * 40, rs.BASE)

    def test_refuses_candidate_equal_to_the_base_or_malformed(self):
        for candidate in (rs.BASE, "abc", CANDIDATE.upper(), ""):
            with self.assertRaisesRegex(ValueError, "directly after the pinned parent"):
                rs.require_exact_parent(candidate, candidate, rs.BASE)

    def test_the_four_consumers_share_the_one_pin(self):
        self.assertEqual(rs.BASE, "66abb914b1432669d32400699ae82cdaaa10aa7a")
        for name in ("smoke.sh", "prepare_registry_manifest.py", "emit_registry.py"):
            text = (HERE / name).read_text()
            self.assertEqual(SHA.findall(text), [], f"{name} carries a commit literal of its own")
            self.assertIn("registry_smoke", text)
        self.assertIn("registry_smoke.BASE", (HERE / "smoke.sh").read_text())
        for name in ("prepare_registry_manifest.py", "emit_registry.py"):
            self.assertIn("require_exact_parent", (HERE / name).read_text())
        prepare, emit = ((HERE / name).read_text() for name in ("prepare_registry_manifest.py", "emit_registry.py"))
        self.assertIn("verified_superseded(args.supersedes)", prepare)
        self.assertIn('"supersedes": superseded', prepare)
        self.assertIn("require_superseded(manifest)", emit)
        self.assertIn("require_superseded(metadata)", (HERE / "registry_smoke.py").read_text())
        self.assertEqual(set(SHA.findall((HERE / "registry_smoke.py").read_text())),
                         {rs.BASE, rs.SUPERSEDED["candidate"], rs.SUPERSEDED["base"]})


class Fixture(unittest.TestCase):
    """A synthetic accepted-registry directory whose pins are patched to its own digests."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        manifest = {"candidate": "e" * 40, "base": "f" * 40, "image_set_sha256": "a" * 64, "config_sha256": "b" * 64,
                    "images": {"broker": {"manifest_digest": "sha256:" + "d" * 64}}}
        result = {"candidate": "e" * 40, "image_set_sha256": "a" * 64, "config_sha256": "b" * 64}
        (self.dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        (self.dir / "registry-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        self.pins = {**rs.SUPERSEDED, "candidate": "e" * 40, "base": "f" * 40, "image_set_sha256": "a" * 64,
                     "config_sha256": "b" * 64, "broker_image_manifest_digest": "sha256:" + "d" * 64,
                     "manifest_sha256": hashlib.sha256(json.dumps(manifest, sort_keys=True,
                                                                  separators=(",", ":")).encode()).hexdigest(),
                     "manifest_file_sha256": self.sha("manifest.json"),
                     "registry_result_sha256": self.sha("registry-result.json")}

    def sha(self, name):
        return hashlib.sha256((self.dir / name).read_bytes()).hexdigest()

    def verified(self, **override):
        with mock.patch.dict(rs.SUPERSEDED, {**self.pins, **override}):
            return rs.verified_superseded(self.dir)

    def test_accepts_the_accepted_registry(self):
        self.assertEqual(self.verified(), self.pins)

    def test_refuses_each_wrong_superseded_reference(self):
        for field, pattern in (("manifest_file_sha256", "manifest_file_sha256"), ("manifest_sha256", "manifest_sha256"),
                               ("registry_result_sha256", "registry_result_sha256"),
                               ("candidate", "accepted candidate on its base"), ("base", "accepted candidate on its base"),
                               ("image_set_sha256", "image or config set"), ("config_sha256", "image or config set"),
                               ("broker_image_manifest_digest", "image or config set")):
            with self.subTest(field), self.assertRaisesRegex(ValueError, pattern):
                self.verified(**{field: "0" * 64 if "sha256" in field else "1" * 40})

    def test_refuses_a_rewritten_receipt_with_the_same_content(self):
        (self.dir / "manifest.json").write_text((self.dir / "manifest.json").read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "manifest_file_sha256"):
            self.verified()

    def test_refuses_a_symlinked_or_relative_or_missing_receipt(self):
        (self.dir / "real.json").write_text("{}")
        (self.dir / "registry-result.json").unlink()
        os.symlink(self.dir / "real.json", self.dir / "registry-result.json")
        with self.assertRaisesRegex(ValueError, "regular manifest and registry files"):
            self.verified()
        with self.assertRaisesRegex(ValueError, "regular manifest and registry files"), \
                mock.patch.dict(rs.SUPERSEDED, self.pins):
            rs.verified_superseded(Path("relative/dir"))

    @unittest.skipUnless(os.environ.get("BGOW_SUPERSEDED_REGISTRY"), "needs the accepted superseded registry receipts")
    def test_accepts_the_real_accepted_superseded_receipts(self):
        self.assertEqual(rs.verified_superseded(Path(os.environ["BGOW_SUPERSEDED_REGISTRY"])), rs.SUPERSEDED)


class ManifestNaming(unittest.TestCase):
    def manifest(self, **override):
        return {"task": rs.PRODUCER_TASK, "base": rs.BASE, "supersedes": dict(rs.SUPERSEDED),
                "supersedes_locator": "/evidence/accepted-superseded", **override}

    def test_accepts_the_named_superseded_registry(self):
        rs.require_superseded(self.manifest())

    def test_refuses_each_missing_or_wrong_naming(self):
        wrong = {**rs.SUPERSEDED, "manifest_sha256": "0" * 64}
        for case, manifest in (("absent", {k: v for k, v in self.manifest().items() if k != "supersedes"}),
                               ("wrong digest", self.manifest(supersedes=wrong)),
                               ("no locator", {k: v for k, v in self.manifest().items() if k != "supersedes_locator"}),
                               ("relative locator", self.manifest(supersedes_locator="evidence/x")),
                               ("other task", self.manifest(task=rs.SUPERSEDED["task"])),
                               ("A2 parent", self.manifest(base=A2))):
            with self.subTest(case), self.assertRaises(ValueError):
                rs.require_superseded(manifest)


if __name__ == "__main__":
    unittest.main()
