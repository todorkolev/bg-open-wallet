from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/build/provision_web_dependencies.py"
MANIFEST_PATH = ROOT / "scripts/build/web-dependencies.manifest.json"
PACKAGE_LOCK_PATH = ROOT / "package-lock.json"
SPEC = importlib.util.spec_from_file_location("provision_web_dependencies", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
provision_web_dependencies = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = provision_web_dependencies
SPEC.loader.exec_module(provision_web_dependencies)


class WebDependencyProvisioningTest(unittest.TestCase):
    def test_repository_manifest_pins_exact_npm_and_browser_closure(self) -> None:
        manifest = provision_web_dependencies.load_manifest(MANIFEST_PATH, PACKAGE_LOCK_PATH)
        self.assertEqual(24, len(manifest.artifacts))
        self.assertEqual(
            [("axe-core", "4.10.3")],
            [(package.name, package.version) for package in manifest.npm_packages],
        )
        self.assertEqual("chrome-headless-shell:linux64@152.0.7977.54", manifest.browser.coordinate)
        self.assertEqual("152.0.7977.54", manifest.browser.version)
        self.assertEqual(
            "11cedb5568cd374a76eb738e40bd434cd0c9956820fb406b8bd9edca53428d3e",
            manifest.browser.archive.sha256,
        )
        self.assertEqual(22, len(manifest.browser.runtime_packages))

    def test_sealed_entrypoint_verifies_before_install_extract_or_launch(self) -> None:
        entrypoint = (ROOT / "scripts/build/container-entrypoint.sh").read_text(encoding="utf-8")
        verification = 'python3 -B "$work_root/scripts/build/provision_web_dependencies.py" verify'
        verification_lines = [
            line.strip()
            for line in entrypoint.splitlines()
            if line.strip().startswith(verification)
        ]
        self.assertEqual([verification + " \\"], verification_lines)
        verification_index = entrypoint.index(verification)
        self.assertLess(verification_index, entrypoint.index("unzip -q"))
        self.assertLess(verification_index, entrypoint.index("dpkg-deb -x"))
        self.assertLess(verification_index, entrypoint.index("run_npm_ci()"))
        self.assertLess(verification_index, entrypoint.index("run_web_dependency_probe()"))
        runner = (ROOT / "scripts/build/run-target.sh").read_text(encoding="utf-8")
        self.assertIn("dst=/dependencies/web,readonly", runner)
        self.assertIn("--network none", runner)

    def test_flipped_npm_byte_is_refused_by_coordinate(self) -> None:
        artifact = provision_web_dependencies.Artifact(
            "npm:axe-core@4.10.3",
            provision_web_dependencies.PurePosixPath("npm/axe-core-4.10.3.tgz"),
            "https://registry.npmjs.org/axe-core/-/axe-core-4.10.3.tgz",
            "0" * 64,
            "sha512-" + "A" * 88,
        )
        with self.assertRaisesRegex(
            provision_web_dependencies.ProvisioningError,
            r"digest mismatch for coordinate npm:axe-core@4\.10\.3",
        ):
            provision_web_dependencies.verified_bytes(artifact, b"one flipped byte")

    def test_unpinned_coordinate_is_refused_by_name(self) -> None:
        manifest = provision_web_dependencies.load_manifest(MANIFEST_PATH, PACKAGE_LOCK_PATH)
        with self.assertRaisesRegex(
            provision_web_dependencies.ProvisioningError,
            r"unpinned coordinate refused: npm:playwright@1\.55\.0",
        ):
            provision_web_dependencies.validate_requested_coordinate(
                "npm:playwright@1.55.0", manifest
            )

    def test_missing_digest_is_refused_by_coordinate(self) -> None:
        manifest_json = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        package_lock = json.loads(PACKAGE_LOCK_PATH.read_text(encoding="utf-8"))
        manifest_json["browser"]["archive"]["sha256"] = "MISSING"
        with mock.patch.object(
            provision_web_dependencies,
            "load_json",
            side_effect=[manifest_json, package_lock],
        ):
            with self.assertRaisesRegex(
                provision_web_dependencies.ProvisioningError,
                r"missing digest for coordinate chrome-headless-shell:linux64@152\.0\.7977\.54",
            ):
                provision_web_dependencies.load_manifest(Path("manifest"), Path("package-lock"))

    def test_unpinned_or_floating_npm_addition_remains_refused(self) -> None:
        manifest_json = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        package_lock = json.loads(PACKAGE_LOCK_PATH.read_text(encoding="utf-8"))
        package_lock["packages"][""]["devDependencies"]["playwright"] = "latest"
        package_lock["packages"]["node_modules/playwright"] = {
            "version": "1.55.0",
            "resolved": "https://registry.npmjs.org/playwright/-/playwright-1.55.0.tgz",
            "integrity": "sha512-" + "A" * 88,
            "dev": True,
        }
        with mock.patch.object(
            provision_web_dependencies,
            "load_json",
            side_effect=[copy.deepcopy(manifest_json), package_lock],
        ):
            with self.assertRaisesRegex(
                provision_web_dependencies.ProvisioningError,
                r"root devDependencies differ from the pinned web manifest",
            ):
                provision_web_dependencies.load_manifest(Path("manifest"), Path("package-lock"))


if __name__ == "__main__":
    unittest.main()
