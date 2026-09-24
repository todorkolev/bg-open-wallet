"""Small offline admission checks; the KVM smoke is a separate live drive."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "integration/mobile/android-qualification/emulator_input.py"
admit = runpy.run_path(str(MODULE))["admit"]
from scripts.platform.android_emulator_lane import ready


class EmulatorInputTest(unittest.TestCase):
    def test_emulator_admitted_and_physical_row_refused(self):
        lock_path = ROOT / "scripts/build/toolchains.lock.json"
        lock = json.loads(lock_path.read_text())
        ids = {
            "build-tools;37.0.0", "platform-tools", "emulator",
            "platforms;android-37.0",
            "system-images;android-37.0;google_apis;x86_64",
        }
        packages = [
            {
                "package_id": row["package_id"], "revision": row["revision"],
                "archive_sha256": row["archive_sha256"], "tree_sha256": row["tree_sha256"],
            }
            for row in lock["android_foundation"]["sdk_packages"]
            if row["package_id"] in ids
        ]
        identity = {
            "serial": "emulator-5554", "api": "37", "abi": "x86_64",
            "boot_completed": "1", "adb_state": "device", "qemu": "1",
        }
        value = {
            "schema_version": 1, "input_class": "HARDWARE_ACCELERATED_KVM_EMULATOR",
            "assurance_claim": "NONE", "production_use": "PROHIBITED",
            "toolchain_lock_sha256": hashlib.sha256(lock_path.read_bytes()).hexdigest(),
            "packages": packages, "kvm": "KVM (version 12) is installed and usable.",
            "run_id": "bgow83test", "root_der_sha256": "a" * 64,
            "probe_apk_sha256": "b" * 64, "dns_server": "127.0.0.1",
            "dns_host": "wallet.bg-open-wallet.test", "dns_address": "192.0.2.44",
            "instances": [identity], "ble": "NOT_RUN_ONE_INSTANCE",
            "resolver": "VERIFIED_IN_EMULATOR", "trust": "OS_CA_FOUND",
            "teardown": "VERIFIED_REMOVED",
        }
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            receipt = scratch / "receipt.json"
            receipt.write_text(json.dumps(value))
            self.assertEqual(admit(receipt, ROOT)["assurance_claim"], "NONE")
            command = ROOT / "integration/mobile/android-qualification/qualification-harness-v1"
            physical = scratch / "physical.tsv"
            denied = subprocess.run(
                [str(command), "physical-row", str(receipt), str(physical), str(ROOT)],
                check=False, capture_output=True, text=True,
            )
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn("PHYSICAL_HARDWARE_ROW_FROM_EMULATOR_REFUSED", denied.stderr)
            self.assertFalse(physical.exists())
            value["assurance_claim"] = "STRONGBOX"
            receipt.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "EMULATOR_CLASS_OR_CLAIM"):
                admit(receipt, ROOT)
            value["assurance_claim"] = "NONE"
            value["instances"][0]["boot_completed"] = "0"
            receipt.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "EMULATOR_NOT_READY"):
                admit(receipt, ROOT)

    def test_exited_emulator_is_never_reported_ready(self):
        class Exited:
            returncode = 1
            def poll(self):
                return 1
        with self.assertRaisesRegex(RuntimeError, "EMULATOR_EXITED_BEFORE_BOOT"):
            ready(Path("/nonexistent/sdk"), "emulator-5554", Exited())


if __name__ == "__main__":
    unittest.main()
