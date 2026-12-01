from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/build/android_toolchain.py"
SPEC = importlib.util.spec_from_file_location("android_toolchain", MODULE)
assert SPEC is not None and SPEC.loader is not None
android_toolchain = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = android_toolchain
SPEC.loader.exec_module(android_toolchain)


class AndroidToolchainTest(unittest.TestCase):
    def setUp(self) -> None:
        self.lock = android_toolchain.load_lock()

    def test_complete_contract_is_accepted(self) -> None:
        android_toolchain.verify_contract(self.lock)

    def test_missing_sdk_package_is_refused(self) -> None:
        changed = copy.deepcopy(self.lock)
        changed["android_foundation"]["sdk_packages"].pop()
        with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "exact six ordered"):
            android_toolchain.verify_contract(changed)

    def test_incomplete_sdk_archive_tree_binding_is_refused(self) -> None:
        changed = copy.deepcopy(self.lock)
        del changed["android_foundation"]["sdk_packages"][0]["tree_sha256"]
        with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "incomplete SDK archive/tree"):
            android_toolchain.verify_contract(changed)

    def contract_adoption(self) -> tuple[dict[str, object], list[str]]:
        adoption = copy.deepcopy(self.lock["android_foundation"]["adoption"])
        components = sorted(row["coordinate"] for row in adoption["coordinates"])
        poms = android_toolchain.adoption_poms(adoption)
        adoption["license_pom_count"] = len(poms)
        adoption["license_closure_sha256"] = hashlib.sha256(android_toolchain.canonical(poms)).hexdigest()
        return adoption, components

    def test_every_adoption_binding_omission_is_refused_causally(self) -> None:
        mutations = (
            ("coordinate", lambda value: value["coordinates"].pop(), "exact four Multipaz"),
            ("licence-expression", lambda value: value["coordinates"][0].__setitem__("license_expression", "MIT"), "licence binding drift"),
            ("licence-material", lambda value: value["coordinates"][0].__setitem__("license_material_sha256", "0" * 64), "licence binding drift"),
            ("sbom", lambda value: value["coordinates"][0].__setitem__("sbom_ref", "pkg:maven/wrong@0"), "SBOM binding drift"),
            ("closure", lambda value: value["coordinates"][0].__setitem__("artifacts", []), "closure binding absent"),
            ("source-owner", lambda value: value["coordinates"][0].__setitem__("source_ids", []), "source ownership drift"),
            ("source", lambda value: value["sources"].pop(), "exact Longfellow and Multipaz"),
            ("native", lambda value: value["native_payloads"].pop(), "exact arm64-v8a and x86_64"),
            ("circuit", lambda value: value["circuits"].pop(), "exact four circuit-v7"),
            ("circuit-manifest", lambda value: value.__setitem__("circuit_manifest_sha256", "0" * 64), "independently derived circuit-v7 manifest digest drift"),
        )
        for label, mutate, reason in mutations:
            with self.subTest(label=label):
                adoption, components = self.contract_adoption()
                mutate(adoption)
                with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, reason):
                    android_toolchain.verify_adoption_contract(adoption, components, [])

    def test_missing_licence_or_sbom_closure_is_refused(self) -> None:
        adoption, components = self.contract_adoption()
        android_toolchain.verify_adoption_contract(adoption, components, [])
        adoption["license_closure_sha256"] = "0" * 64
        with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "licence POM closure drift"):
            android_toolchain.verify_adoption_contract(adoption, components, [])

    def test_missing_per_tool_licence_is_refused(self) -> None:
        changed = copy.deepcopy(self.lock)
        del changed["toolchains"][0]["licence"]
        with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "every toolchain"):
            android_toolchain.verify_contract(changed)

    def sdk_fixture(self, directory: str) -> tuple[dict[str, object], Path, Path, Path, Path, Path, Path]:
        root = Path(directory)
        sdk, jdk, maven, adoption_root = (root / name for name in ("sdk", "jdk", "maven", "adoption"))
        lock = copy.deepcopy(self.lock)
        android = lock["android_foundation"]
        sdk_mutation = root / "sdk-mutation"
        for package in android["sdk_packages"]:
            package_root = sdk / android_toolchain.SDK_PATHS[package["package_id"]]
            package_root.mkdir(parents=True)
            (package_root / "source.properties").write_text(f"Pkg.Revision = {package['revision']}\n", encoding="utf-8")
            (package_root / "package.xml").write_text("<repository/>\n", encoding="utf-8")
            payload = package_root / "payload.bin"
            payload.write_bytes(package["package_id"].encode())
            if package["package_id"].startswith("system-images;"):
                sdk_mutation = payload
        (sdk / "licenses").mkdir()
        (sdk / "licenses/android-sdk-license").write_text("accepted\n", encoding="utf-8")
        adb = sdk / "platform-tools/adb"
        apksigner = sdk / "build-tools/37.0.0/apksigner"
        adb.write_bytes(b"adb")
        apksigner.write_bytes(b"apksigner")
        android["executables"] = {"adb_sha256": android_toolchain.sha256(adb), "apksigner_sha256": android_toolchain.sha256(apksigner)}
        for package in android["sdk_packages"]:
            package_root = sdk / android_toolchain.SDK_PATHS[package["package_id"]]
            package["tree_entries"], package["tree_sha256"] = android_toolchain.tree_manifest(package_root)
        java = jdk / "bin/java"
        java.parent.mkdir(parents=True)
        java.write_bytes(b"java")
        java.chmod(0o755)
        jdk_mutation = jdk / "lib/modules"
        jdk_mutation.parent.mkdir()
        jdk_mutation.write_bytes(b"modules")
        android["jdk"]["tree_entries"], android["jdk"]["tree_sha256"] = android_toolchain.tree_manifest(jdk)
        return lock, sdk, jdk, maven, adoption_root, sdk_mutation, jdk_mutation

    def verify_sdk_fixture(self, fixture: tuple[dict[str, object], Path, Path, Path, Path, Path, Path]) -> None:
        lock, sdk, jdk, maven, adoption_root, _, _ = fixture
        with (
            mock.patch.object(android_toolchain, "verify_contract"),
            mock.patch.object(android_toolchain, "verify_android_licences"),
            mock.patch.object(android_toolchain, "verify_adoption"),
        ):
            android_toolchain.verify_sdk(lock, sdk, jdk, maven, adoption_root)

    def test_complete_tree_mutation_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.sdk_fixture(directory)
            self.verify_sdk_fixture(fixture)
            fixture[-2].unlink()
            with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "complete installed package tree drift"):
                self.verify_sdk_fixture(fixture)

    def test_complete_jdk_tree_mutation_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.sdk_fixture(directory)
            self.verify_sdk_fixture(fixture)
            fixture[-1].write_bytes(b"truncated")
            with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "complete installed Android JDK tree drift"):
                self.verify_sdk_fixture(fixture)

    def test_keycloak_jdk21_boundary_executes_and_refuses_tree_or_runtime_crossing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = self.sdk_fixture(directory)
            lock, _, jdk, _, _, _, jdk_mutation = fixture
            jdk_settings = mock.Mock(
                returncode=0,
                stdout="",
                stderr="java.specification.version = 21\njava.vendor = Eclipse Adoptium\n",
            )
            with mock.patch.object(android_toolchain.subprocess, "run", return_value=jdk_settings):
                android_toolchain.verify_jdk21(lock, jdk)
                jdk_mutation.write_bytes(b"truncated")
                with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "complete installed JDK 21 tree drift"):
                    android_toolchain.verify_jdk21(lock, jdk)

            lock["android_foundation"]["jdk"]["tree_entries"], lock["android_foundation"]["jdk"]["tree_sha256"] = android_toolchain.tree_manifest(jdk)
            jdk25 = mock.Mock(
                returncode=0,
                stdout="",
                stderr="java.specification.version = 25\njava.vendor = Eclipse Adoptium\n",
            )
            with (
                mock.patch.object(android_toolchain.subprocess, "run", return_value=jdk25),
                self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "KEYCLOAK_JDK_LINE_CROSSED"),
            ):
                android_toolchain.verify_jdk21(lock, jdk)

    def adoption_fixture(self, directory: str) -> tuple[dict[str, object], Path, Path]:
        root = Path(directory) / "adoption"
        maven = Path(directory) / "maven"
        adoption = copy.deepcopy(self.lock["android_foundation"]["adoption"])
        manifest = [{"commit": row["commit"], "id": row["id"], "tree": row["tree"]} for row in adoption["sources"]]
        root.mkdir()
        (root / "source-manifest.json").write_bytes(android_toolchain.canonical(manifest))
        for source in adoption["sources"]:
            licence = root / "licenses" / source["id"] / source["license_path"]
            licence.parent.mkdir(parents=True)
            licence.write_bytes(f"{source['id']} licence".encode())
            source["license_sha256"] = android_toolchain.sha256(licence)
        longfellow_aar = adoption["native_payloads"][0]["aar_repository_path"]
        for coordinate in adoption["coordinates"]:
            pom = root / "poms" / coordinate["pom_url"].rsplit("/", 1)[1]
            pom.parent.mkdir(exist_ok=True)
            pom.write_text("<project><licenses><license><name>Apache-2.0</name><url>https://opensource.org/licenses/Apache-2.0</url></license></licenses></project>", encoding="utf-8")
            coordinate["pom_sha256"] = android_toolchain.sha256(pom)
            for artifact in coordinate["artifacts"]:
                path = maven / artifact["repository_path"]
                path.parent.mkdir(parents=True, exist_ok=True)
                if artifact["repository_path"] == longfellow_aar:
                    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as bundle:
                        for native in adoption["native_payloads"]:
                            member = native["member_path"].encode()
                            bundle.writestr(native["member_path"], member)
                            native["sha256"] = hashlib.sha256(member).hexdigest()
                else:
                    path.write_bytes(artifact["repository_path"].encode())
                artifact["sha256"] = android_toolchain.sha256(path)
        aar_sha = android_toolchain.sha256(maven / longfellow_aar)
        for native in adoption["native_payloads"]:
            native["aar_sha256"] = aar_sha
        rows = []
        for circuit in adoption["circuits"]:
            path = root / "circuits" / circuit["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(circuit["path"].encode())
            circuit["size"] = path.stat().st_size
            circuit["sha256"] = android_toolchain.sha256(path)
            rows.append({"path": circuit["path"], "sha256": circuit["sha256"], "size": circuit["size"]})
        adoption["circuit_manifest_sha256"] = hashlib.sha256(android_toolchain.canonical(rows)).hexdigest()
        return adoption, root, maven

    def test_adoption_material_mutations_are_refused_causally(self) -> None:
        mutations = (
            ("source-manifest", "Multipaz source commit/tree manifest drift", lambda value, root, maven: value["sources"][0].__setitem__("commit", "0" * 40)),
            ("source-licence", "source licence bytes drift", lambda value, root, maven: value["sources"][0].__setitem__("license_sha256", "0" * 64)),
            ("pom-digest", "POM digest drift", lambda value, root, maven: value["coordinates"][0].__setitem__("pom_sha256", "0" * 64)),
            ("artifact", "Maven artifact digest drift", lambda value, root, maven: value["coordinates"][0]["artifacts"][0].__setitem__("sha256", "0" * 64)),
            ("aar", "Longfellow Android AAR digest drift", lambda value, root, maven: value["native_payloads"][0].__setitem__("aar_sha256", "0" * 64)),
            ("native", "native payload digest drift", lambda value, root, maven: value["native_payloads"][0].__setitem__("sha256", "0" * 64)),
            ("circuit", "circuit-v7 payload drift", lambda value, root, maven: value["circuits"][0].__setitem__("sha256", "0" * 64)),
            ("circuit-manifest", "circuit-v7 installed manifest digest drift", lambda value, root, maven: value.__setitem__("circuit_manifest_sha256", "0" * 64)),
        )
        for label, reason, mutate in mutations:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                adoption, root, maven = self.adoption_fixture(directory)
                android_toolchain.verify_adoption(adoption, root, maven)
                mutate(adoption, root, maven)
                with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, reason):
                    android_toolchain.verify_adoption(adoption, root, maven)

    def test_pom_licence_declaration_mutation_is_refused_causally(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            adoption, root, maven = self.adoption_fixture(directory)
            coordinate = adoption["coordinates"][0]
            pom = root / "poms" / coordinate["pom_url"].rsplit("/", 1)[1]
            pom.write_text("<project><licenses><license><name>MIT</name><url>https://opensource.org/licenses/MIT</url></license></licenses></project>", encoding="utf-8")
            coordinate["pom_sha256"] = android_toolchain.sha256(pom)
            with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "POM licence declaration drift"):
                android_toolchain.verify_adoption(adoption, root, maven)

    def test_symlink_target_and_truncation_change_tree_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large").write_bytes(b"a" * 1024)
            (root / "target-a").write_text("a", encoding="utf-8")
            (root / "target-b").write_text("b", encoding="utf-8")
            (root / "link").symlink_to("target-a")
            original = android_toolchain.tree_manifest(root)
            (root / "large").write_bytes(b"a")
            self.assertNotEqual(original, android_toolchain.tree_manifest(root))
            (root / "large").write_bytes(b"a" * 1024)
            (root / "link").unlink()
            (root / "link").symlink_to("target-b")
            self.assertNotEqual(original, android_toolchain.tree_manifest(root))

    def test_sdk_licence_text_requires_exact_reference(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "package.xml"
            package.write_text('<repository><license id="android-sdk-license">text</license><uses-license ref="wrong"/></repository>', encoding="utf-8")
            with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "exact licence text/reference"):
                android_toolchain.package_licence(package, "android-sdk-license")

    def test_missing_kvm_has_typed_refusal_and_no_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(android_toolchain.AndroidToolchainError, "ANDROID_KVM_UNAVAILABLE"):
                android_toolchain.require_kvm(Path(directory) / "absent")
        self.assertEqual("PROHIBITED", self.lock["android_foundation"]["kvm_policy"]["fallback"])

    def test_runner_passes_kvm_only_to_dedicated_lane(self) -> None:
        runner = (ROOT / "scripts/build/run-android-toolchain.sh").read_text(encoding="utf-8")
        probe = (ROOT / "scripts/build/android-probe.sh").read_text(encoding="utf-8")
        ordinary = (ROOT / "scripts/build/run-target.sh").read_text(encoding="utf-8")
        self.assertIn("--device /dev/kvm", runner)
        self.assertNotIn("--device /dev/kvm", ordinary)
        self.assertIn("--network none", runner)
        self.assertIn("--read-only", runner)
        self.assertIn("--cap-drop ALL", runner)
        self.assertIn("--security-opt no-new-privileges", runner)
        self.assertIn("size=10737418240", runner)
        self.assertIn('export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"', probe)
        self.assertIn("-partition-size 2048", probe)
        self.assertIn("timeout 60 adb wait-for-device", probe)
        self.assertIn("tail -200 /work/emulator.log", probe)

    def test_provision_script_rejects_toolchain_root_path_traversal_and_enforces_https(self) -> None:
        script = ROOT / "scripts/build/provision-android-toolchain.sh"
        text = script.read_text(encoding="utf-8")
        curl_lines = [line.strip() for line in text.splitlines() if line.strip().startswith("curl ")]
        self.assertEqual(len(curl_lines), 3)
        for line in curl_lines:
            self.assertIn("--proto '=https' --tlsv1.2", line)

        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory) / "scratch"
            scratch.mkdir()
            outside = Path(directory) / "outside"
            outside.mkdir()
            bad_roots = [
                f"{scratch}/copies/BGOW-001.82/toolchain-x/../../../escaped",
                f"{scratch}/copies/BGOW-001.82/toolchain-x/../../../toolchain-escaped",
                f"{scratch}/copies/BGOW-001.82/toolchain-x/nested",
                f"{scratch}/copies/BGOW-001.82/not-a-toolchain",
            ]
            for bad_root in bad_roots:
                with self.subTest(bad_root=bad_root):
                    env = os.environ.copy()
                    env["BGOW_DEPENDENCY_SCRATCH_ROOT"] = str(scratch)
                    env["BGOW_ANDROID_TOOLCHAIN_ROOT"] = bad_root
                    result = subprocess.run(
                        ["bash", str(script), "--jdk-only"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("unsafe toolchain root", result.stderr)

            # Symlink parent escaping scratch_root is also rejected.
            (scratch / "copies").mkdir()
            (scratch / "copies/BGOW-001.82").symlink_to(outside)
            env = os.environ.copy()
            env["BGOW_DEPENDENCY_SCRATCH_ROOT"] = str(scratch)
            env["BGOW_ANDROID_TOOLCHAIN_ROOT"] = f"{scratch}/copies/BGOW-001.82/toolchain-symlinked"
            result = subprocess.run(
                ["bash", str(script), "--jdk-only"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe toolchain root", result.stderr)


if __name__ == "__main__":
    unittest.main()
