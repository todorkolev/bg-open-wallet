from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import os
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/build/provision_go_dependencies.py"
SHELL_PATH = ROOT / "scripts/build/provision-go-dependencies.sh"
SPEC = importlib.util.spec_from_file_location("provision_go_dependencies", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
provision_go_dependencies = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = provision_go_dependencies
SPEC.loader.exec_module(provision_go_dependencies)

INFO = b'{"Version":"v1.0.0","Time":"2020-01-01T00:00:00Z"}\n'
# module -> version -> (has a committed archive row, where the checksum lives)
COORDINATES = {
    "example.com/a": ("v1.0.0", True, "go.sum"),
    "example.com/Dee": ("v2.0.0", False, "go.sum"),
    "example.com/c": ("v0.3.0", True, "go.work.sum"),
}

# Each obligation of the task's test criterion -> the test that discharges it.
OBLIGATIONS = {
    "a full store passes": "test_full_store_passes",
    "a store without .info passes": "test_store_without_info_passes",
    "a go.work.sum archive row passes": "test_go_work_sum_archive_row_passes",
    "a flipped .mod byte is refused": "test_flipped_mod_byte_is_refused",
    "an altered .zip member is refused": "test_altered_zip_member_is_refused",
    "a missing .zip is refused": "test_missing_zip_is_refused",
    "a missing .mod with its .info present is refused": "test_missing_mod_with_info_present_is_refused",
    "an .info of an unadmitted coordinate is refused": "test_info_of_unadmitted_coordinate_is_refused",
    "an .info of an unrecorded version is refused": "test_info_of_unrecorded_version_of_admitted_module_is_refused",
    "an extra unadmitted .mod is refused": "test_extra_unadmitted_mod_is_refused",
    "an extra unadmitted .zip is refused": "test_extra_unadmitted_zip_is_refused",
    "a symlinked .info is refused": "test_symlinked_info_is_refused",
    "a non-regular .info is refused": "test_non_regular_info_is_refused",
    "a zip entry outside module@version/ is refused": "test_zip_entry_outside_module_version_is_refused",
    "a conflicting duplicate digest is refused": "test_conflicting_duplicate_digest_is_refused",
    "go.work.sum coordinates precede go list -m all": "test_go_work_sum_coordinates_are_derived_before_workspace_listing",
    "no argument-less or all go mod download": "test_fetch_never_downloads_all_or_without_a_coordinate",
    "verification precedes docker volume create": "test_fetch_reads_only_staged_descriptors_and_verifies_before_volume_creation",
}


def module_zip(module: str, version: str, prefix: str | None = None, source: str = "package lib") -> bytes:
    """Return module archive bytes; ``prefix`` overrides the required entry prefix."""

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        base = prefix if prefix is not None else f"{module}@{version}/"
        archive.writestr(f"{base}go.mod", f"module {module}\n")
        archive.writestr(f"{base}lib.go", f"{source} // {module}\n")
    return buffer.getvalue()


def zip_digest(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return provision_go_dependencies.hash1([(name, archive.read(name)) for name in archive.namelist()])


class Fixture:
    """A synthetic workspace and the module store its checksum files admit."""

    def __init__(self, directory: Path) -> None:
        self.workspace = directory / "workspace"
        self.repository = directory / "repository"
        (self.workspace / "mod-a").mkdir(parents=True)
        self.repository.mkdir()
        (self.workspace / "go.work").write_text("go 1.26.0\n\nuse (\n\t./mod-a\n)\n", encoding="utf-8")
        (self.workspace / "mod-a/go.mod").write_text("module example.com/a\n", encoding="utf-8")
        rows: dict[str, list[str]] = {"go.sum": [], "go.work.sum": []}
        for module, (version, archive, source) in COORDINATES.items():
            go_mod = f"module {module}\n".encode()
            prefix = f"{provision_go_dependencies.escaped(module)}/@v/{version}"
            self.write(f"{prefix}.info", INFO)
            self.write(f"{prefix}.mod", go_mod)
            mod_digest = provision_go_dependencies.hash1([("go.mod", go_mod)])
            rows[source].append(f"{module} {version}/go.mod {mod_digest}")
            if archive:
                data = module_zip(module, version)
                self.write(f"{prefix}.zip", data)
                rows[source].append(f"{module} {version} {zip_digest(data)}")
        (self.workspace / "mod-a/go.sum").write_text("\n".join(rows["go.sum"]) + "\n", encoding="utf-8")
        (self.workspace / "go.work.sum").write_text("\n".join(rows["go.work.sum"]) + "\n", encoding="utf-8")

    def write(self, relative: str, data: bytes) -> Path:
        path = self.repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def path(self, module: str, suffix: str) -> Path:
        version = COORDINATES[module][0]
        return self.repository / f"{provision_go_dependencies.escaped(module)}/@v/{version}.{suffix}"

    def verify(self) -> str:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            provision_go_dependencies.verify(self.workspace, self.repository)
        return output.getvalue()


class GoDependencyStoreVerificationTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.fixture = Fixture(Path(directory.name))

    def refused(self, pattern: str) -> None:
        with self.assertRaisesRegex(provision_go_dependencies.ProvisioningError, pattern):
            self.fixture.verify()

    def test_full_store_passes(self) -> None:
        # 5 digests: a zip+mod, Dee mod, c zip+mod; 8 objects count each admitted .info.
        self.assertEqual("Go module store OK: 5 recorded digests over 8 objects.\n", self.fixture.verify())

    def test_store_without_info_passes(self) -> None:
        for module in COORDINATES:
            self.fixture.path(module, "info").unlink()
        self.assertEqual("Go module store OK: 5 recorded digests over 8 objects.\n", self.fixture.verify())

    def test_go_work_sum_archive_row_passes(self) -> None:
        self.assertTrue(self.fixture.path("example.com/c", "zip").is_file())
        self.fixture.verify()
        self.fixture.path("example.com/c", "zip").unlink()
        self.refused(r"missing admitted objects: \['example\.com/c/@v/v0\.3\.0\.zip'\]")

    def test_flipped_mod_byte_is_refused(self) -> None:
        path = self.fixture.path("example.com/a", "mod")
        path.write_bytes(path.read_bytes().replace(b"module", b"modulf"))
        self.refused(r"recorded digest mismatch for example\.com/a v1\.0\.0 \(mod\)")

    def test_altered_zip_member_is_refused(self) -> None:
        path = self.fixture.path("example.com/c", "zip")
        path.write_bytes(module_zip("example.com/c", "v0.3.0", source="package lic"))
        self.refused(r"recorded digest mismatch for example\.com/c v0\.3\.0 \(zip\)")

    def test_missing_zip_is_refused(self) -> None:
        self.fixture.path("example.com/a", "zip").unlink()
        self.refused(r"missing admitted objects: \['example\.com/a/@v/v1\.0\.0\.zip'\]")

    def test_missing_mod_with_info_present_is_refused(self) -> None:
        self.fixture.path("example.com/Dee", "mod").unlink()
        self.assertTrue(self.fixture.path("example.com/Dee", "info").is_file())
        self.refused(r"missing admitted objects: \['example\.com/!dee/@v/v2\.0\.0\.mod'\]")

    def test_info_of_unadmitted_coordinate_is_refused(self) -> None:
        self.fixture.write("example.com/other/@v/v9.0.0.info", INFO)
        self.refused(r"unadmitted objects: \['example\.com/other/@v/v9\.0\.0\.info'\]")

    def test_info_of_unrecorded_version_of_admitted_module_is_refused(self) -> None:
        self.fixture.write("example.com/a/@v/v1.0.1.info", INFO)
        self.refused(r"unadmitted objects: \['example\.com/a/@v/v1\.0\.1\.info'\]")

    def test_extra_unadmitted_mod_is_refused(self) -> None:
        self.fixture.write("example.com/other/@v/v9.0.0.mod", b"module example.com/other\n")
        self.refused(r"unadmitted objects: \['example\.com/other/@v/v9\.0\.0\.mod'\]")

    def test_extra_unadmitted_zip_is_refused(self) -> None:
        self.fixture.write("example.com/other/@v/v9.0.0.zip", module_zip("example.com/other", "v9.0.0"))
        self.refused(r"unadmitted objects: \['example\.com/other/@v/v9\.0\.0\.zip'\]")

    def test_symlinked_info_is_refused(self) -> None:
        path = self.fixture.path("example.com/a", "info")
        path.unlink()
        target = self.fixture.path("example.com/c", "info")
        os.symlink(target, path)
        self.refused(r"not a regular file: example\.com/a/@v/v1\.0\.0\.info")

    def test_non_regular_info_is_refused(self) -> None:
        path = self.fixture.path("example.com/a", "info")
        path.unlink()
        os.mkfifo(path)
        self.refused(r"not a regular file: example\.com/a/@v/v1\.0\.0\.info")

    def test_zip_entry_outside_module_version_is_refused(self) -> None:
        # The recorded digest covers the stray entry, so only the prefix rule can refuse it.
        data = module_zip("example.com/a", "v1.0.0", prefix="example.com/evil@v1.0.0/")
        self.fixture.path("example.com/a", "zip").write_bytes(data)
        go_sum = self.fixture.workspace / "mod-a/go.sum"
        rows = [
            f"example.com/a v1.0.0 {zip_digest(data)}" if row.startswith("example.com/a v1.0.0 h1:") else row
            for row in go_sum.read_text(encoding="utf-8").splitlines()
        ]
        go_sum.write_text("\n".join(rows) + "\n", encoding="utf-8")
        self.refused(r"example\.com/a/@v/v1\.0\.0\.zip carries an entry outside example\.com/a@v1\.0\.0/")

    def test_conflicting_duplicate_digest_is_refused(self) -> None:
        go_work_sum = self.fixture.workspace / "go.work.sum"
        go_sum = self.fixture.workspace / "mod-a/go.sum"
        first = go_sum.read_text(encoding="utf-8").splitlines()[0]
        module, version, _ = first.split(" ")
        conflicting = f"{module} {version} h1:{'A' * 43}=\n"
        go_work_sum.write_text(go_work_sum.read_text(encoding="utf-8") + conflicting, encoding="utf-8")
        self.refused(rf"conflicting recorded digest for {re.escape(module)} {re.escape(version.removesuffix('/go.mod'))}")


class GoDependencyShellTest(unittest.TestCase):
    def setUp(self) -> None:
        self.shell = SHELL_PATH.read_text(encoding="utf-8")

    def test_go_work_sum_coordinates_are_derived_before_workspace_listing(self) -> None:
        derive = self.shell.index("mapfile -t workspace_coordinates < <(awk")
        self.assertIn("go.work.sum", self.shell[derive : self.shell.index("\n", derive)])
        self.assertLess(derive, self.shell.index("go list -m all"))
        self.assertLess(derive, self.shell.index('go mod download -- "${workspace_coordinates[@]}"'))

    def test_fetch_never_downloads_all_or_without_a_coordinate(self) -> None:
        downloads = [
            line.strip()
            for line in self.shell.splitlines()
            if "go mod download" in line and not line.strip().startswith("#")
        ]
        self.assertEqual(2, len(downloads))
        for line in downloads:
            self.assertRegex(line, r'go mod download -- "\$\{[a-z_]+\[@\]\}"\)?$')
        self.assertNotRegex(self.shell, r"(?m)go mod download[ \t]*(all\b|;|\||\)|$)")

    def test_fetch_reads_only_staged_descriptors_and_verifies_before_volume_creation(self) -> None:
        stage = self.shell.index('cp "$repository_root/go.work.sum" "$staging_dir/source/"')
        fetch = self.shell.index('go mod download -- "${workspace_coordinates[@]}"')
        verify = self.shell.index('python3 -B "$script_dir/provision_go_dependencies.py" verify')
        create = self.shell.index("docker volume create")
        reverify = self.shell.rindex("\nverify_volume\n")
        self.assertLess(stage, fetch)
        self.assertLess(fetch, verify)
        self.assertLess(verify, create)
        self.assertLess(create, reverify)
        fetch_container = self.shell[self.shell.index("docker run", stage) : fetch]
        self.assertNotIn("$repository_root", fetch_container)


class ObligationCoverageTest(unittest.TestCase):
    def test_every_obligation_names_a_test_that_still_asserts_its_failure(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        tests = {
            function.name: (node.name, function)
            for node in tree.body
            if isinstance(node, ast.ClassDef)
            for function in node.body
            if isinstance(function, ast.FunctionDef)
        }
        for obligation, name in OBLIGATIONS.items():
            with self.subTest(obligation):
                self.assertIn(name, tests)
                class_name, function = tests[name]
                calls = {
                    node.func.attr
                    for node in ast.walk(function)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                }
                if class_name == "GoDependencyShellTest":
                    self.assertTrue(any(call.startswith("assert") for call in calls))
                else:
                    self.assertIn("refused" if name.endswith("_is_refused") else "verify", calls)


if __name__ == "__main__":
    unittest.main()
