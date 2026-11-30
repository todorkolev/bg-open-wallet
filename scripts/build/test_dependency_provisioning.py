from __future__ import annotations

import importlib.util
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/build/provision_dependencies.py"
SPEC = importlib.util.spec_from_file_location("provision_dependencies", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
provision_dependencies = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = provision_dependencies
SPEC.loader.exec_module(provision_dependencies)


class DependencyProvisioningTest(unittest.TestCase):
    def test_sealed_entrypoint_verifies_mounted_tree_before_gradle_resolution(self) -> None:
        entrypoint = (ROOT / "scripts/build/container-entrypoint.sh").read_text(encoding="utf-8")
        verification = """strict)
      python3 -B "$work_root/scripts/build/provision_dependencies.py" verify \\
        --catalog "$work_root/gradle/libs.versions.toml" \\
        --metadata "$work_root/gradle/verification-metadata.xml" \\
        --repository /dependencies/maven"""
        self.assertEqual(1, entrypoint.count('readonly dependency_verification_mode="strict"'))
        self.assertEqual(1, entrypoint.count(verification))
        self.assertLess(entrypoint.index(verification), entrypoint.index("run_gradle()"))
        self.assertIn('"--dependency-verification=$dependency_verification_mode"', entrypoint)

    def test_canon_pinned_ktor_closure_is_complete(self) -> None:
        catalog = provision_dependencies.load_catalog(ROOT / "gradle/libs.versions.toml")
        artifacts = provision_dependencies.load_metadata(ROOT / "gradle/verification-metadata.xml")
        coordinate = catalog["ktor-server-core"]
        metadata_coordinates = {artifact.coordinate for artifact in artifacts}
        self.assertTrue(set(catalog.values()).issubset(metadata_coordinates))
        self.assertEqual(
            {
                "ktor-server-core-jvm-3.5.1-sources.jar",
                "ktor-server-core-jvm-3.5.1.jar",
                "ktor-server-core-jvm-3.5.1.module",
            },
            {artifact.filename for artifact in artifacts if artifact.coordinate == coordinate},
        )

    def test_flipped_byte_is_refused_by_coordinate(self) -> None:
        artifact = provision_dependencies.Artifact(
            "io.ktor", "ktor-server-core-jvm", "3.5.1", "ktor-server-core-jvm-3.5.1.jar", "0" * 64
        )
        with self.assertRaisesRegex(
            provision_dependencies.ProvisioningError,
            r"digest mismatch for coordinate io\.ktor:ktor-server-core-jvm:3\.5\.1",
        ):
            provision_dependencies.verified_bytes(artifact, b"one flipped byte")

    def test_android_variant_name_projects_to_canonical_maven_filename(self) -> None:
        artifact = provision_dependencies.Artifact(
            "androidx.compose.animation", "animation-android", "1.12.1", "animation.aar", "0" * 64
        )
        self.assertEqual(
            "androidx/compose/animation/animation-android/1.12.1/animation-android-1.12.1.aar",
            artifact.relative_path.as_posix(),
        )

    def test_sibling_version_artefact_keeps_its_published_repository_directory(self) -> None:
        # Guava's ``33.5.0-android`` module publishes the ``-jre`` jar through a
        # relative URL into the sibling version directory. Projecting that name
        # onto this component's own version fetches a different file, and the
        # recorded digest then refuses the bytes the build actually needs.
        artifact = provision_dependencies.Artifact(
            "com.google.guava", "guava", "33.5.0-android", "guava-33.5.0-jre.jar", "0" * 64
        )
        self.assertEqual(
            "com/google/guava/guava/33.5.0-jre/guava-33.5.0-jre.jar",
            artifact.relative_path.as_posix(),
        )
        own = provision_dependencies.Artifact(
            "com.google.guava", "guava", "33.5.0-android", "guava-33.5.0-android.module", "0" * 64
        )
        self.assertEqual(
            "com/google/guava/guava/33.5.0-android/guava-33.5.0-android.module",
            own.relative_path.as_posix(),
        )

    def test_unpinned_coordinate_is_refused_by_name(self) -> None:
        with self.assertRaisesRegex(
            provision_dependencies.ProvisioningError,
            r"unpinned coordinate refused: io\.ktor:ktor-server-netty-jvm:3\.5\.1",
        ):
            provision_dependencies.validate_requested_coordinate(
                "io.ktor:ktor-server-netty-jvm:3.5.1",
                {"ktor-server-core": "io.ktor:ktor-server-core-jvm:3.5.1"},
            )

    def test_missing_digest_is_refused_by_coordinate(self) -> None:
        namespace = provision_dependencies.XML_NAMESPACE
        root = ET.Element(f"{{{namespace}}}verification-metadata")
        components = ET.SubElement(root, f"{{{namespace}}}components")
        component = ET.SubElement(
            components,
            f"{{{namespace}}}component",
            {"group": "io.ktor", "name": "ktor-server-core-jvm", "version": "3.5.1"},
        )
        ET.SubElement(component, f"{{{namespace}}}artifact", {"name": "ktor-server-core-jvm-3.5.1.jar"})
        with mock.patch.object(ET, "parse", return_value=ET.ElementTree(root)):
            with self.assertRaisesRegex(
                provision_dependencies.ProvisioningError,
                r"missing digest for coordinate io\.ktor:ktor-server-core-jvm:3\.5\.1",
            ):
                provision_dependencies.load_metadata(Path("unused.xml"))

    def test_redirect_on_maven_central_falls_back_to_google_mirror(self) -> None:
        artifact = provision_dependencies.Artifact(
            "org.jetbrains.kotlin",
            "kotlin-compiler-embeddable",
            "2.2.10",
            "kotlin-compiler-embeddable-2.2.10.jar",
            "0" * 64,
        )
        seen_urls: list[str] = []

        class FakeResponse:
            status = 200
            headers: dict[str, str] = {}

            def __init__(self, url: str) -> None:
                self._url = url

            def geturl(self) -> str:
                return self._url

            def read(self, _limit: int) -> bytes:
                return b"jar-bytes"

            def __enter__(self) -> FakeResponse:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        class FakeOpener:
            def open(self, request: object, timeout: int = 60) -> FakeResponse:
                url = request.full_url  # type: ignore[attr-defined]
                seen_urls.append(url)
                if url.startswith(provision_dependencies.MAVEN_CENTRAL_GOOGLE_MIRROR):
                    return FakeResponse(url)
                raise provision_dependencies.ProvisioningError(f"redirect refused while fetching {url}: HTTP 301")

        with mock.patch.object(provision_dependencies.urllib.request, "build_opener", return_value=FakeOpener()):
            with mock.patch.object(provision_dependencies.time, "sleep"):
                data = provision_dependencies.download(artifact)
        self.assertEqual(b"jar-bytes", data)
        self.assertTrue(
            seen_urls[-1].startswith(provision_dependencies.MAVEN_CENTRAL_GOOGLE_MIRROR),
            seen_urls,
        )


if __name__ == "__main__":
    unittest.main()
