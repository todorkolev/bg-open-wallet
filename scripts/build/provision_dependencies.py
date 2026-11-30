#!/usr/bin/env python3
"""Fetch and verify the repository-pinned Maven dependency closure."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import ssl
import sys
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


MAVEN_CENTRAL_PRIMARY = "https://repo1.maven.org/maven2"
MAVEN_CENTRAL = "https://repo.maven.apache.org/maven2"
MAVEN_CENTRAL_GOOGLE_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"
GOOGLE_MAVEN = "https://dl.google.com/dl/android/maven2"
GRADLE_PLUGIN_PORTAL = "https://plugins.gradle.org/m2"
XML_NAMESPACE = "https://schema.gradle.org/dependency-verification"
COORDINATE = re.compile(
    r"^(?P<group>[A-Za-z0-9_.-]+):(?P<name>[A-Za-z0-9_.-]+):(?P<version>[A-Za-z0-9_.+~-]+)$"
)
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SIBLING_VERSION = re.compile(r"^[0-9][A-Za-z0-9._+-]*$")
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MARKER = ".bgow-dependency-manifest.sha256"


class ProvisioningError(Exception):
    """A fail-closed dependency provisioning error."""


@dataclass(frozen=True, order=True)
class Artifact:
    group: str
    name: str
    version: str
    filename: str
    sha256: str

    @property
    def coordinate(self) -> str:
        return f"{self.group}:{self.name}:{self.version}"

    @property
    def relative_path(self) -> PurePosixPath:
        # Gradle verification metadata records a variant's logical artifact
        # name. Android/Compose modules commonly use short names such as
        # ``animation.aar`` even though Maven serves the byte-identical file as
        # ``animation-android-1.12.1.aar``. Preserve already-qualified names
        # (including Kotlin's gradle813 variants) and project only short names
        # to the canonical Maven repository filename.
        prefix = f"{self.name}-{self.version}"
        filename = self.filename
        directory = self.version
        if not filename.startswith(prefix):
            suffix = PurePosixPath(filename).suffix
            if suffix not in {".aar", ".jar", ".module", ".pom"}:
                fail(f"unsupported short artefact name for coordinate {self.coordinate}: {filename}")
            # A module may publish a sibling version's file as this component's
            # artefact through a relative URL: Guava's ``33.5.0-android`` module
            # serves ``guava-33.5.0-jre.jar`` from the sibling version
            # directory. Such a name is already qualified, so keep it and take
            # its repository directory from the version the name carries
            # instead of projecting it onto this component's own version.
            sibling = filename.removeprefix(f"{self.name}-").removesuffix(suffix)
            if filename.startswith(f"{self.name}-") and SIBLING_VERSION.match(sibling):
                directory = sibling
            else:
                filename = f"{prefix}{suffix}"
        return PurePosixPath(*self.group.split("."), self.name, directory, filename)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise ProvisioningError(f"redirect refused while fetching {request.full_url}: HTTP {code}")


def fail(message: str) -> None:
    raise ProvisioningError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_catalog(path: Path) -> dict[str, str]:
    try:
        catalog = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read pinned version catalog {path}: {error}")
    versions = catalog.get("versions")
    libraries = catalog.get("libraries")
    if not isinstance(versions, dict) or not isinstance(libraries, dict):
        fail(f"pinned version catalog has no [versions]/[libraries]: {path}")
    coordinates: dict[str, str] = {}
    for alias, entry in libraries.items():
        if not isinstance(alias, str) or not isinstance(entry, dict):
            fail(f"invalid pinned library alias: {alias!r}")
        module = entry.get("module")
        version = entry.get("version")
        if not isinstance(module, str) or module.count(":") != 1:
            fail(f"pinned library alias {alias} has an invalid module")
        if isinstance(version, dict):
            reference = version.get("ref")
            if not isinstance(reference, str) or not isinstance(versions.get(reference), str):
                fail(f"pinned library alias {alias} has an invalid version.ref")
            resolved_version = versions[reference]
        elif isinstance(version, str):
            resolved_version = version
        else:
            fail(f"pinned library alias {alias} has no exact version")
        coordinate = f"{module}:{resolved_version}"
        if COORDINATE.fullmatch(coordinate) is None:
            fail(f"pinned library alias {alias} has an unsafe coordinate: {coordinate}")
        if coordinate in coordinates.values():
            fail(f"duplicate pinned coordinate: {coordinate}")
        coordinates[alias] = coordinate
    return coordinates


def load_metadata(path: Path) -> list[Artifact]:
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        fail(f"cannot read Gradle verification metadata {path}: {error}")
    if root.tag != f"{{{XML_NAMESPACE}}}verification-metadata":
        fail(f"unexpected Gradle verification metadata namespace: {path}")
    components = root.find(f"{{{XML_NAMESPACE}}}components")
    if components is None:
        fail("Gradle verification metadata has no components")
    result: list[Artifact] = []
    seen_components: set[str] = set()
    seen_paths: set[PurePosixPath] = set()
    for component in components.findall(f"{{{XML_NAMESPACE}}}component"):
        group = component.get("group", "")
        name = component.get("name", "")
        version = component.get("version", "")
        coordinate = f"{group}:{name}:{version}"
        if COORDINATE.fullmatch(coordinate) is None:
            fail(f"unsafe coordinate in Gradle verification metadata: {coordinate}")
        if coordinate in seen_components:
            fail(f"duplicate coordinate in Gradle verification metadata: {coordinate}")
        seen_components.add(coordinate)
        artifact_elements = component.findall(f"{{{XML_NAMESPACE}}}artifact")
        if not artifact_elements:
            fail(f"missing digest for coordinate {coordinate}: no artefacts")
        for artifact_element in artifact_elements:
            filename = artifact_element.get("name", "")
            if not filename or filename != PurePosixPath(filename).name:
                fail(f"unsafe artefact name for coordinate {coordinate}: {filename!r}")
            hashes = artifact_element.findall(f"{{{XML_NAMESPACE}}}sha256")
            if len(hashes) != 1:
                fail(f"missing digest for coordinate {coordinate}: {filename}")
            expected = hashes[0].get("value", "")
            if SHA256.fullmatch(expected) is None:
                fail(f"missing digest for coordinate {coordinate}: {filename}")
            artifact = Artifact(group, name, version, filename, expected)
            if artifact.relative_path in seen_paths:
                fail(f"duplicate artefact path for coordinate {coordinate}: {filename}")
            seen_paths.add(artifact.relative_path)
            result.append(artifact)
    if not result:
        fail("Gradle verification metadata pins no artefacts")
    return sorted(result)


def validate_requested_coordinate(requested: str | None, catalog: dict[str, str]) -> None:
    if requested is None:
        return
    if COORDINATE.fullmatch(requested) is None or requested not in catalog.values():
        fail(f"unpinned coordinate refused: {requested}")


def manifest_digest(catalog_path: Path, metadata_path: Path) -> str:
    digest = hashlib.sha256()
    for path in (catalog_path, metadata_path):
        data = path.read_bytes()
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


def _retry_delay(attempt: int, error: Exception | None = None) -> float:
    if isinstance(error, urllib.error.HTTPError) and error.headers is not None:
        retry_after = error.headers.get("Retry-After")
        if retry_after is not None and retry_after.strip().isdigit():
            return min(max(float(int(retry_after.strip())), 1.0), 30.0)
    return float(min(2 ** (attempt - 1), 16))


def download(artifact: Artifact) -> bytes:
    google_first = (
        artifact.group in {"com.android", "com.google.android", "com.google.testing.platform"}
        or artifact.group.startswith(("androidx.", "com.android."))
    )
    if artifact.name.endswith(".gradle.plugin"):
        repositories = (
            (GOOGLE_MAVEN, GRADLE_PLUGIN_PORTAL, MAVEN_CENTRAL_PRIMARY, MAVEN_CENTRAL, MAVEN_CENTRAL_GOOGLE_MIRROR)
            if google_first
            else (GRADLE_PLUGIN_PORTAL, MAVEN_CENTRAL_PRIMARY, MAVEN_CENTRAL, MAVEN_CENTRAL_GOOGLE_MIRROR, GOOGLE_MAVEN)
        )
    else:
        repositories = (
            (GOOGLE_MAVEN, MAVEN_CENTRAL_PRIMARY, MAVEN_CENTRAL, MAVEN_CENTRAL_GOOGLE_MIRROR)
            if google_first
            else (MAVEN_CENTRAL_PRIMARY, MAVEN_CENTRAL, MAVEN_CENTRAL_GOOGLE_MIRROR, GOOGLE_MAVEN)
        )
    opener = urllib.request.build_opener(
        NoRedirectHandler(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    not_found: list[str] = []
    last_error: str | None = None
    max_attempts = 5
    for repository in repositories:
        url = f"{repository}/{artifact.relative_path.as_posix()}"
        for attempt in range(1, max_attempts + 1):
            request = urllib.request.Request(url, headers={"User-Agent": "bgow-verified-provisioner/1"})
            try:
                with opener.open(request, timeout=60) as response:
                    if response.status != 200 or response.geturl() != url:
                        fail(f"fetch refused for coordinate {artifact.coordinate}: HTTP {response.status}")
                    declared_length = response.headers.get("Content-Length")
                    if declared_length is not None and int(declared_length) > MAX_ARTIFACT_BYTES:
                        fail(f"oversize artefact refused for coordinate {artifact.coordinate}: {artifact.filename}")
                    data = response.read(MAX_ARTIFACT_BYTES + 1)
            except urllib.error.HTTPError as error:
                if error.code == 404:
                    not_found.append(url)
                    break
                last_error = f"fetch failed for coordinate {artifact.coordinate}: {artifact.filename}: {error}"
                if error.code in {408, 429, 500, 502, 503, 504} and attempt < max_attempts:
                    time.sleep(_retry_delay(attempt, error))
                    continue
                break
            except ProvisioningError as error:
                if "redirect refused" in str(error):
                    last_error = str(error)
                    if attempt < max_attempts:
                        time.sleep(_retry_delay(attempt))
                        continue
                    break
                raise
            except (OSError, ValueError, urllib.error.URLError) as error:
                last_error = f"fetch failed for coordinate {artifact.coordinate}: {artifact.filename}: {error}"
                if attempt < max_attempts:
                    time.sleep(_retry_delay(attempt))
                    continue
                break
            if len(data) > MAX_ARTIFACT_BYTES:
                fail(f"oversize artefact refused for coordinate {artifact.coordinate}: {artifact.filename}")
            return data
    if last_error is not None:
        fail(last_error)
    fail(f"fetch failed for coordinate {artifact.coordinate}: {artifact.filename}: absent from pinned repositories {not_found}")


def verified_bytes(artifact: Artifact, data: bytes) -> bytes:
    actual = sha256_bytes(data)
    if actual != artifact.sha256:
        fail(
            f"digest mismatch for coordinate {artifact.coordinate}: {artifact.filename}: "
            f"expected {artifact.sha256}, got {actual}"
        )
    return data


def safe_destination(repository: Path, relative: PurePosixPath) -> Path:
    destination = repository.joinpath(*relative.parts)
    resolved_repository = repository.resolve(strict=True)
    resolved_parent = destination.parent.resolve(strict=False)
    if os.path.commonpath((resolved_repository, resolved_parent)) != str(resolved_repository):
        fail(f"artefact path escapes repository: {relative}")
    return destination


def fetch_all(repository: Path, artifacts: list[Artifact], digest: str) -> None:
    if repository.exists():
        if repository.is_symlink() or not repository.is_dir() or any(repository.iterdir()):
            fail(f"provisioning destination must be an empty regular directory: {repository}")
    else:
        repository.mkdir(parents=True, mode=0o700)
    for artifact in artifacts:
        data = verified_bytes(artifact, download(artifact))
        destination = safe_destination(repository, artifact.relative_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            fail(f"duplicate write refused for coordinate {artifact.coordinate}: {artifact.filename}")
        destination.write_bytes(data)
        destination.chmod(0o444)
        print(f"verified {artifact.coordinate} {artifact.filename} sha256={artifact.sha256}")
    marker = repository / MARKER
    marker.write_text(f"{digest}\n", encoding="ascii")
    marker.chmod(0o444)


def verify_all(repository: Path, artifacts: list[Artifact], digest: str) -> None:
    if repository.is_symlink() or not repository.is_dir():
        fail(f"provisioned Maven repository is missing: {repository}")
    expected_paths = {artifact.relative_path.as_posix() for artifact in artifacts} | {MARKER}
    actual_paths: set[str] = set()
    for path in repository.rglob("*"):
        if path.is_symlink():
            fail(f"indirect path refused in provisioned Maven repository: {path.relative_to(repository)}")
        if path.is_file():
            actual_paths.add(path.relative_to(repository).as_posix())
        elif not path.is_dir():
            fail(f"non-regular path refused in provisioned Maven repository: {path.relative_to(repository)}")
    extras = sorted(actual_paths - expected_paths)
    if extras:
        fail(f"unpinned artefact refused in provisioned Maven repository: {extras[0]}")
    marker = repository / MARKER
    if not marker.is_file() or marker.read_text(encoding="ascii") != f"{digest}\n":
        fail("provisioned Maven repository manifest binding is missing or mismatched")
    for artifact in artifacts:
        path = repository.joinpath(*artifact.relative_path.parts)
        if not path.is_file() or path.is_symlink():
            fail(f"missing artefact for coordinate {artifact.coordinate}: {artifact.filename}")
        actual = sha256_file(path)
        if actual != artifact.sha256:
            fail(
                f"digest mismatch for coordinate {artifact.coordinate}: {artifact.filename}: "
                f"expected {artifact.sha256}, got {actual}"
            )
        print(f"verified {artifact.coordinate} {artifact.filename} sha256={actual}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("fetch", "verify", "manifest-digest"))
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--coordinate")
    parser.add_argument("--repository", type=Path)
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    try:
        catalog = load_catalog(arguments.catalog)
        artifacts = load_metadata(arguments.metadata)
        validate_requested_coordinate(arguments.coordinate, catalog)
        pinned_components = {artifact.coordinate for artifact in artifacts}
        for coordinate in catalog.values():
            if coordinate not in pinned_components:
                fail(f"missing digest for coordinate {coordinate}: no component metadata")
        digest = manifest_digest(arguments.catalog, arguments.metadata)
        if arguments.mode == "manifest-digest":
            if arguments.repository is not None:
                fail("--repository is not valid with manifest-digest")
            print(digest)
            return 0
        if arguments.repository is None:
            fail(f"--repository is required with {arguments.mode}")
        if arguments.mode == "fetch":
            fetch_all(arguments.repository, artifacts, digest)
        else:
            verify_all(arguments.repository, artifacts, digest)
        print(f"dependency_manifest_sha256={digest} artefacts={len(artifacts)}")
        return 0
    except (ProvisioningError, OSError, UnicodeError) as error:
        print(f"dependency provisioning error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
