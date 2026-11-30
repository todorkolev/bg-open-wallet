#!/usr/bin/env python3
"""Fetch and verify the repository-pinned npm and headless-browser closure."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit


SHA256 = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+)+(?:[-+~.][A-Za-z0-9.-]+)?$")
COORDINATE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:+~@/-]*$")
NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MARKER = ".bgow-web-dependency-manifest.sha256"
STORE_ROOT = PurePosixPath("/dependencies/web")


class ProvisioningError(Exception):
    """A fail-closed web-dependency provisioning error."""


@dataclass(frozen=True)
class Artifact:
    coordinate: str
    filename: PurePosixPath
    url: str
    sha256: str
    integrity: str | None = None


@dataclass(frozen=True)
class NpmPackage:
    name: str
    version: str
    artifact: Artifact


@dataclass(frozen=True)
class Browser:
    coordinate: str
    name: str
    version: str
    executable: PurePosixPath
    archive: Artifact
    runtime_packages: tuple[Artifact, ...]


@dataclass(frozen=True)
class Manifest:
    npm_packages: tuple[NpmPackage, ...]
    browser: Browser

    @property
    def artifacts(self) -> tuple[Artifact, ...]:
        return tuple(package.artifact for package in self.npm_packages) + (
            self.browser.archive,
            *self.browser.runtime_packages,
        )


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise ProvisioningError(f"redirect refused while fetching {request.full_url}: HTTP {code}")


def fail(message: str) -> None:
    raise ProvisioningError(message)


def strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON member refused: {key}")
        result[key] = value
    return result


def load_json(path: Path, label: str) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"cannot read {label} {path}: {error}")
    if not isinstance(value, dict):
        fail(f"{label} root must be an object: {path}")
    return value


def exact_members(value: dict[str, object], expected: set[str], label: str) -> None:
    if set(value) != expected:
        fail(
            f"{label} members differ: missing={sorted(expected - set(value))}, "
            f"unknown={sorted(set(value) - expected)}"
        )


def required_text(value: object, label: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value:
        fail(f"{label} must be a non-empty string")
    if pattern is not None and pattern.fullmatch(value) is None:
        fail(f"{label} has an unsafe value: {value}")
    return value


def artifact_from_json(value: object, label: str, *, npm: bool = False) -> Artifact:
    if not isinstance(value, dict):
        fail(f"{label} must be an object")
    expected = {"coordinate", "filename", "url", "sha256"}
    if npm:
        expected.add("integrity")
    exact_members(value, expected, label)
    coordinate = required_text(value.get("coordinate"), f"{label} coordinate", COORDINATE)
    filename_text = required_text(value.get("filename"), f"{label} filename")
    filename = PurePosixPath(filename_text)
    if filename.is_absolute() or not filename.parts or any(part in ("", ".", "..") for part in filename.parts):
        fail(f"unsafe artefact path for coordinate {coordinate}: {filename_text}")
    url = required_text(value.get("url"), f"{label} url")
    parsed_url = urlsplit(url)
    if parsed_url.scheme != "https" or not parsed_url.netloc or parsed_url.query or parsed_url.fragment:
        fail(f"unsafe source URL for coordinate {coordinate}: {url}")
    digest = required_text(value.get("sha256"), f"digest for coordinate {coordinate}")
    if SHA256.fullmatch(digest) is None:
        fail(f"missing digest for coordinate {coordinate}: {filename}")
    integrity: str | None = None
    if npm:
        integrity = required_text(value.get("integrity"), f"integrity for coordinate {coordinate}")
        if not integrity.startswith("sha512-"):
            fail(f"missing npm integrity for coordinate {coordinate}: {filename}")
        try:
            decoded = base64.b64decode(integrity.removeprefix("sha512-"), validate=True)
        except ValueError:
            fail(f"invalid npm integrity for coordinate {coordinate}: {filename}")
        if len(decoded) != hashlib.sha512().digest_size:
            fail(f"invalid npm integrity for coordinate {coordinate}: {filename}")
    return Artifact(coordinate, filename, url, digest, integrity)


def load_manifest(path: Path, package_lock_path: Path) -> Manifest:
    root = load_json(path, "web dependency manifest")
    exact_members(root, {"schema_version", "npm_packages", "browser"}, "web dependency manifest")
    if root.get("schema_version") != 1:
        fail("web dependency manifest schema_version must be 1")

    npm_values = root.get("npm_packages")
    if not isinstance(npm_values, list) or not npm_values:
        fail("web dependency manifest must pin at least one npm package")
    npm_packages: list[NpmPackage] = []
    for index, value in enumerate(npm_values):
        label = f"npm_packages[{index}]"
        if not isinstance(value, dict):
            fail(f"{label} must be an object")
        exact_members(
            value,
            {"coordinate", "filename", "integrity", "name", "sha256", "url", "version"},
            label,
        )
        artifact = artifact_from_json(
            {key: value[key] for key in ("coordinate", "filename", "integrity", "sha256", "url")},
            label,
            npm=True,
        )
        name = required_text(value.get("name"), f"{label} name", NPM_NAME)
        version = required_text(value.get("version"), f"{label} version", VERSION)
        if artifact.coordinate != f"npm:{name}@{version}":
            fail(f"npm coordinate does not match name/version: {artifact.coordinate}")
        if artifact.filename != PurePosixPath("npm", f"{name.replace('/', '-')}-{version}.tgz"):
            fail(f"npm artefact path does not match coordinate {artifact.coordinate}: {artifact.filename}")
        npm_packages.append(NpmPackage(name, version, artifact))

    browser_value = root.get("browser")
    if not isinstance(browser_value, dict):
        fail("browser pin must be an object")
    exact_members(
        browser_value,
        {"archive", "coordinate", "executable", "name", "runtime_packages", "version"},
        "browser",
    )
    browser_coordinate = required_text(browser_value.get("coordinate"), "browser coordinate", COORDINATE)
    browser_name = required_text(browser_value.get("name"), "browser name", NPM_NAME)
    browser_version = required_text(browser_value.get("version"), "browser version", VERSION)
    if browser_coordinate != f"{browser_name}:linux64@{browser_version}":
        fail(f"browser coordinate does not match name/version: {browser_coordinate}")
    executable_text = required_text(browser_value.get("executable"), "browser executable")
    executable = PurePosixPath(executable_text)
    if executable.is_absolute() or any(part in ("", ".", "..") for part in executable.parts):
        fail(f"unsafe browser executable path: {executable_text}")
    archive = artifact_from_json(browser_value.get("archive"), "browser archive")
    if archive.coordinate != browser_coordinate or archive.filename.suffix != ".zip":
        fail(f"browser archive does not match coordinate {browser_coordinate}")
    runtime_values = browser_value.get("runtime_packages")
    if not isinstance(runtime_values, list) or not runtime_values:
        fail(f"missing runtime packages for coordinate {browser_coordinate}")
    runtime_packages = tuple(
        artifact_from_json(value, f"browser runtime_packages[{index}]")
        for index, value in enumerate(runtime_values)
    )
    if any(artifact.filename.suffix != ".deb" for artifact in runtime_packages):
        fail(f"browser runtime package is not a .deb for coordinate {browser_coordinate}")
    browser = Browser(
        browser_coordinate,
        browser_name,
        browser_version,
        executable,
        archive,
        runtime_packages,
    )
    manifest = Manifest(tuple(npm_packages), browser)

    coordinates = [artifact.coordinate for artifact in manifest.artifacts]
    filenames = [artifact.filename for artifact in manifest.artifacts]
    if len(coordinates) != len(set(coordinates)):
        fail("web dependency manifest contains a duplicate artefact coordinate")
    if len(filenames) != len(set(filenames)):
        fail("web dependency manifest contains a duplicate artefact path")
    validate_package_lock(package_lock_path, manifest.npm_packages)
    return manifest


def validate_package_lock(path: Path, npm_packages: tuple[NpmPackage, ...]) -> None:
    lock = load_json(path, "npm package lock")
    if lock.get("lockfileVersion") != 3:
        fail("npm package lock must use lockfileVersion 3")
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        fail("npm package lock has no packages closure")
    root = packages.get("")
    if not isinstance(root, dict):
        fail("npm package lock has no root package")
    if "dependencies" in root:
        fail("npm package lock root dependencies are not admitted")
    expected_development = {package.name: package.version for package in npm_packages}
    if root.get("devDependencies") != expected_development:
        fail("npm package lock root devDependencies differ from the pinned web manifest")
    expected_paths = {f"node_modules/{package.name}" for package in npm_packages}
    actual_external_paths = {
        package_path
        for package_path, entry in packages.items()
        if isinstance(package_path, str)
        and package_path.startswith("node_modules/")
        and isinstance(entry, dict)
        and not entry.get("link", False)
    }
    if actual_external_paths != expected_paths:
        fail(
            "npm external closure differs from pinned web manifest: "
            f"missing={sorted(expected_paths - actual_external_paths)}, "
            f"unknown={sorted(actual_external_paths - expected_paths)}"
        )
    for package in npm_packages:
        package_path = f"node_modules/{package.name}"
        entry = packages.get(package_path)
        if not isinstance(entry, dict):
            fail(f"missing lock entry for coordinate {package.artifact.coordinate}")
        resolved = (STORE_ROOT / package.artifact.filename).as_posix()
        if entry.get("version") != package.version:
            fail(f"version mismatch for coordinate {package.artifact.coordinate}")
        if entry.get("resolved") != f"file:{resolved}":
            fail(f"non-local resolution refused for coordinate {package.artifact.coordinate}")
        if entry.get("integrity") != package.artifact.integrity:
            fail(f"integrity mismatch for coordinate {package.artifact.coordinate}")


def validate_requested_coordinate(requested: str | None, manifest: Manifest) -> None:
    if requested is None:
        return
    pinned = {artifact.coordinate for artifact in manifest.artifacts}
    if COORDINATE.fullmatch(requested) is None or requested not in pinned:
        fail(f"unpinned coordinate refused: {requested}")


def manifest_digest(manifest_path: Path, package_lock_path: Path) -> str:
    digest = hashlib.sha256()
    for path in (manifest_path, package_lock_path):
        data = path.read_bytes()
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verified_bytes(artifact: Artifact, data: bytes) -> bytes:
    actual = sha256_bytes(data)
    if actual != artifact.sha256:
        fail(
            f"digest mismatch for coordinate {artifact.coordinate}: {artifact.filename}: "
            f"expected {artifact.sha256}, got {actual}"
        )
    if artifact.integrity is not None:
        actual_integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
        if actual_integrity != artifact.integrity:
            fail(f"npm integrity mismatch for coordinate {artifact.coordinate}: {artifact.filename}")
    return data


def _retry_delay(attempt: int, error: Exception) -> float:
    if isinstance(error, urllib.error.HTTPError) and error.headers is not None:
        retry_after = error.headers.get("Retry-After")
        if retry_after is not None and retry_after.strip().isdigit():
            return min(max(float(int(retry_after.strip())), 1.0), 30.0)
    return float(min(2 ** attempt, 30))


def download(artifact: Artifact) -> bytes:
    opener = urllib.request.build_opener(
        NoRedirectHandler(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    request = urllib.request.Request(
        artifact.url, headers={"Accept-Encoding": "identity", "User-Agent": "bgow-verified-provisioner/1"}
    )
    last_error: Exception | None = None
    data = b""
    max_attempts = 6
    for attempt in range(max_attempts):
        try:
            with opener.open(request, timeout=90) as response:
                if response.status != 200 or response.geturl() != artifact.url:
                    fail(f"fetch refused for coordinate {artifact.coordinate}: HTTP {response.status}")
                declared_length = response.headers.get("Content-Length")
                if declared_length is not None and int(declared_length) > MAX_ARTIFACT_BYTES:
                    fail(f"oversize artefact refused for coordinate {artifact.coordinate}: {artifact.filename}")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ARTIFACT_BYTES:
                        fail(f"oversize artefact refused for coordinate {artifact.coordinate}: {artifact.filename}")
                    chunks.append(chunk)
                data = b"".join(chunks)
                last_error = None
                break
        except ProvisioningError:
            raise
        except urllib.error.HTTPError as error:
            last_error = error
            if error.code in {408, 429, 500, 502, 503, 504} and attempt + 1 < max_attempts:
                time.sleep(_retry_delay(attempt, error))
                continue
            break
        except (OSError, ValueError, urllib.error.URLError) as error:
            last_error = error
            if attempt + 1 < max_attempts:
                time.sleep(_retry_delay(attempt, error))
                continue
            break
    if last_error is not None:
        fail(f"fetch failed for coordinate {artifact.coordinate}: {artifact.filename}: {last_error}")
    return verified_bytes(artifact, data)


def safe_destination(repository: Path, relative: PurePosixPath) -> Path:
    destination = repository.joinpath(*relative.parts)
    resolved_repository = repository.resolve(strict=True)
    resolved_parent = destination.parent.resolve(strict=False)
    if os.path.commonpath((resolved_repository, resolved_parent)) != str(resolved_repository):
        fail(f"artefact path escapes repository: {relative}")
    return destination


def fetch_all(repository: Path, manifest: Manifest, digest: str) -> None:
    if repository.exists():
        if repository.is_symlink() or not repository.is_dir() or any(repository.iterdir()):
            fail(f"provisioning destination must be an empty regular directory: {repository}")
    else:
        repository.mkdir(parents=True, mode=0o700)
    for artifact in manifest.artifacts:
        destination = safe_destination(repository, artifact.filename)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            fail(f"duplicate write refused for coordinate {artifact.coordinate}: {artifact.filename}")
        destination.write_bytes(download(artifact))
        destination.chmod(0o444)
        print(f"verified {artifact.coordinate} {artifact.filename} sha256={artifact.sha256}")
    marker = repository / MARKER
    marker.write_text(f"{digest}\n", encoding="ascii")
    marker.chmod(0o444)


def verify_all(repository: Path, manifest: Manifest, digest: str) -> None:
    if repository.is_symlink() or not repository.is_dir():
        fail(f"provisioned web store is missing for coordinate {manifest.npm_packages[0].artifact.coordinate}: {repository}")
    expected_paths = {artifact.filename.as_posix() for artifact in manifest.artifacts} | {MARKER}
    actual_paths: set[str] = set()
    for path in repository.rglob("*"):
        if path.is_symlink():
            fail(f"indirect path refused in provisioned web store: {path.relative_to(repository)}")
        if path.is_file():
            actual_paths.add(path.relative_to(repository).as_posix())
        elif not path.is_dir():
            fail(f"non-regular path refused in provisioned web store: {path.relative_to(repository)}")
    extras = sorted(actual_paths - expected_paths)
    if extras:
        fail(f"unpinned artefact refused in provisioned web store: {extras[0]}")
    marker = repository / MARKER
    if not marker.is_file() or marker.read_text(encoding="ascii") != f"{digest}\n":
        fail(f"provisioned web store manifest binding is missing or mismatched for coordinate {manifest.browser.coordinate}")
    for artifact in manifest.artifacts:
        path = repository.joinpath(*artifact.filename.parts)
        if not path.is_file() or path.is_symlink():
            fail(f"missing artefact for coordinate {artifact.coordinate}: {artifact.filename}")
        actual = sha256_file(path)
        if actual != artifact.sha256:
            fail(
                f"digest mismatch for coordinate {artifact.coordinate}: {artifact.filename}: "
                f"expected {artifact.sha256}, got {actual}"
            )
        if artifact.integrity is not None:
            actual_integrity = "sha512-" + base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode("ascii")
            if actual_integrity != artifact.integrity:
                fail(f"npm integrity mismatch for coordinate {artifact.coordinate}: {artifact.filename}")
        print(f"verified {artifact.coordinate} {artifact.filename} sha256={actual}")


def selected_files(manifest: Manifest, kind: str) -> tuple[PurePosixPath, ...]:
    if kind == "npm":
        return tuple(package.artifact.filename for package in manifest.npm_packages)
    if kind == "browser":
        return (manifest.browser.archive.filename,)
    return tuple(artifact.filename for artifact in manifest.browser.runtime_packages)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode", choices=("fetch", "verify", "manifest-digest", "list-files", "browser-info", "first-coordinate")
    )
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--package-lock", type=Path, required=True)
    parser.add_argument("--coordinate")
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--kind", choices=("npm", "browser", "browser-runtime"))
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    try:
        manifest = load_manifest(arguments.manifest, arguments.package_lock)
        validate_requested_coordinate(arguments.coordinate, manifest)
        digest = manifest_digest(arguments.manifest, arguments.package_lock)
        if arguments.mode == "manifest-digest":
            print(digest)
        elif arguments.mode == "list-files":
            if arguments.kind is None:
                fail("--kind is required with list-files")
            for filename in selected_files(manifest, arguments.kind):
                print(filename.as_posix())
        elif arguments.mode == "browser-info":
            print(f"{manifest.browser.version}\t{manifest.browser.executable.as_posix()}")
        elif arguments.mode == "first-coordinate":
            if arguments.kind == "browser":
                print(manifest.browser.coordinate)
            elif arguments.kind == "npm":
                print(manifest.npm_packages[0].artifact.coordinate)
            else:
                fail("--kind npm or browser is required with first-coordinate")
        else:
            if arguments.repository is None:
                fail(f"--repository is required with {arguments.mode}")
            if arguments.mode == "fetch":
                fetch_all(arguments.repository, manifest, digest)
            else:
                verify_all(arguments.repository, manifest, digest)
            print(f"web_dependency_manifest_sha256={digest} artefacts={len(manifest.artifacts)}")
        return 0
    except (ProvisioningError, OSError, UnicodeError) as error:
        print(f"web dependency provisioning error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
