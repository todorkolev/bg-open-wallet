#!/usr/bin/env python3
"""Fail-closed verifier/provisioner for the Android 37 foundation lane."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "scripts/build/toolchains.lock.json"
SCHEMA = ROOT / "packages/contracts/generated/implementation-locks/toolchains.schema.json"
METADATA = ROOT / "gradle/verification-metadata.xml"
CATALOG = ROOT / "gradle/libs.versions.toml"
XML_NAMESPACE = "{https://schema.gradle.org/dependency-verification}"
SDK_PATHS = {
    "build-tools;37.0.0": "build-tools/37.0.0",
    "cmdline-tools;latest": "cmdline-tools/latest",
    "emulator": "emulator",
    "platform-tools": "platform-tools",
    "platforms;android-37.0": "platforms/android-37.0",
    "system-images;android-37.0;google_apis;x86_64": "system-images/android-37.0/google_apis/x86_64",
}
REQUIRED_CATALOG = {
    "androidx-activity-compose": "androidx.activity:activity-compose:1.12.0",
    "androidx-compose-bom": "androidx.compose:compose-bom:2026.09.00",
    "androidx-compose-material3": "androidx.compose.material3:material3:1.4.0",
    "androidx-compose-ui": "androidx.compose.ui:ui:1.12.1",
    "multipaz": "org.multipaz:multipaz:0.100.0",
    "multipaz-android": "org.multipaz:multipaz-android:0.100.0",
    "multipaz-longfellow": "org.multipaz:multipaz-longfellow:0.100.0",
    "multipaz-longfellow-android": "org.multipaz:multipaz-longfellow-android:0.100.0",
}


class AndroidToolchainError(Exception):
    pass


def fail(message: str) -> None:
    raise AndroidToolchainError(message)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def load_lock(path: Path = LOCK) -> dict[str, object]:
    raw = path.read_bytes()
    value = json.loads(raw)
    if raw != canonical(value):
        fail("toolchains lock is not exact RFC-8785-compatible JCS bytes")
    return value


def metadata_inventory(path: Path = METADATA) -> tuple[list[str], list[dict[str, str]], int]:
    root = ET.parse(path).getroot()
    components: list[str] = []
    poms: list[dict[str, str]] = []
    artifact_count = 0
    for component in root.findall(f".//{XML_NAMESPACE}component"):
        coordinate = f"{component.get('group')}:{component.get('name')}:{component.get('version')}"
        components.append(coordinate)
        for artifact in component.findall(f"{XML_NAMESPACE}artifact"):
            artifact_count += 1
            if (artifact.get("name") or "").endswith(".pom"):
                digest = artifact.find(f"{XML_NAMESPACE}sha256")
                if digest is None:
                    fail(f"missing POM digest: {coordinate}")
                poms.append({"coordinate": coordinate, "filename": artifact.get("name", ""), "sha256": digest.get("value", "")})
    return sorted(components), sorted(poms, key=lambda row: (row["coordinate"], row["filename"])), artifact_count


def catalog_coordinates(path: Path = CATALOG) -> dict[str, str]:
    value = tomllib.loads(path.read_text(encoding="utf-8"))
    versions = value["versions"]
    result: dict[str, str] = {}
    for alias, row in value["libraries"].items():
        version = row["version"]
        resolved = versions[version["ref"]] if isinstance(version, dict) else version
        result[alias] = f"{row['module']}:{resolved}"
    return result


def tree_manifest(root: Path) -> tuple[int, str]:
    if not root.is_dir() or root.is_symlink():
        fail(f"installed tree root missing or unsafe: {root}")
    rows: list[dict[str, object]] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            rows.append({"path": relative, "type": "SYMLINK", "target": os.readlink(path)})
        elif stat.S_ISDIR(mode):
            rows.append({"path": relative, "type": "DIRECTORY"})
        elif stat.S_ISREG(mode):
            rows.append({"executable": bool(mode & 0o111), "path": relative, "sha256": sha256(path), "size": path.stat().st_size, "type": "REGULAR_FILE"})
        else:
            fail(f"unsupported installed-tree entry: {path}")
    return len(rows), hashlib.sha256(canonical(rows)).hexdigest()


def adoption_poms(adoption: dict[str, object]) -> list[dict[str, str]]:
    return sorted(
        ({"coordinate": row["coordinate"], "filename": row["pom_url"].rsplit("/", 1)[1], "sha256": row["pom_sha256"]} for row in adoption["coordinates"]),
        key=lambda row: (row["coordinate"], row["filename"]),
    )


def verify_adoption_contract(adoption: dict[str, object], components: list[str], poms: list[dict[str, str]]) -> None:
    coordinates = adoption.get("coordinates")
    expected_coordinates = sorted(value for key, value in REQUIRED_CATALOG.items() if key.startswith("multipaz"))
    if not isinstance(coordinates, list) or sorted(row.get("coordinate") for row in coordinates) != expected_coordinates:
        fail("exact four Multipaz adoption coordinate rows required")
    expected_sources = {
        "org.multipaz:multipaz:0.100.0": ["MULTIPAZ"],
        "org.multipaz:multipaz-android:0.100.0": ["MULTIPAZ"],
        "org.multipaz:multipaz-longfellow:0.100.0": ["LONGFELLOW", "MULTIPAZ"],
        "org.multipaz:multipaz-longfellow-android:0.100.0": ["LONGFELLOW", "MULTIPAZ"],
    }
    for row in coordinates:
        if row.get("license_expression") != "Apache-2.0" or row.get("license_material_sha256") != "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30":
            fail(f"Multipaz coordinate licence binding drift: {row.get('coordinate')}")
        if row.get("sbom_ref") != f"pkg:maven/{row['coordinate'].replace(':', '/', 1).replace(':', '@')}":
            fail(f"Multipaz coordinate SBOM binding drift: {row['coordinate']}")
        if row["coordinate"] not in components or not row.get("artifacts"):
            fail(f"Multipaz coordinate closure binding absent: {row['coordinate']}")
        if row.get("source_ids") != expected_sources[row["coordinate"]]:
            fail(f"Multipaz coordinate source ownership drift: {row['coordinate']}")
    sources = adoption.get("sources")
    if not isinstance(sources, list) or [row.get("id") for row in sources] != ["LONGFELLOW", "MULTIPAZ"]:
        fail("exact Longfellow and Multipaz source/tree/licence bindings required")
    natives = adoption.get("native_payloads")
    if not isinstance(natives, list) or sorted(row.get("member_path") for row in natives) != ["jni/arm64-v8a/libzkp.so", "jni/x86_64/libzkp.so"]:
        fail("exact arm64-v8a and x86_64 native payload bindings required")
    circuits = adoption.get("circuits")
    if not isinstance(circuits, list) or len(circuits) != 4:
        fail("exact four circuit-v7 rows required")
    manifest = [{"path": row["path"], "sha256": row["sha256"], "size": row["size"]} for row in circuits]
    if adoption.get("circuit_manifest_algorithm") != "JCS_SHA256_PATH_SIZE_SHA256_V1" or hashlib.sha256(canonical(manifest)).hexdigest() != adoption.get("circuit_manifest_sha256"):
        fail("independently derived circuit-v7 manifest digest drift")
    all_poms = sorted(poms + adoption_poms(adoption), key=lambda row: (row["coordinate"], row["filename"]))
    if len(all_poms) != adoption.get("license_pom_count") or hashlib.sha256(canonical(all_poms)).hexdigest() != adoption.get("license_closure_sha256"):
        fail("Android transitive licence POM closure drift")


def verify_contract(lock: dict[str, object]) -> None:
    rows = lock.get("toolchains")
    if not isinstance(rows, list) or len(rows) != 14:
        fail("exact fourteen foundation toolchain rows required")
    if [row.get("tool_id") for row in rows] != sorted(row.get("tool_id") for row in rows) or len({row["tool_id"] for row in rows}) != len(rows):
        fail("toolchain rows must be uniquely ordered by tool_id")
    if any(not row.get("licence", {}).get("materials") for row in rows):
        fail("every toolchain row requires explicit licence materials")
    actual = lock.get("android_foundation")
    if not isinstance(actual, dict):
        fail("Android foundation contract missing")
    packages = actual.get("sdk_packages")
    if not isinstance(packages, list) or [row.get("package_id") for row in packages] != list(SDK_PATHS):
        fail("exact six ordered Android SDK package/archive/tree bindings required")
    for package in packages:
        if not all(package.get(key) for key in ("archive", "archive_sha1", "archive_sha256", "archive_size", "archive_url", "revision", "tree_entries", "tree_sha256")):
            fail(f"incomplete SDK archive/tree binding: {package.get('package_id')}")
    jdk = actual.get("jdk", {})
    if not all(jdk.get(key) for key in ("archive", "archive_sha256", "archive_url", "tree_entries", "tree_sha256")):
        fail("incomplete Android JDK archive/tree binding")
    closure = actual["dependency_closure"]
    if sha256(METADATA) != closure["metadata_sha256"]:
        fail("Android dependency verification metadata digest drift")
    components, poms, artifacts = metadata_inventory()
    if (len(components), artifacts) != (closure["components"], closure["artifacts"]):
        fail("Android dependency closure cardinality drift")
    adoption = actual["adoption"]
    if hashlib.sha256(canonical(components)).hexdigest() != adoption["sbom_sha256"] or len(components) != adoption["sbom_component_count"]:
        fail("Android SBOM component closure drift")
    verify_adoption_contract(adoption, components, poms)
    coordinates = catalog_coordinates()
    for alias, expected_coordinate in REQUIRED_CATALOG.items():
        if coordinates.get(alias) != expected_coordinate or expected_coordinate not in components:
            fail(f"missing Android catalog/metadata coordinate: {expected_coordinate}")
    plugins = tomllib.loads(CATALOG.read_text(encoding="utf-8"))["plugins"]
    expected_plugins = {
        "android-application": ("com.android.application", "androidGradlePlugin"),
        "android-library": ("com.android.library", "androidGradlePlugin"),
        "kotlin-compose": ("org.jetbrains.kotlin.plugin.compose", "kotlin"),
    }
    for alias, (plugin_id, version_ref) in expected_plugins.items():
        if plugins.get(alias) != {"id": plugin_id, "version": {"ref": version_ref}}:
            fail(f"missing Android plugin pin: {plugin_id}")
    expected = json.loads(SCHEMA.read_bytes())["properties"]["android_foundation"]["const"]
    if actual != expected:
        fail("android foundation differs from the generated accepted contract")
    print(f"Android contract OK: 14 licensed tools, six complete SDK trees, {len(components)} components/{artifacts} artifacts, four source-bound Multipaz coordinates.")


def source_revision(properties: Path) -> str:
    for line in properties.read_text(encoding="utf-8").splitlines():
        if line.startswith("Pkg.Revision"):
            return line.split("=", 1)[1].strip()
    fail(f"Pkg.Revision missing: {properties}")


def package_licence(package_xml: Path, licence_id: str) -> bytes:
    root = ET.parse(package_xml).getroot()
    licences = [element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "license" and element.get("id") == licence_id]
    uses = [element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "uses-license" and element.get("ref") == licence_id]
    if len(licences) != 1 or len(uses) != 1:
        fail(f"exact licence text/reference {licence_id} absent from {package_xml}")
    return (licences[0].text or "").encode()


def material_bytes(material: str, sdk: Path, jdk: Path, maven: Path) -> bytes:
    if material.startswith("/android-toolchain/sdk/") and "#license:" in material:
        path, licence_id = material.split("#license:", 1)
        return package_licence(sdk / path.removeprefix("/android-toolchain/sdk/"), licence_id)
    if material.startswith("/android-toolchain/jdk/"):
        return (jdk / material.removeprefix("/android-toolchain/jdk/")).read_bytes()
    if material.startswith("maven:") and "!/" in material:
        archive, member = material.removeprefix("maven:").split("!/", 1)
        with zipfile.ZipFile(maven / archive) as bundle:
            return bundle.read(member)
    fail(f"unsupported Android licence material path: {material}")


def verify_android_licences(lock: dict[str, object], sdk: Path, jdk: Path, maven: Path) -> None:
    for tool in lock["toolchains"]:
        licence = tool["licence"]
        if licence["verifier"] != "ANDROID_FOUNDATION":
            continue
        for material in licence["materials"]:
            if hashlib.sha256(material_bytes(material["path"], sdk, jdk, maven)).hexdigest() != material["sha256"]:
                fail(f"{tool['tool_id']}: provisioned licence bytes drift")


def verify_adoption(adoption: dict[str, object], root: Path, maven: Path) -> None:
    manifest_raw = (root / "source-manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    expected_manifest = [{"commit": row["commit"], "id": row["id"], "tree": row["tree"]} for row in adoption["sources"]]
    if manifest_raw != canonical(manifest) or manifest != expected_manifest:
        fail("Multipaz source commit/tree manifest drift")
    for source in adoption["sources"]:
        if sha256(root / "licenses" / source["id"] / source["license_path"]) != source["license_sha256"]:
            fail(f"{source['id']} source licence bytes drift")
    for coordinate in adoption["coordinates"]:
        pom = root / "poms" / coordinate["pom_url"].rsplit("/", 1)[1]
        if sha256(pom) != coordinate["pom_sha256"]:
            fail(f"POM digest drift: {coordinate['coordinate']}")
        texts = ["".join(element.itertext()).strip() for element in ET.parse(pom).getroot().iter() if element.tag.rsplit("}", 1)[-1] in ("name", "url")]
        if "Apache-2.0" not in texts or "https://opensource.org/licenses/Apache-2.0" not in texts:
            fail(f"POM licence declaration drift: {coordinate['coordinate']}")
        for artifact in coordinate["artifacts"]:
            if sha256(maven / artifact["repository_path"]) != artifact["sha256"]:
                fail(f"Maven artifact digest drift: {artifact['repository_path']}")
    for native in adoption["native_payloads"]:
        aar = maven / native["aar_repository_path"]
        if sha256(aar) != native["aar_sha256"]:
            fail("Longfellow Android AAR digest drift")
        with zipfile.ZipFile(aar) as bundle:
            if hashlib.sha256(bundle.read(native["member_path"])).hexdigest() != native["sha256"]:
                fail(f"native payload digest drift: {native['member_path']}")
    rows = []
    for circuit in adoption["circuits"]:
        path = root / "circuits" / circuit["path"]
        if path.stat().st_size != circuit["size"] or sha256(path) != circuit["sha256"]:
            fail(f"circuit-v7 payload drift: {circuit['path']}")
        rows.append({"path": circuit["path"], "sha256": circuit["sha256"], "size": circuit["size"]})
    if hashlib.sha256(canonical(rows)).hexdigest() != adoption["circuit_manifest_sha256"]:
        fail("circuit-v7 installed manifest digest drift")


def verify_sdk(lock: dict[str, object], sdk: Path, jdk: Path, maven: Path, adoption_root: Path) -> None:
    verify_contract(lock)
    android = lock["android_foundation"]
    if not (sdk / "licenses/android-sdk-license").is_file():
        fail("Android SDK licence acceptance token missing")
    for package in android["sdk_packages"]:
        root = sdk / SDK_PATHS[package["package_id"]]
        properties = root / "source.properties"
        package_xml = root / "package.xml"
        if not properties.is_file() or not package_xml.is_file() or not source_revision(properties).startswith(package["revision"]):
            fail(f"installed package metadata/revision drift: {package['package_id']}")
        count, digest = tree_manifest(root)
        if (count, digest) != (package["tree_entries"], package["tree_sha256"]):
            fail(f"complete installed package tree drift: {package['package_id']}")
    count, digest = tree_manifest(jdk)
    if (count, digest) != (android["jdk"]["tree_entries"], android["jdk"]["tree_sha256"]):
        fail("complete installed Android JDK tree drift")
    expected = android["executables"]
    if sha256(sdk / "platform-tools/adb") != expected["adb_sha256"] or sha256(sdk / "build-tools/37.0.0/apksigner") != expected["apksigner_sha256"]:
        fail("Android SDK executable digest drift")
    java = jdk / "bin/java"
    if not java.is_file() or java.is_symlink() or not os.access(java, os.X_OK):
        fail("pinned Android JDK executable missing")
    verify_android_licences(lock, sdk, jdk, maven)
    verify_adoption(android["adoption"], adoption_root, maven)
    print("Android SDK OK: archives bind complete installed trees, per-tool licences, sources, POM/SBOM, native payloads and circuits.")


def verify_jdk21(lock: dict[str, object], jdk: Path) -> None:
    """Verify and execute the accepted Temurin 21 tree without requiring Android."""

    expected = lock["android_foundation"]["jdk"]
    count, digest = tree_manifest(jdk)
    if (count, digest) != (expected["tree_entries"], expected["tree_sha256"]):
        fail("complete installed JDK 21 tree drift")
    java = jdk / "bin/java"
    if not java.is_file() or java.is_symlink() or not os.access(java, os.X_OK):
        fail("pinned JDK 21 executable missing")
    result = subprocess.run(
        [java, "-XshowSettings:properties", "-version"],
        check=False,
        capture_output=True,
        text=True,
    )
    settings = result.stdout + result.stderr
    if result.returncode != 0 or "java.specification.version = 21" not in settings:
        fail("KEYCLOAK_JDK_LINE_CROSSED: executable is not JDK 21")
    if "java.vendor = Eclipse Adoptium" not in settings:
        fail("KEYCLOAK_JDK_VENDOR_DRIFT: Eclipse Adoptium is required")
    print(f"Keycloak JDK 21 OK: entries={count} tree_sha256={digest} executable={java}")


def download(url: str, destination: Path, maximum: int = 4 * 1024 * 1024) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "bgow-foundation-provisioner/1"})
    with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as output:
        total = 0
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > maximum:
                fail(f"bounded adoption input exceeded {maximum} bytes: {url}")
            output.write(chunk)


def verify_archives(lock: dict[str, object]) -> None:
    """Stream every official archive once; retain no duplicate large payload."""

    rows = [*lock["android_foundation"]["sdk_packages"], lock["android_foundation"]["jdk"]]
    for row in rows:
        sha256_digest = hashlib.sha256()
        sha1_digest = hashlib.sha1() if row.get("archive_sha1") else None
        size = 0
        request = urllib.request.Request(row["archive_url"], headers={"User-Agent": "bgow-foundation-provisioner/1"})
        with urllib.request.urlopen(request, timeout=120) as response:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > row["archive_size"]:
                    fail(f"official archive exceeded locked size: {row['archive']}")
                sha256_digest.update(chunk)
                if sha1_digest:
                    sha1_digest.update(chunk)
        if size != row["archive_size"] or sha256_digest.hexdigest() != row["archive_sha256"]:
            fail(f"official archive size/SHA-256 drift: {row['archive']}")
        if sha1_digest and sha1_digest.hexdigest() != row["archive_sha1"]:
            fail(f"official archive SHA-1 index binding drift: {row['archive']}")
        print(f"official_archive={row['archive']} size={size} sha256={sha256_digest.hexdigest()}")


def provision_adoption(lock: dict[str, object], root: Path) -> None:
    if root.exists() and any(root.iterdir()):
        fail(f"adoption destination must be empty: {root}")
    root.mkdir(parents=True, exist_ok=True)
    adoption = lock["android_foundation"]["adoption"]
    source_manifest = []
    for source in adoption["sources"]:
        api = root / "api" / f"{source['id']}.json"
        download(source["commit_api_url"], api)
        value = json.loads(api.read_bytes())
        if value.get("sha") != source["commit"] or value.get("commit", {}).get("tree", {}).get("sha") != source["tree"]:
            fail(f"official source commit/tree response drift: {source['id']}")
        source_manifest.append({"commit": source["commit"], "id": source["id"], "tree": source["tree"]})
        licence_path = root / "licenses" / source["id"] / source["license_path"]
        download(source["license_url"], licence_path)
        if sha256(licence_path) != source["license_sha256"]:
            fail(f"official source licence response drift: {source['id']}")
    (root / "source-manifest.json").write_bytes(canonical(source_manifest))
    for coordinate in adoption["coordinates"]:
        destination = root / "poms" / coordinate["pom_url"].rsplit("/", 1)[1]
        download(coordinate["pom_url"], destination)
        if sha256(destination) != coordinate["pom_sha256"]:
            fail(f"official POM response drift: {coordinate['coordinate']}")
    for circuit in adoption["circuits"]:
        destination = root / "circuits" / circuit["path"]
        download(circuit["url"], destination)
        if destination.stat().st_size != circuit["size"] or sha256(destination) != circuit["sha256"]:
            fail(f"official circuit response drift: {circuit['path']}")
    print(f"Android adoption evidence provisioned: {root}")


def require_kvm(path: Path = Path("/dev/kvm")) -> None:
    try:
        mode = path.stat().st_mode
    except OSError:
        fail("ANDROID_KVM_UNAVAILABLE")
    if not stat.S_ISCHR(mode) or not os.access(path, os.R_OK | os.W_OK):
        fail("ANDROID_KVM_UNAVAILABLE")
    print("Android KVM admission OK: /dev/kvm is a readable/writable character device; software fallback prohibited.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("contract", "sdk", "jdk21", "kvm", "provision-adoption", "verify-archives"))
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--jdk", type=Path)
    parser.add_argument("--maven", type=Path)
    parser.add_argument("--adoption", type=Path)
    args = parser.parse_args()
    try:
        lock = load_lock()
        if args.mode == "contract":
            verify_contract(lock)
        elif args.mode == "jdk21":
            if args.jdk is None:
                fail("--jdk is required")
            verify_jdk21(lock, args.jdk)
        elif args.mode == "kvm":
            require_kvm()
        elif args.mode == "provision-adoption":
            if args.adoption is None:
                fail("--adoption is required")
            provision_adoption(lock, args.adoption)
        elif args.mode == "verify-archives":
            verify_archives(lock)
        else:
            if None in (args.sdk, args.jdk, args.maven, args.adoption):
                fail("--sdk, --jdk, --maven and --adoption are required")
            verify_sdk(lock, args.sdk, args.jdk, args.maven, args.adoption)
        return 0
    except (AndroidToolchainError, OSError, ValueError, KeyError, TypeError, ET.ParseError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        print(f"android toolchain error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
