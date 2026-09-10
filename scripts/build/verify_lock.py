#!/usr/bin/env python3
"""Verify the current G1 B10 toolchains lock and repository-owned inputs."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import component_registry as registry


ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "scripts/build/toolchains.lock.json"
SCHEMA_PATH = ROOT / "packages/contracts/generated/implementation-locks/toolchains.schema.json"
SCHEMA_SHA256 = "b1591b5b1fd0e6750851fc95a9bc09db05972eb2ed9af5f98e4f51720135a080"
EXPECTED_TOOLS = [
    {"artifact_sha256": "b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b", "tool_id": "GO", "version": "1.26.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "tool_id": "GRADLE", "version": "9.5.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "tool_id": "NODE", "version": "24.18.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "tool_id": "NPM", "version": "11.16.0"},
    {"artifact_sha256": "5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de", "tool_id": "SWIFT", "version": "6.2.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "tool_id": "TEMURIN_JDK", "version": "25.0.3.9"},
]
EXPECTED_MOBILE_INPUTS = {
    "policy_path": ("scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json", "032fb038947956f235ec8b4336f75b4c5d219d02c17fb70337a9aae123ae0722"),
    "config_path": ("scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json", "fbdfc9cf40cd25d468e48e7b3e8028cf903322b794682f5a3a1da647431bb051"),
    "command_path": ("scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json", "67c539a503a8a5149283b552fab44732459efac11bfbad949cb7fb0b09d4f665"),
    "rule_data_path": ("scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json", "55996e209177a9a694f9faa697936a3683decb69bf40d54cdc23107edaa15f56"),
    "assessment_request_schema_path": ("packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json", "18ce0621ac61a34190961f2899eef259f884bc64713436e9bf836dffd0c64f4f"),
    "normalized_result_schema_path": ("packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json", "c7f2793b6d9c0bc0f05c4cc3f5191498c2026a33e77f461d624522ec0f56c47d"),
}
BUILD_IMAGES = {
    "docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6",
    "docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b",
    "docker.io/library/node@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d",
    "docker.io/library/swift@sha256:5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de",
}
EXPECTED_MOBSF_MANIFEST = "cb48176836433377e059a76bb094d1fbf54c8352a30ad2a4c39a2e67ea636f58"


def fail(message: str) -> None:
    print(f"build lock error: {message}", file=sys.stderr)
    raise SystemExit(1)


def digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        fail(f"cannot hash {path.relative_to(ROOT)}: {error}")


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def strict_json(raw: bytes, label: str) -> dict[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=registry.strict_object)
    except (UnicodeError, json.JSONDecodeError, registry.RegistryError) as error:
        fail(f"{label} is not strict JSON: {error}")
    require(isinstance(value, dict), f"{label} root must be an object")
    return value


def load_jcs(path: Path, label: str) -> tuple[dict[str, object], bytes]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        fail(f"cannot read {label}: {error}")
    value = strict_json(raw, label)
    require(raw == registry.canonical_bytes(value), f"{label} is not exact RFC-8785 JCS bytes")
    return value, raw


def validate_native_workspaces() -> None:
    package = strict_json((ROOT / "package.json").read_bytes(), "package.json")
    package_lock = strict_json((ROOT / "package-lock.json").read_bytes(), "package-lock.json")
    require(package.get("packageManager") == "npm@11.16.0", "npm packageManager drift")
    require(package.get("engines") == {"node": "=24.18.0", "npm": "=11.16.0"}, "Node/npm engine drift")
    require("dependencies" not in package, "root npm dependencies are not admitted")
    require(package.get("devDependencies") == {"axe-core": "4.10.3"}, "root npm development dependency drift")
    require(package_lock.get("lockfileVersion") == 3, "npm lockfile version drift")
    packages = package_lock.get("packages")
    require(isinstance(packages, dict), "npm packages closure missing")
    require(set(packages) == {
        "",
        "build-logic/node-foundation",
        "node_modules/@bg-open-wallet/build-foundation",
        "node_modules/axe-core",
    }, "npm dependency closure drift")
    require(packages[""].get("devDependencies") == {"axe-core": "4.10.3"}, "root npm lock dependency drift")
    require(packages["node_modules/axe-core"] == {
        "version": "4.10.3",
        "resolved": "file:/dependencies/web/npm/axe-core-4.10.3.tgz",
        "integrity": "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==",
        "dev": True,
        "license": "MPL-2.0",
        "engines": {"node": ">=4"},
    }, "axe-core lock entry drift")
    versions = (ROOT / "gradle/libs.versions.toml").read_text(encoding="utf-8")
    for expected in ('gradle = "9.5.0"', 'jdk = "25.0.3+9"', 'node = "24.18.0"', 'npm = "11.16.0"', 'go = "1.26.4"'):
        require(expected in versions, f"Gradle version catalog drift: {expected}")
    wrapper_properties = (ROOT / "gradle/wrapper/gradle-wrapper.properties").read_text(encoding="utf-8")
    require("gradle-9.5.0-bin.zip" in wrapper_properties, "Gradle wrapper version drift")
    require("distributionSha256Sum=553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746" in wrapper_properties, "Gradle distribution digest drift")
    require(digest(ROOT / "gradle/wrapper/gradle-wrapper.jar") == "497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7", "Gradle wrapper JAR drift")
    require("toolchain go1.26.4" in (ROOT / "go.work").read_text(encoding="utf-8"), "Go toolchain drift")
    requirements = (ROOT / "scripts/build/requirements.lock").read_text(encoding="utf-8")
    require("PyYAML==6.0.3" in requirements and "0f29edc409a6392443abf94b9cf89ce99889a1dd5376d94316ae5145dfedd5d6" in requirements, "PyYAML manager lock drift")


def dockerfile_from_references(path: Path) -> list[str]:
    references = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^FROM\s+([^\s]+)", line)
        if match:
            references.append(match.group(1))
    return references


def main() -> None:
    schema_raw = SCHEMA_PATH.read_bytes()
    require(hashlib.sha256(schema_raw).hexdigest() == SCHEMA_SHA256, "toolchains schema digest drift")
    schema = strict_json(schema_raw, "toolchains schema")
    lock, lock_raw = load_jcs(LOCK_PATH, "toolchains lock")
    try:
        registry.validate_schema_instance(schema, lock)
    except registry.RegistryError as error:
        fail(f"toolchains schema rejected lock: {error}")
    require(lock.get("baseline_versions_lock_sha256") == digest(ROOT / "baseline/versions.lock"), "baseline versions lock binding drift")
    require(lock.get("toolchains") == EXPECTED_TOOLS, "exact six toolchain rows drift")
    mobile = lock.get("mobile_static_assessment")
    require(isinstance(mobile, dict), "authoritative MobSF row missing")
    require(mobile.get("tool_id") == "MOBSF" and mobile.get("version") == "4.5.1", "MobSF identity/version drift")
    require(mobile.get("container_manifest_sha256") == EXPECTED_MOBSF_MANIFEST, "derived MobSF manifest digest drift")
    for field, (expected_path, expected_digest) in EXPECTED_MOBILE_INPUTS.items():
        hash_field = field.removesuffix("_path") + "_sha256"
        require(mobile.get(field) == expected_path, f"MobSF {field} drift")
        require(mobile.get(hash_field) == expected_digest, f"MobSF {hash_field} drift")
        require(digest(ROOT / expected_path) == expected_digest, f"MobSF referenced bytes drift: {expected_path}")
    static_dir = ROOT / "scripts/build/mobile-static-assessment"
    require({path.name for path in static_dir.glob("*.jcs.json")} == {
        "mobsf-policy-v1.jcs.json", "mobsf-config-v1.jcs.json", "mobsf-command-v1.jcs.json", "mobsf-rule-data-v1.jcs.json",
    }, "exact four MobSF JCS inputs required")
    for path in static_dir.glob("*.jcs.json"):
        load_jcs(path, path.relative_to(ROOT).as_posix())
    rules = strict_json((static_dir / "mobsf-rule-data-v1.jcs.json").read_bytes(), "MobSF rule data")
    config = strict_json((static_dir / "mobsf-config-v1.jcs.json").read_bytes(), "MobSF config")
    require(len(rules.get("files", [])) == 8 and len(rules.get("rules", [])) == 715, "MobSF 8-file/715-rule closure drift")
    require(config.get("enabled_check_ids") == [row.get("rule_id") for row in rules["rules"]], "MobSF enabled rule set drift")
    require(config.get("disabled_check_ids") == [], "MobSF disabled rule set must be empty")

    build_from = set(dockerfile_from_references(ROOT / "scripts/build/Dockerfile"))
    require(build_from == BUILD_IMAGES, "foundation Dockerfile exact FROM closure drift")
    mobsf_from = dockerfile_from_references(static_dir / "Dockerfile")
    require(mobsf_from == ["docker.io/opensecurity/mobile-security-framework-mobsf@sha256:8f58f86f26c3ec0cf1f727d115ce3167254d1afa0fce27a26d028bd2472bfe6a"], "MobSF parent manifest drift")
    mobsf_dockerfile = (static_dir / "Dockerfile").read_text(encoding="utf-8")
    require("HEALTHCHECK NONE" in mobsf_dockerfile and 'ENTRYPOINT ["/opt/bgow/bin/mobsf-offline-assess"]' in mobsf_dockerfile and "CMD []" in mobsf_dockerfile, "MobSF derived runtime boundary drift")
    for schema_name in ("android-qualification-v1.schema.json", "apple-development-signing-v1.schema.json"):
        require(
            f"COPY --chmod=0444 packages/contracts/generated/implementation-locks/{schema_name} /opt/bgow/contracts/{schema_name}" in mobsf_dockerfile,
            f"MobSF embedded qualification schema drift: {schema_name}",
        )
    wrapper = (static_dir / "mobsf-offline-assess.py").read_text(encoding="utf-8")
    require("shell=True" not in wrapper and "0.0.0.0" not in wrapper and "127.0.0.1:8000" in wrapper, "MobSF wrapper shell/network boundary drift")
    lock_digest = hashlib.sha256(lock_raw).hexdigest()
    entrypoint = (ROOT / "scripts/build/container-entrypoint.sh").read_text(encoding="utf-8")
    require(f'readonly expected_lock_sha256="{lock_digest}"' in entrypoint, "foundation image lock binding drift")
    serialized = lock_raw.decode("utf-8")
    require(all(value not in serialized for value in (":latest", '"PENDING"', '"UNKNOWN"', "SNAPSHOT")), "toolchains lock contains a floating/unresolved value")
    validate_native_workspaces()
    print("Build lock OK: current G1 owner schema, six toolchains, and authoritative offline MobSF row.")


if __name__ == "__main__":
    main()
