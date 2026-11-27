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
SCHEMA_SHA256 = "57853809a11ddb8556decfedb5f6db203886e968102f2d73e2313b83b4798fd3"
EXPECTED_TOOLS = [
    {"artifact_sha256": "ca5903a236a19a54a883a8695958d8516f9e39cc333bd1e3077f92ae38271cd6", "tool_id": "ANDROID", "version": "2.4.0"},
    {"artifact_sha256": "01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060", "tool_id": "ANDROID_BUILD_TOOLS", "version": "37.0.0"},
    {"artifact_sha256": "0877a1d048fe4a24efe2eff536ca4223f7adeb58648bb81909d33c446918cfa8", "tool_id": "ANDROID_CMDLINE_TOOLS", "version": "23.0"},
    {"artifact_sha256": "95771e0ae431897b2a4bd2d97fa095f29a8b0624a7b216baf529f9306161c266", "tool_id": "ANDROID_EMULATOR", "version": "37.1.11"},
    {"artifact_sha256": "840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d", "tool_id": "ANDROID_PLATFORM", "version": "37.0.2"},
    {"artifact_sha256": "d230f13842f60f782a8645f9c813f8f845bf36089ea7289f28c48f17979313f1", "tool_id": "ANDROID_PLATFORM_TOOLS", "version": "37.0.1"},
    {"artifact_sha256": "43f1d4eadf9117a505bbd815704ac5d9aaf4c7ce61c9d99f66305245ce00a191", "tool_id": "ANDROID_SYSTEM_IMAGE", "version": "37.0.6"},
    {"artifact_sha256": "b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b", "tool_id": "GO", "version": "1.26.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "tool_id": "GRADLE", "version": "9.5.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "tool_id": "NODE", "version": "24.18.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "tool_id": "NPM", "version": "11.16.0"},
    {"artifact_sha256": "5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de", "tool_id": "SWIFT", "version": "6.2.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "tool_id": "TEMURIN_JDK", "version": "25.0.3.9"},
    {"artifact_sha256": "ce79869e1307ed8ee1e2baa86a412b1eb5b75d10a01006d788a6f968bcfaee94", "tool_id": "TEMURIN_JDK_ANDROID", "version": "21.0.12.1.1"},
]
EXPECTED_LICENCES = {
    "ANDROID": ("Apache-2.0", "ANDROID_FOUNDATION", [("maven:org/jetbrains/kotlin/kotlin-gradle-plugin/2.4.0/kotlin-gradle-plugin-2.4.0-gradle813.jar!/META-INF/LICENSE", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"), ("maven:org/jetbrains/kotlin/kotlin-gradle-plugin/2.4.0/kotlin-gradle-plugin-2.4.0-gradle813.jar!/META-INF/NOTICE.txt", "28a309fd415da6e802ecf85061a451f7ac4353f3610f2982f7af29e9d1529289")]),
    "ANDROID_BUILD_TOOLS": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/build-tools/37.0.0/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "ANDROID_CMDLINE_TOOLS": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/cmdline-tools/latest/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "ANDROID_EMULATOR": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/emulator/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "ANDROID_PLATFORM": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/platforms/android-37.0/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "ANDROID_PLATFORM_TOOLS": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/platform-tools/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "ANDROID_SYSTEM_IMAGE": ("Android-SDK-License", "ANDROID_FOUNDATION", [("/android-toolchain/sdk/system-images/android-37.0/google_apis/x86_64/package.xml#license:android-sdk-license", "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16")]),
    "GO": ("BSD-3-Clause", "FOUNDATION_IMAGE", [("/usr/local/go/LICENSE", "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad")]),
    "GRADLE": ("Apache-2.0", "FOUNDATION_IMAGE", [("/opt/gradle/LICENSE", "cf234c4188d773406f640bf89be680d9288f40ff96901c70d643fcea96ad46df")]),
    "NODE": ("MIT", "FOUNDATION_IMAGE", [("/opt/bgow/licenses/node-LICENSE", "148eacf7863ef4329224a29398623077200a27194aa075569faf4a0a85566ca5")]),
    "NPM": ("Artistic-2.0", "FOUNDATION_IMAGE", [("/usr/local/lib/node_modules/npm/LICENSE", "7610d223851f421d315df5e77974f1c68a04b97e02060e5bbbcf13d95e3ca257")]),
    "SWIFT": ("Apache-2.0", "FOUNDATION_IMAGE", [("/opt/bgow/licenses/swift-LICENSE", "770af8291f708538d8ff885a0bbc4e045cd700531741c4f99528d435c14d7f55")]),
    "TEMURIN_JDK": ("GPL-2.0-only WITH Classpath-exception-2.0", "FOUNDATION_IMAGE", [("/opt/java/openjdk/legal/java.base/LICENSE", "4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726"), ("/opt/java/openjdk/legal/java.base/ASSEMBLY_EXCEPTION", "75292f03bf23d3db7c985aecc191029b93883200721ed23ed34a2e601463df33")]),
    "TEMURIN_JDK_ANDROID": ("GPL-2.0-only WITH Classpath-exception-2.0", "ANDROID_FOUNDATION", [("/android-toolchain/jdk/legal/java.base/LICENSE", "4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726"), ("/android-toolchain/jdk/legal/java.base/ASSEMBLY_EXCEPTION", "75292f03bf23d3db7c985aecc191029b93883200721ed23ed34a2e601463df33")]),
}
EXPECTED_MOBILE_INPUTS = {
    "policy_path": ("scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json", "032fb038947956f235ec8b4336f75b4c5d219d02c17fb70337a9aae123ae0722"),
    "config_path": ("scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json", "fbdfc9cf40cd25d468e48e7b3e8028cf903322b794682f5a3a1da647431bb051"),
    "command_path": ("scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json", "67c539a503a8a5149283b552fab44732459efac11bfbad949cb7fb0b09d4f665"),
    "rule_data_path": ("scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json", "55996e209177a9a694f9faa697936a3683decb69bf40d54cdc23107edaa15f56"),
    "assessment_request_schema_path": ("packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json", "4e56c7722b0a7c482609077cf749fc51115a7c45dcc14dc341d27b6f7467e921"),
    "normalized_result_schema_path": ("packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json", "2dda8863023c8546bbc4aa53199b75cf10836bbe21f4f674ee62811a05222b0f"),
}
BUILD_IMAGES = {
    "docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6",
    "docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b",
    "docker.io/library/node@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d",
    "docker.io/library/swift@sha256:5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de",
    "quay.io/keycloak/keycloak@sha256:f9ba7b2af90db8dc749a57ca9aedca51e840cb9224441ab546a968da941da900",
}
EXPECTED_MOBSF_MANIFEST = "5707fa55cfcd20fb76ea270300741ba49116f6d5d7cbe50537eb09b4c792232a"
# The exact root npm workspace closure. BGOW-001.130 registers the
# operator-portal frontend, the PKG-TESTKIT mailbox viewer and the iOS web
# rendering package beside the build foundation, so the previously frozen
# singleton closure moves here in the same candidate.
EXPECTED_NPM_WORKSPACES = {
    "apps/ios-wallet": "@bg-open-wallet/ios-wallet",
    "apps/operator-portal": "@bg-open-wallet/operator-portal",
    "build-logic/node-foundation": "@bg-open-wallet/build-foundation",
    "packages/testkit": "@bg-open-wallet/testkit",
}
# The Go workspace modules whose resolution the sealed build performs offline,
# and the checksum files that admit it.
EXPECTED_GO_MODULES = (
    "./build-logic/go-foundation",
    "./infra/iam/spire-keymanager",
    "./services/transparency-service",
    "./services/witness-service",
)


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
    require(package.get("workspaces") == sorted(EXPECTED_NPM_WORKSPACES), "root npm workspace closure drift")
    require(package_lock.get("lockfileVersion") == 3, "npm lockfile version drift")
    packages = package_lock.get("packages")
    require(isinstance(packages, dict), "npm packages closure missing")
    require(set(packages) == {"", "node_modules/axe-core"}
            | set(EXPECTED_NPM_WORKSPACES)
            | {f"node_modules/{name}" for name in EXPECTED_NPM_WORKSPACES.values()},
            "npm dependency closure drift")
    for directory, name in EXPECTED_NPM_WORKSPACES.items():
        require(packages[directory].get("name") == name, f"npm workspace identity drift: {directory}")
        require(packages[f"node_modules/{name}"] == {"resolved": directory, "link": True},
                f"npm workspace link drift: {name}")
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
    for expected in ('androidGradlePlugin = "9.2.1"', 'gradle = "9.5.0"', 'jdk = "25.0.3+9"', 'kotlin = "2.4.0"', 'multipaz = "0.100.0"', 'node = "24.18.0"', 'npm = "11.16.0"', 'go = "1.26.4"', 'keycloak = "26.6.2"', 'keycloakJdk = "21"', 'keycloakKotlin = "2.3.10"', 'javaSpiffe = "0.8.17"'):
        require(expected in versions, f"Gradle version catalog drift: {expected}")
    wrapper_properties = (ROOT / "gradle/wrapper/gradle-wrapper.properties").read_text(encoding="utf-8")
    require("gradle-9.5.0-bin.zip" in wrapper_properties, "Gradle wrapper version drift")
    require("distributionSha256Sum=553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746" in wrapper_properties, "Gradle distribution digest drift")
    require(digest(ROOT / "gradle/wrapper/gradle-wrapper.jar") == "497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7", "Gradle wrapper JAR drift")
    go_work = (ROOT / "go.work").read_text(encoding="utf-8")
    require("toolchain go1.26.4" in go_work, "Go toolchain drift")
    for module in EXPECTED_GO_MODULES:
        require(f"\n\t{module}\n" in go_work, f"Go workspace module drift: {module}")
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
    tools = lock.get("toolchains")
    require(isinstance(tools, list), "toolchain rows missing")
    identities = [{key: row[key] for key in ("artifact_sha256", "tool_id", "version")} for row in tools]
    require(identities == EXPECTED_TOOLS, "exact fourteen toolchain identities drift")
    for row in tools:
        expression, verifier, materials = EXPECTED_LICENCES[row["tool_id"]]
        expected_licence = {"expression": expression, "materials": [{"path": path, "sha256": sha} for path, sha in materials], "verifier": verifier}
        require(row.get("licence") == expected_licence, f"{row['tool_id']} exact licence evidence drift")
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
    print("Build lock OK: current G1 owner schema, fourteen toolchains, Android foundation, and authoritative offline MobSF row.")


if __name__ == "__main__":
    main()
