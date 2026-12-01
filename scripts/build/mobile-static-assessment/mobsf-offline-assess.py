#!/usr/local/bin/python3 -I
"""Fail-closed, no-shell BGOW wrapper for the pinned local MobSF static analyzer."""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Iterable


PROFILE_ID = "onboarding-synthetic-v1"
OVERLAY = "SYNTHETIC_E2E_V1"
# Exact SHA-256 of the tracked baseline/versions.lock this image was built for.
# The image carries no copy of that file, so this stays a frozen binding: it is
# re-derived whenever the tracked canon bytes change, never widened.
ACCEPTED_BASELINE_VERSIONS_LOCK_SHA256 = (
    "bed14270f5423c62769d8dcb5d3e3bec210c4f6a45573a99dd4a594d74d88e2b"
)
WORK_ROOT = Path("/work/bgow-mobsf")
MOBSF_ROOT = Path("/home/mobsf/Mobile-Security-Framework-MobSF")
EMBEDDED_COMMAND = Path("/opt/bgow/contracts/mobsf-command-v1.jcs.json")
EMBEDDED_REQUEST_SCHEMA = Path("/opt/bgow/contracts/mobile-static-assessment-request-v1.schema.json")
EMBEDDED_RESULT_SCHEMA = Path("/opt/bgow/contracts/mobile-static-assessment-result-v1.schema.json")
EMBEDDED_ANDROID_QUALIFICATION_SCHEMA = Path("/opt/bgow/contracts/android-qualification-v1.schema.json")
EMBEDDED_IOS_QUALIFICATION_SCHEMA = Path("/opt/bgow/contracts/apple-development-signing-v1.schema.json")
PYTHON = "/usr/local/bin/python3"
GUNICORN = "/usr/local/bin/gunicorn"
MOBSF_PATH = "/jdk-22.0.2/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
JSON_SAFE_INTEGER = 9007199254740991
MAX_TRUSTED_TIME_PROOF_BYTES = 16384
TERM_TIMEOUT_SECONDS = 10
KILL_TIMEOUT_SECONDS = 5
PROCESS_GROUP_POLL_SECONDS = 0.05
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{22}$")
TIME_PATTERN = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:[0-2][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$")
SAFE_PATH_PATTERN = re.compile(r"^(?:|[A-Za-z0-9._/-]+)$")
STATIC_TOOL_FIELDS = (
    "tool_id", "version", "container_manifest_sha256", "policy_path", "policy_sha256",
    "config_path", "config_sha256", "command_path", "command_sha256", "rule_data_path",
    "rule_data_sha256", "assessment_request_schema_path", "assessment_request_schema_sha256",
    "normalized_result_schema_path", "normalized_result_schema_sha256",
)
REQUEST_FIELDS = (
    "schema_version", "profile_id", "execution_overlay", "run_id", "platform", "artifact_id",
    "artifact_filename", "artifact_sha256", "qualification_lock_sha256", "toolchains_lock_sha256",
    "assessed_at", "trusted_time_proof_jws_sha256",
)
PLATFORM_ARTIFACTS = {
    "ANDROID": {"android-verifier-apk": ".apk", "android-wallet-apk": ".apk"},
    "IOS": {"ios-wallet-physical-ipa": ".ipa"},
}
SEVERITY_MAPPING = {
    "critical": "CRITICAL", "high": "HIGH", "info": "INFO", "informational": "INFO",
    "low": "LOW", "medium": "MEDIUM", "secure": "INFO", "warning": "MEDIUM",
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
REDACTION_RULES = (
    "ABSOLUTE_RUNNER_PATH", "CREDENTIAL_OR_TOKEN", "ENVIRONMENT_DUMP",
    "HOLDER_OR_BUSINESS_IDENTIFIER", "PRIVATE_KEY_OR_PROFILE_BYTES", "RAW_DEVICE_IDENTIFIER",
)
FINDING_SECTIONS = {
    "android_api", "api", "ats_analysis", "binary_analysis", "code_analysis", "dylib_analysis",
    "file_analysis", "ios_api", "macho_analysis", "manifest_analysis", "niap", "perm_mappings",
    "permissions", "quark", "behaviour", "findings",
}
RULE_FILE_HASHES = {
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/MalwareAnalyzer/views/android/rules/behaviour_rules.yaml": "d2ada23584657174a1ad854a3d37e9fcd7482979f29a1c856b366b0e15e16a11",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/android/rules/android_apis.yaml": "f8a59d2bf5d1ee7d01504ab36ac43b04a1b2b548b3776c94a8b398ead2ebc3f3",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/android/rules/android_niap.yaml": "03b8d77a8d74363f2f687621418faa6d16aedbe2e93dc4b16b926bd87bba13a5",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/android/rules/android_permissions.yaml": "f90a50aafc0c536e8017bf85d4829d8cf1fb17e7072887b11bdc6723e96a62db",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml": "e8da9812fb96f52772beaa367a06ffda7f47623050053474224556a2406e9b3a",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/ios/rules/ios_apis.yaml": "b01f5df22f1ad82ba4c0c5d12c5c6724e105527b4418b00e4747e0e51acc6ec3",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/ios/rules/objective_c_rules.yaml": "6fc85ac7fd9fd6e2d9480ca1910aa3510a23625db7561ca6f1fd7432f1a51124",
    "home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/views/ios/rules/swift_rules.yaml": "f5946465bc3df2e7be8a92ba01d2339268c0f5072577966c47d5f6eb6842f5fb",
}
ACCEPTED_ANDROID_FOUNDATION_SHA256 = (
    "9957f4b423fdbf0b57112c497759e026dbcc53c41ccc3b20597d48a0ae3b5b9e"
)
EXPECTED_TOOLCHAINS = [
    {"artifact_sha256": "ca5903a236a19a54a883a8695958d8516f9e39cc333bd1e3077f92ae38271cd6", "licence": {"expression": "Apache-2.0", "materials": [{"path": "maven:org/jetbrains/kotlin/kotlin-gradle-plugin/2.4.0/kotlin-gradle-plugin-2.4.0-gradle813.jar!/META-INF/LICENSE", "sha256": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"}, {"path": "maven:org/jetbrains/kotlin/kotlin-gradle-plugin/2.4.0/kotlin-gradle-plugin-2.4.0-gradle813.jar!/META-INF/NOTICE.txt", "sha256": "28a309fd415da6e802ecf85061a451f7ac4353f3610f2982f7af29e9d1529289"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID", "version": "2.4.0"},
    {"artifact_sha256": "01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/build-tools/37.0.0/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_BUILD_TOOLS", "version": "37.0.0"},
    {"artifact_sha256": "0877a1d048fe4a24efe2eff536ca4223f7adeb58648bb81909d33c446918cfa8", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/cmdline-tools/latest/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_CMDLINE_TOOLS", "version": "23.0"},
    {"artifact_sha256": "95771e0ae431897b2a4bd2d97fa095f29a8b0624a7b216baf529f9306161c266", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/emulator/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_EMULATOR", "version": "37.1.11"},
    {"artifact_sha256": "840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/platforms/android-37.0/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_PLATFORM", "version": "37.0.2"},
    {"artifact_sha256": "d230f13842f60f782a8645f9c813f8f845bf36089ea7289f28c48f17979313f1", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/platform-tools/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_PLATFORM_TOOLS", "version": "37.0.1"},
    {"artifact_sha256": "43f1d4eadf9117a505bbd815704ac5d9aaf4c7ce61c9d99f66305245ce00a191", "licence": {"expression": "Android-SDK-License", "materials": [{"path": "/android-toolchain/sdk/system-images/android-37.0/google_apis/x86_64/package.xml#license:android-sdk-license", "sha256": "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "ANDROID_SYSTEM_IMAGE", "version": "37.0.6"},
    {"artifact_sha256": "b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b", "licence": {"expression": "BSD-3-Clause", "materials": [{"path": "/usr/local/go/LICENSE", "sha256": "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "GO", "version": "1.26.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "licence": {"expression": "Apache-2.0", "materials": [{"path": "/opt/gradle/LICENSE", "sha256": "cf234c4188d773406f640bf89be680d9288f40ff96901c70d643fcea96ad46df"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "GRADLE", "version": "9.5.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "licence": {"expression": "MIT", "materials": [{"path": "/opt/bgow/licenses/node-LICENSE", "sha256": "148eacf7863ef4329224a29398623077200a27194aa075569faf4a0a85566ca5"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "NODE", "version": "24.18.0"},
    {"artifact_sha256": "6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d", "licence": {"expression": "Artistic-2.0", "materials": [{"path": "/usr/local/lib/node_modules/npm/LICENSE", "sha256": "7610d223851f421d315df5e77974f1c68a04b97e02060e5bbbcf13d95e3ca257"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "NPM", "version": "11.16.0"},
    {"artifact_sha256": "5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de", "licence": {"expression": "Apache-2.0", "materials": [{"path": "/opt/bgow/licenses/swift-LICENSE", "sha256": "770af8291f708538d8ff885a0bbc4e045cd700531741c4f99528d435c14d7f55"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "SWIFT", "version": "6.2.4"},
    {"artifact_sha256": "03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6", "licence": {"expression": "GPL-2.0-only WITH Classpath-exception-2.0", "materials": [{"path": "/opt/java/openjdk/legal/java.base/LICENSE", "sha256": "4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726"}, {"path": "/opt/java/openjdk/legal/java.base/ASSEMBLY_EXCEPTION", "sha256": "75292f03bf23d3db7c985aecc191029b93883200721ed23ed34a2e601463df33"}], "verifier": "FOUNDATION_IMAGE"}, "tool_id": "TEMURIN_JDK", "version": "25.0.3.9"},
    {"artifact_sha256": "ce79869e1307ed8ee1e2baa86a412b1eb5b75d10a01006d788a6f968bcfaee94", "licence": {"expression": "GPL-2.0-only WITH Classpath-exception-2.0", "materials": [{"path": "/android-toolchain/jdk/legal/java.base/LICENSE", "sha256": "4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726"}, {"path": "/android-toolchain/jdk/legal/java.base/ASSEMBLY_EXCEPTION", "sha256": "75292f03bf23d3db7c985aecc191029b93883200721ed23ed34a2e601463df33"}], "verifier": "ANDROID_FOUNDATION"}, "tool_id": "TEMURIN_JDK_ANDROID", "version": "21.0.12.1.1"},
]


class AssessmentError(ValueError):
    """An assessment input, tool, or result violated the closed profile."""


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, child in pairs:
        if key in value:
            raise AssessmentError(f"duplicate JSON member: {key}")
        value[key] = child
    return value


def parse_json(raw: bytes, *, jcs: bool, label: str) -> dict[str, object]:
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssessmentError(f"{label} has a prohibited BOM")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=strict_object,
            parse_float=lambda item: (_ for _ in ()).throw(AssessmentError(f"floating-point JSON value: {item}")),
            parse_constant=lambda item: (_ for _ in ()).throw(AssessmentError(f"non-finite JSON value: {item}")),
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise AssessmentError(f"{label} is invalid JSON: {error}") from error
    if not isinstance(value, dict):
        raise AssessmentError(f"{label} must be a JSON object")
    if jcs and raw != canonical_bytes(value):
        raise AssessmentError(f"{label} is not exact RFC-8785 JCS bytes")
    return value


def validate_schema_instance(value: object, schema: object, label: str) -> None:
    """Validate the closed subset used by the four generated G1 schemas.

    The image intentionally carries no separately mutable schema-validator
    dependency. Unknown validation keywords fail closed instead of being
    silently ignored.
    """
    if not isinstance(schema, dict):
        raise AssessmentError(f"{label} schema node is not an object")
    supported = {
        "$id", "$schema", "type", "const", "enum", "pattern", "minimum", "maximum",
        "minLength", "maxLength", "minItems", "maxItems", "uniqueItems", "properties",
        "required", "additionalProperties", "items",
    }
    unknown = [key for key in schema if key not in supported and not key.startswith("x-bgow-")]
    if unknown:
        raise AssessmentError(f"{label} schema contains unsupported keyword(s): {sorted(unknown)}")
    expected_type = schema.get("type")
    type_matches = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "null": value is None,
    }
    if expected_type is not None:
        if expected_type not in type_matches or not type_matches[expected_type]:
            raise AssessmentError(f"{label} does not match schema type {expected_type}")
    if "const" in schema and value != schema["const"]:
        raise AssessmentError(f"{label} does not match schema const")
    if "enum" in schema and value not in schema["enum"]:
        raise AssessmentError(f"{label} does not match schema enum")
    if isinstance(value, str):
        pattern = schema.get("pattern")
        if pattern is not None and (not isinstance(pattern, str) or re.search(pattern, value) is None):
            raise AssessmentError(f"{label} does not match schema pattern")
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise AssessmentError(f"{label} is shorter than schema minimum")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise AssessmentError(f"{label} is longer than schema maximum")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise AssessmentError(f"{label} is below schema minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise AssessmentError(f"{label} is above schema maximum")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise AssessmentError(f"{label} has fewer than the schema minimum items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise AssessmentError(f"{label} has more than the schema maximum items")
        if schema.get("uniqueItems") and len({canonical_bytes(item) for item in value}) != len(value):
            raise AssessmentError(f"{label} schema requires unique items")
        if "items" in schema:
            for index, item in enumerate(value):
                validate_schema_instance(item, schema["items"], f"{label}[{index}]")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, dict) or not isinstance(required, list):
            raise AssessmentError(f"{label} schema object constraints are invalid")
        missing = [key for key in required if key not in value]
        if missing:
            raise AssessmentError(f"{label} is missing schema fields: {missing}")
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(properties))
            if extra:
                raise AssessmentError(f"{label} has schema-unknown fields: {extra}")
        for key, item in value.items():
            if key in properties:
                validate_schema_instance(item, properties[key], f"{label}.{key}")


def load_embedded_schema(path: Path, label: str, maximum_bytes: int = 4194304) -> tuple[dict[str, object], bytes]:
    raw = require_regular(path, maximum_bytes=maximum_bytes)
    return parse_json(raw, jcs=False, label=label), raw


def require_regular(path: Path, *, maximum_bytes: int | None = None) -> bytes:
    try:
        status = path.lstat()
    except OSError as error:
        raise AssessmentError(f"required input is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise AssessmentError(f"input is a symlink or non-regular file: {path}")
    if maximum_bytes is not None and status.st_size > maximum_bytes:
        raise AssessmentError(f"input exceeds its byte limit: {path}")
    try:
        return path.read_bytes()
    except OSError as error:
        raise AssessmentError(f"cannot read required input: {path}: {error}") from error


def file_sha256(path: Path, maximum_bytes: int | None = None) -> tuple[str, int]:
    try:
        status = path.lstat()
    except OSError as error:
        raise AssessmentError(f"cannot stat input: {path}: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise AssessmentError(f"input is not a regular non-symlink file: {path}")
    if maximum_bytes is not None and status.st_size > maximum_bytes:
        raise AssessmentError(f"input exceeds its byte limit: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest(), status.st_size


def load_jcs(path: Path, label: str, maximum_bytes: int) -> tuple[dict[str, object], bytes]:
    raw = require_regular(path, maximum_bytes=maximum_bytes)
    return parse_json(raw, jcs=True, label=label), raw


def exact_fields(value: dict[str, object], fields: Iterable[str], label: str) -> None:
    expected = set(fields)
    if set(value) != expected:
        raise AssessmentError(f"{label} exact fields drift; missing={sorted(expected-set(value))}, unknown={sorted(set(value)-expected)}")


def require_digest(value: object, label: str) -> str:
    if not isinstance(value, str) or SHA256_PATTERN.fullmatch(value) is None:
        raise AssessmentError(f"{label} is not a lowercase SHA-256")
    return value


def validate_static_tool(row: object, label: str) -> dict[str, object]:
    if not isinstance(row, dict):
        raise AssessmentError(f"{label} must be an object")
    exact_fields(row, STATIC_TOOL_FIELDS, label)
    if row.get("tool_id") != "MOBSF" or not isinstance(row.get("version"), str) or re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", row["version"]) is None:
        raise AssessmentError(f"{label} tool identity/version drift")
    for field in STATIC_TOOL_FIELDS:
        if field.endswith("_sha256"):
            require_digest(row.get(field), f"{label}.{field}")
    fixed_paths = {
        "policy_path": "scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json",
        "config_path": "scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json",
        "command_path": "scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json",
        "rule_data_path": "scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json",
        "assessment_request_schema_path": "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json",
        "normalized_result_schema_path": "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json",
    }
    if any(row.get(key) != expected for key, expected in fixed_paths.items()):
        raise AssessmentError(f"{label} fixed path drift")
    return row


def validate_request(value: dict[str, object]) -> None:
    exact_fields(value, REQUEST_FIELDS, "assessment request")
    if value.get("schema_version") != 1 or isinstance(value.get("schema_version"), bool):
        raise AssessmentError("assessment request schema_version drift")
    if value.get("profile_id") != PROFILE_ID or value.get("execution_overlay") != OVERLAY:
        raise AssessmentError("assessment request profile/overlay drift")
    if not isinstance(value.get("run_id"), str) or RUN_ID_PATTERN.fullmatch(value["run_id"]) is None:
        raise AssessmentError("assessment request run_id drift")
    platform = value.get("platform")
    artifact_id = value.get("artifact_id")
    if platform not in PLATFORM_ARTIFACTS or artifact_id not in PLATFORM_ARTIFACTS[platform]:
        raise AssessmentError("assessment request platform/artifact allowlist drift")
    expected_filename = f"{artifact_id}{PLATFORM_ARTIFACTS[platform][artifact_id]}"
    if value.get("artifact_filename") != expected_filename:
        raise AssessmentError("assessment request filename does not equal the exact artifact id plus extension")
    for field in ("artifact_sha256", "qualification_lock_sha256", "toolchains_lock_sha256", "trusted_time_proof_jws_sha256"):
        require_digest(value.get(field), f"assessment request.{field}")
    parse_utc_second(value.get("assessed_at"), "assessment request assessed_at")


def validate_policy(policy: dict[str, object]) -> None:
    exact_fields(policy, ("schema_version", "policy_id", "profile_id", "execution_overlay", "fail_thresholds", "allowlist", "evidence_redaction"), "policy")
    expected = {
        "schema_version": 1, "policy_id": "SYNTHETIC_MOBILE_STATIC_V1", "profile_id": PROFILE_ID,
        "execution_overlay": OVERLAY, "fail_thresholds": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNKNOWN": 0},
        "allowlist": [], "evidence_redaction": list(REDACTION_RULES),
    }
    if policy != expected:
        raise AssessmentError("MobSF policy differs from the exact zero-allowlist profile")


def validate_config(config: dict[str, object], rules: dict[str, object]) -> None:
    exact_fields(config, ("schema_version", "config_id", "platform_artifacts", "severity_mapping", "enabled_check_ids", "disabled_check_ids", "limits"), "config")
    if config.get("schema_version") != 1 or config.get("config_id") != "SYNTHETIC_MOBSF_OFFLINE_V1":
        raise AssessmentError("MobSF config identity drift")
    expected_artifacts = [
        {"platform": "ANDROID", "artifact_ids": ["android-verifier-apk", "android-wallet-apk"], "filename_extension": ".apk"},
        {"platform": "IOS", "artifact_ids": ["ios-wallet-physical-ipa"], "filename_extension": ".ipa"},
    ]
    expected_mapping = [{"raw_severity": key, "normalized_severity": value} for key, value in sorted(SEVERITY_MAPPING.items())]
    expected_limits = {
        "maximum_artifact_bytes": 4294967296, "maximum_raw_report_bytes": 67108864,
        "maximum_normalized_result_bytes": 4194304, "maximum_findings": 100000, "timeout_seconds": 1800,
    }
    rule_rows = rules.get("rules")
    if not isinstance(rule_rows, list):
        raise AssessmentError("rule inventory rules must be an array")
    ids = [row.get("rule_id") for row in rule_rows if isinstance(row, dict)]
    if config.get("platform_artifacts") != expected_artifacts or config.get("severity_mapping") != expected_mapping:
        raise AssessmentError("MobSF config artifact/severity mapping drift")
    if config.get("enabled_check_ids") != ids or config.get("disabled_check_ids") != [] or config.get("limits") != expected_limits:
        raise AssessmentError("MobSF config rule activation or limits drift")


def normalized_repo_path(value: object, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not value and not allow_empty) or unicodedata.normalize("NFC", value) != value:
        raise AssessmentError(f"{label} is not a nonempty NFC path")
    if SAFE_PATH_PATTERN.fullmatch(value) is None or "\\" in value or "//" in value or value.startswith("/") or value.startswith("./"):
        raise AssessmentError(f"{label} is not a normalized relative POSIX path")
    if any(part in {"", ".", ".."} for part in PurePosixPath(value).parts) and value:
        raise AssessmentError(f"{label} contains a prohibited path segment")
    return value


def validate_rules(rules: dict[str, object]) -> None:
    exact_fields(rules, ("schema_version", "rule_data_id", "files", "rules"), "rule data")
    if rules.get("schema_version") != 1 or rules.get("rule_data_id") != "MOBSF_PINNED_RULE_INVENTORY_V1":
        raise AssessmentError("MobSF rule inventory identity drift")
    files = rules.get("files")
    rows = rules.get("rules")
    if not isinstance(files, list) or not isinstance(rows, list) or len(files) != 8 or len(rows) != 715:
        raise AssessmentError("MobSF rule inventory must contain exactly 8 files and 715 rules")
    file_paths: list[str] = []
    for row in files:
        if not isinstance(row, dict) or set(row) != {"path", "sha256"}:
            raise AssessmentError("invalid MobSF rule file row")
        path = normalized_repo_path(row.get("path"), "rule file path")
        digest = require_digest(row.get("sha256"), "rule file digest")
        if RULE_FILE_HASHES.get(path) != digest:
            raise AssessmentError(f"unrecognized or changed MobSF rule file: {path}")
        rootfs_path = Path("/") / path
        actual, _ = file_sha256(rootfs_path)
        if actual != digest:
            raise AssessmentError(f"pinned MobSF rootfs rule bytes drift: {path}")
        file_paths.append(path)
    if file_paths != sorted(set(file_paths)) or set(file_paths) != set(RULE_FILE_HASHES):
        raise AssessmentError("MobSF rule file set/order drift")
    rule_ids: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"rule_id", "platforms", "source_path", "raw_severity", "normalized_severity"}:
            raise AssessmentError("invalid MobSF rule row")
        identifier = row.get("rule_id")
        if not isinstance(identifier, str) or not 1 <= len(identifier) <= 128 or any(ord(char) < 33 or ord(char) > 126 for char in identifier):
            raise AssessmentError("invalid MobSF rule id")
        platforms = row.get("platforms")
        if not isinstance(platforms, list) or not platforms or platforms != sorted(set(platforms)) or not set(platforms).issubset({"ANDROID", "IOS"}):
            raise AssessmentError(f"invalid MobSF rule platforms: {identifier}")
        if row.get("source_path") not in set(file_paths):
            raise AssessmentError(f"MobSF rule source path is not pinned: {identifier}")
        raw = row.get("raw_severity")
        normalized = row.get("normalized_severity")
        if not isinstance(raw, str) or normalized != SEVERITY_MAPPING.get(raw, "UNKNOWN"):
            raise AssessmentError(f"MobSF rule severity mapping drift: {identifier}")
        rule_ids.append(identifier)
    if rule_ids != sorted(set(rule_ids)):
        raise AssessmentError("MobSF rule ids are not sorted unique")


def validate_lock_and_inputs(
    request: dict[str, object], request_raw: bytes, qualification: dict[str, object], qualification_raw: bytes,
    toolchains: dict[str, object], toolchains_raw: bytes, proof_raw: bytes, artifact: Path,
    policy: dict[str, object], policy_raw: bytes, config: dict[str, object], config_raw: bytes,
    rules: dict[str, object], rules_raw: bytes, request_schema: dict[str, object],
    request_schema_raw: bytes, result_schema_raw: bytes,
    qualification_schemas: dict[str, dict[str, object]],
) -> dict[str, object]:
    validate_request(request)
    validate_schema_instance(request, request_schema, "assessment request")
    validate_policy(policy)
    validate_rules(rules)
    validate_config(config, rules)
    exact_fields(toolchains, ("schema_version", "profile_id", "execution_overlay", "owner_task", "status", "baseline_versions_lock_sha256", "toolchains", "mobile_static_assessment", "android_foundation"), "toolchains lock")
    if toolchains.get("schema_version") != 1 or toolchains.get("profile_id") != PROFILE_ID or toolchains.get("execution_overlay") != OVERLAY or toolchains.get("owner_task") != "BGOW-001.02" or toolchains.get("status") != "ACCEPTED_FOUNDATION_INPUT":
        raise AssessmentError("toolchains lock common owner header drift")
    require_digest(toolchains.get("baseline_versions_lock_sha256"), "toolchains baseline digest")
    if toolchains.get("baseline_versions_lock_sha256") != ACCEPTED_BASELINE_VERSIONS_LOCK_SHA256:
        raise AssessmentError("toolchains baseline digest differs from the accepted baseline/versions.lock")
    if toolchains.get("toolchains") != EXPECTED_TOOLCHAINS:
        raise AssessmentError("toolchains lock rows differ from the exact accepted G1 toolchain set")
    android_foundation = toolchains.get("android_foundation")
    if not isinstance(android_foundation, dict) or sha256_bytes(canonical_bytes(android_foundation)) != ACCEPTED_ANDROID_FOUNDATION_SHA256:
        raise AssessmentError("toolchains lock android_foundation differs from the exact accepted G1 foundation lock")
    static_tool = validate_static_tool(toolchains.get("mobile_static_assessment"), "toolchains mobile_static_assessment")
    if sha256_bytes(toolchains_raw) != request["toolchains_lock_sha256"]:
        raise AssessmentError("request toolchains lock digest mismatch")
    if sha256_bytes(qualification_raw) != request["qualification_lock_sha256"]:
        raise AssessmentError("request qualification lock digest mismatch")
    if sha256_bytes(proof_raw) != request["trusted_time_proof_jws_sha256"]:
        raise AssessmentError("request trusted-time proof digest mismatch")
    artifact_digest, _ = file_sha256(artifact, config["limits"]["maximum_artifact_bytes"])
    if artifact_digest != request["artifact_sha256"]:
        raise AssessmentError("request artifact digest mismatch")
    qualification_schema = qualification_schemas[request["platform"]]
    validate_schema_instance(qualification, qualification_schema, f"{request['platform']} qualification lock")
    if qualification.get("run_id") != request["run_id"] or qualification.get("toolchains_lock_sha256") != request["toolchains_lock_sha256"]:
        raise AssessmentError("qualification lock run/toolchains binding mismatch")
    if qualification.get("baseline_versions_lock_sha256") != toolchains["baseline_versions_lock_sha256"]:
        raise AssessmentError("qualification/toolchains baseline binding mismatch")
    qualification_tool = validate_static_tool(qualification.get("static_assessment_tool"), "qualification static_assessment_tool")
    if canonical_bytes(qualification_tool) != canonical_bytes(static_tool):
        raise AssessmentError("qualification and toolchains MobSF rows are not byte-identical")
    embedded = {
        "policy_sha256": policy_raw,
        "config_sha256": config_raw,
        "rule_data_sha256": rules_raw,
        "command_sha256": require_regular(EMBEDDED_COMMAND, maximum_bytes=262144),
        "assessment_request_schema_sha256": request_schema_raw,
        "normalized_result_schema_sha256": result_schema_raw,
    }
    for field, raw in embedded.items():
        if sha256_bytes(raw) != static_tool[field]:
            raise AssessmentError(f"authoritative MobSF {field} binding mismatch")
    validate_trusted_time(proof_raw, request)
    return static_tool


def decode_base64url(value: str, label: str) -> bytes:
    if not value or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None or "=" in value:
        raise AssessmentError(f"{label} is not unpadded base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except ValueError as error:
        raise AssessmentError(f"{label} is invalid base64url") from error
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise AssessmentError(f"{label} is not canonical base64url")
    return decoded


def parse_utc_second(value: object, label: str) -> datetime:
    if not isinstance(value, str) or TIME_PATTERN.fullmatch(value) is None:
        raise AssessmentError(f"{label} is not an RFC3339 UTC second")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise AssessmentError(f"{label} is not a real UTC date/time") from error


def validate_trusted_time(proof_raw: bytes, request: dict[str, object]) -> None:
    """Validate the exact pre-admitted proof shape and request binding.

    G1's nine-mount command deliberately has no trust-key input. Therefore the
    qualification orchestrator must cryptographically verify the current signer
    and key history before admission, and the final evidence producer repeats
    that verification. This wrapper still rejects every non-canonical wire,
    header, P1363/high-S, payload, freshness, or request-binding deviation; it
    does not pretend that structural validation is signature verification.
    """
    try:
        compact = proof_raw.decode("ascii")
    except UnicodeError as error:
        raise AssessmentError("trusted-time proof is not compact-JWS ASCII") from error
    parts = compact.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise AssessmentError("trusted-time proof is not a three-part compact JWS")
    header = parse_json(decode_base64url(parts[0], "JWS header"), jcs=True, label="JWS header")
    payload = parse_json(decode_base64url(parts[1], "JWS payload"), jcs=True, label="JWS payload")
    signature = decode_base64url(parts[2], "JWS signature")
    exact_fields(header, ("alg", "kid", "typ"), "JWS protected header")
    exact_fields(payload, ("profile_id", "run_id", "client_challenge", "anchor_sequence", "anchor_digest", "server_time", "expires_at"), "JWS payload")
    if header.get("typ") != "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws" or header.get("alg") != "ES256":
        raise AssessmentError("trusted-time proof protected header drift")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.startswith("trusted-time-signer."):
        raise AssessmentError("trusted-time proof signer key-version id drift")
    key_thumbprint = kid.removeprefix("trusted-time-signer.")
    if len(key_thumbprint) != 43 or len(decode_base64url(key_thumbprint, "JWS kid thumbprint")) != 32:
        raise AssessmentError("trusted-time proof signer key-version id drift")
    if len(signature) != 64:
        raise AssessmentError("trusted-time proof signature is not 64-byte P1363")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        raise AssessmentError("trusted-time proof signature has invalid scalar or high-S")
    if payload.get("profile_id") != PROFILE_ID or payload.get("run_id") != request["run_id"] or payload.get("server_time") != request["assessed_at"]:
        raise AssessmentError("trusted-time proof profile/run/server-time mismatch")
    challenge = payload.get("client_challenge")
    if not isinstance(challenge, str) or len(decode_base64url(challenge, "trusted-time client challenge")) != 32:
        raise AssessmentError("trusted-time proof challenge is not exactly 32 octets")
    sequence = payload.get("anchor_sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 <= sequence <= JSON_SAFE_INTEGER:
        raise AssessmentError("trusted-time proof anchor sequence drift")
    require_digest(payload.get("anchor_digest"), "trusted-time proof anchor digest")
    server_time = parse_utc_second(payload.get("server_time"), "trusted-time proof server_time")
    expires_at = parse_utc_second(payload.get("expires_at"), "trusted-time proof expires_at")
    if expires_at != server_time + timedelta(seconds=60):
        raise AssessmentError("trusted-time proof expiry is not exactly server_time plus 60 seconds")


def safe_output_directory(output: Path) -> Path:
    parent = output.parent
    try:
        status = parent.lstat()
    except OSError as error:
        raise AssessmentError(f"output directory is unavailable: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise AssessmentError("output parent is not a regular directory")
    if any(parent.iterdir()):
        raise AssessmentError("result directory must be empty")
    if output.name != "result.json":
        raise AssessmentError("output path must end with exact result.json")
    return parent / "redaction-evidence.jcs.json"


def copy_artifact_to_tmpfs(source: Path, filename: str, expected_sha256: str) -> Path:
    target_dir = WORK_ROOT / "input"
    target_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    target = target_dir / filename
    digest = hashlib.sha256()
    with source.open("rb") as input_stream, target.open("xb") as output_stream:
        for chunk in iter(lambda: input_stream.read(1024 * 1024), b""):
            digest.update(chunk)
            output_stream.write(chunk)
        output_stream.flush()
        os.fsync(output_stream.fileno())
    os.chmod(target, 0o400)
    if digest.hexdigest() != expected_sha256:
        raise AssessmentError("tmpfs artifact copy digest mismatch")
    return target


def sanitized_mobsf_environment(home: Path, timeout_seconds: int) -> tuple[dict[str, str], str]:
    api_key = secrets.token_urlsafe(48)
    secret_key = secrets.token_urlsafe(64)
    allowed = {
        "PATH": MOBSF_PATH, "JAVA_HOME": "/jdk-22.0.2", "LANG": "en_US.UTF-8",
        "LANGUAGE": "en_US:en", "LC_ALL": "en_US.UTF-8", "TZ": "UTC",
        "MOBSF_PLATFORM": "docker", "MOBSF_ADB_BINARY": "/usr/bin/adb",
        "HOME": str(WORK_ROOT), "MOBSF_HOME_DIR": str(home), "MOBSF_API_KEY": api_key,
        "MOBSF_SECRET_KEY": secret_key, "MOBSF_API_ONLY": "1", "MOBSF_ASYNC_ANALYSIS": "0",
        "MOBSF_MULTIPROCESSING": "thread", "MOBSF_NIAP_ENABLED": "1", "MOBSF_PERM_MAPPING_ENABLED": "1",
        "MOBSF_DOMAIN_MALWARE_SCAN": "", "MOBSF_APKID_ENABLED": "", "MOBSF_VT_ENABLED": "",
        "MOBSF_VT_UPLOAD": "", "MOBSF_UPSTREAM_PROXY_ENABLED": "", "MOBSF_DISABLE_AUTHENTICATION": "",
        "MOBSF_SAST_TIMEOUT": str(timeout_seconds), "MOBSF_JADX_TIMEOUT": str(timeout_seconds),
        "MOBSF_BINARY_ANALYSIS_TIMEOUT": str(timeout_seconds), "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1", "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
    }
    return allowed, api_key


def run_checked(command: list[str], *, environment: dict[str, str], timeout: int) -> None:
    result = subprocess.run(
        command, cwd=MOBSF_ROOT, env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
    )
    if result.returncode != 0:
        raise AssessmentError(f"local MobSF initialization failed with status {result.returncode}")


def start_mobsf(timeout_seconds: int) -> tuple[subprocess.Popen[bytes], str]:
    home = WORK_ROOT / "home"
    home.mkdir(parents=True, mode=0o700, exist_ok=False)
    environment, api_key = sanitized_mobsf_environment(home, timeout_seconds)
    run_checked([PYTHON, "manage.py", "migrate", "--run-syncdb", "--noinput"], environment=environment, timeout=min(timeout_seconds, 300))
    process = subprocess.Popen(
        [GUNICORN, "-b", "127.0.0.1:8000", "mobsf.MobSF.wsgi:application", "--workers=1", "--threads=2",
         f"--timeout={timeout_seconds}", "--worker-tmp-dir=/work", "--log-level=critical", "--access-logfile=/dev/null", "--error-logfile=/dev/null"],
        cwd=MOBSF_ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        deadline = time.monotonic() + min(timeout_seconds, 120)
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssessmentError("local MobSF exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", 8000), timeout=1):
                    return process, api_key
            except OSError:
                time.sleep(0.2)
        raise AssessmentError("local MobSF startup timed out")
    except Exception as startup_error:
        try:
            stop_process(process)
        except Exception as cleanup_error:
            raise AssessmentError(
                f"local MobSF startup failed and process cleanup was not confirmed: {cleanup_error}"
            ) from startup_error
        raise


def process_group_exists(process_group_id: int) -> bool:
    try:
        os.killpg(process_group_id, 0)
    except ProcessLookupError:
        return False
    except OSError as error:
        raise AssessmentError(
            f"cannot verify MobSF process group {process_group_id}: {error}"
        ) from error
    return True


def wait_for_process_group_exit(
    process: subprocess.Popen[bytes], timeout_seconds: int,
) -> bool:
    deadline = time.monotonic() + timeout_seconds
    try:
        process.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return False
    while process_group_exists(process.pid):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(PROCESS_GROUP_POLL_SECONDS, remaining))
    return True


def stop_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None:
        return

    failures: list[str] = []
    if process.poll() is not None:
        try:
            if not process_group_exists(process.pid):
                return
        except AssessmentError as error:
            failures.append(str(error))

    for signal_value, timeout_seconds, label in (
        (signal.SIGTERM, TERM_TIMEOUT_SECONDS, "SIGTERM"),
        (signal.SIGKILL, KILL_TIMEOUT_SECONDS, "SIGKILL"),
    ):
        try:
            os.killpg(process.pid, signal_value)
        except ProcessLookupError:
            pass
        except OSError as error:
            failures.append(f"{label} failed: {error}")
        try:
            if wait_for_process_group_exit(process, timeout_seconds):
                return
        except (AssessmentError, OSError, subprocess.SubprocessError) as error:
            failures.append(f"{label} exit verification failed: {error}")
        failures.append(f"{label} did not produce a confirmed process-group exit")

    detail = "; ".join(failures)
    raise AssessmentError(
        f"MobSF process-group exit was not confirmed after bounded SIGTERM/SIGKILL: {detail}"
    )


def remove_work_root_checked() -> None:
    failures: list[str] = []
    try:
        shutil.rmtree(WORK_ROOT)
    except FileNotFoundError:
        pass
    except OSError as error:
        failures.append(f"WORK_ROOT deletion failed: {error}")
    try:
        WORK_ROOT.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        failures.append(f"WORK_ROOT absence verification failed: {error}")
    else:
        failures.append("WORK_ROOT still exists after deletion")
    if failures:
        raise AssessmentError("; ".join(failures))


def cleanup_runtime(process: subprocess.Popen[bytes] | None) -> None:
    failures: list[str] = []
    first_error: Exception | None = None
    try:
        stop_process(process)
    except Exception as error:
        first_error = error
        failures.append(f"process termination: {error}")
    try:
        remove_work_root_checked()
    except Exception as error:
        if first_error is None:
            first_error = error
        failures.append(f"work-root deletion: {error}")
    if failures:
        cleanup_error = AssessmentError(
            "MobSF runtime cleanup failed: " + "; ".join(failures)
        )
        if first_error is not None:
            raise cleanup_error from first_error
        raise cleanup_error


def bounded_response(response: http.client.HTTPResponse, maximum: int) -> bytes:
    raw = response.read(maximum + 1)
    if len(raw) > maximum:
        raise AssessmentError("MobSF response exceeds the raw report byte limit")
    if response.status != 200:
        raise AssessmentError(f"MobSF local API failed with HTTP {response.status}")
    return raw


def upload_artifact(path: Path, filename: str, api_key: str, maximum_raw: int, timeout: int) -> dict[str, object]:
    boundary = "bgow-" + secrets.token_hex(24)
    prefix = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("ascii")
    suffix = f"\r\n--{boundary}--\r\n".encode("ascii")
    size = path.stat().st_size
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=timeout)
    try:
        connection.putrequest("POST", "/api/v1/upload", skip_accept_encoding=True)
        connection.putheader("Authorization", api_key)
        connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        connection.putheader("Content-Length", str(len(prefix) + size + len(suffix)))
        connection.endheaders()
        connection.send(prefix)
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                connection.send(chunk)
        connection.send(suffix)
        raw = bounded_response(connection.getresponse(), maximum_raw)
    finally:
        connection.close()
    return parse_json(raw, jcs=False, label="MobSF upload response")


def run_scan(upload: dict[str, object], api_key: str, maximum_raw: int, timeout: int) -> tuple[dict[str, object], bytes]:
    checksum = upload.get("hash")
    if not isinstance(checksum, str) or re.fullmatch(r"[0-9a-f]{32}", checksum) is None:
        raise AssessmentError("MobSF upload response lacks a valid scan hash")
    body = urllib.parse.urlencode({"hash": checksum, "re_scan": "0"}).encode("ascii")
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=timeout)
    try:
        connection.request("POST", "/api/v1/scan", body=body, headers={
            "Authorization": api_key, "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body)),
        })
        raw = bounded_response(connection.getresponse(), maximum_raw)
    finally:
        connection.close()
    return parse_json(raw, jcs=False, label="MobSF raw report"), raw


def raw_rule_id(identifier: str) -> str:
    return identifier.split(":", 2)[2]


def location_number(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        if value < 0:
            return 0
        if value > JSON_SAFE_INTEGER:
            raise AssessmentError("MobSF location exceeds the JSON-safe integer maximum")
        return value
    match = re.search(r"[0-9]+", str(value))
    if match is None:
        return 0
    digits = match.group(0)
    if len(digits) > 16:
        raise AssessmentError("MobSF location exceeds the JSON-safe integer maximum")
    result = int(digits)
    if result > JSON_SAFE_INTEGER:
        raise AssessmentError("MobSF location exceeds the JSON-safe integer maximum")
    return result


def extract_locations(row: dict[str, object]) -> list[tuple[str, int, int]]:
    candidates: list[tuple[str, int, int]] = []
    files = row.get("files")
    if isinstance(files, dict):
        for path, lines in files.items():
            line = location_number(lines) if isinstance(lines, (str, int)) else 0
            candidates.append((str(path), line, 0))
    elif isinstance(files, list):
        for item in files:
            if isinstance(item, str):
                candidates.append((item, 0, 0))
            elif isinstance(item, dict):
                path = item.get("file_path", item.get("path", ""))
                line_value = item.get("line", item.get("match_lines", 0))
                candidates.append((str(path), location_number(line_value), 0))
    direct_path = row.get("file_path", row.get("path"))
    if isinstance(direct_path, str):
        line_value = row.get("line", 0)
        candidates.append((direct_path, location_number(line_value), 0))
    return candidates or [("", 0, 0)]


def redact_path(raw: str, removed: set[str]) -> tuple[str, str]:
    if not raw:
        return "", "GLOBAL"
    normalized = unicodedata.normalize("NFC", raw.replace("\\", "/"))
    if normalized.startswith("/"):
        removed.add(sha256_bytes(normalized.encode("utf-8", "replace")))
        markers = ("/java_source/", "/smali_source/", "/Payload/", "/apktool_out/", "/src/")
        for marker in markers:
            if marker in normalized:
                normalized = normalized.split(marker, 1)[1]
                break
        else:
            normalized = PurePosixPath(normalized).name
    while normalized.startswith("./"):
        normalized = normalized[2:]
    parts = [part for part in normalized.split("/") if part not in {"", ".", ".."}]
    normalized = "/".join(parts)
    if not normalized or SAFE_PATH_PATTERN.fullmatch(normalized) is None or len(normalized) > 4096:
        removed.add(sha256_bytes(raw.encode("utf-8", "replace")))
        return "", "GLOBAL"
    return normalized, "FILE"


def choose_rule(candidates: list[dict[str, object]], path: str) -> dict[str, object]:
    if len(candidates) == 1:
        return candidates[0]
    suffix = PurePosixPath(path).suffix.lower()
    source_hint = "swift_rules" if suffix == ".swift" else "objective_c_rules" if suffix in {".m", ".mm", ".h"} else ""
    matches = [row for row in candidates if source_hint and source_hint in str(row["source_path"])]
    return matches[0] if len(matches) == 1 else sorted(candidates, key=lambda row: str(row["rule_id"]))[0]


def normalize_report(report: dict[str, object], platform: str, rules: dict[str, object]) -> tuple[list[dict[str, object]], list[str]]:
    index: dict[str, list[dict[str, object]]] = {}
    for row in rules["rules"]:
        if platform in row["platforms"]:
            index.setdefault(raw_rule_id(row["rule_id"]), []).append(row)
    matched: list[tuple[str, dict[str, object]]] = []
    seen_objects: set[int] = set()

    def finding_like(value: dict[str, object]) -> bool:
        return bool(set(value).intersection({"files", "metadata", "severity", "message", "description", "file_path", "path", "rule_id", "rule"}))

    def walk(value: object, inside_finding_section: bool = False) -> None:
        if isinstance(value, dict):
            explicit = value.get("rule_id", value.get("id", value.get("rule")))
            if isinstance(explicit, str) and finding_like(value):
                if explicit not in index:
                    raise AssessmentError(f"MobSF emitted unknown rule id: {explicit}")
                if id(value) not in seen_objects:
                    matched.append((explicit, value))
                    seen_objects.add(id(value))
            for key, child in value.items():
                child_section = key.lower() in FINDING_SECTIONS
                if isinstance(child, dict) and finding_like(child) and (inside_finding_section or key in index):
                    if key not in index:
                        raise AssessmentError(f"MobSF emitted unknown rule id: {key}")
                    if id(child) not in seen_objects:
                        matched.append((key, child))
                        seen_objects.add(id(child))
                walk(child, child_section)
        elif isinstance(value, list):
            for child in value:
                walk(child, inside_finding_section)

    walk(report)
    findings: list[dict[str, object]] = []
    removed: set[str] = set()
    for source_id, raw_row in matched:
        metadata = raw_row.get("metadata") if isinstance(raw_row.get("metadata"), dict) else {}
        message = raw_row.get("message", raw_row.get("description", metadata.get("description", source_id)))
        raw_message = str(message).encode("utf-8", "replace")
        removed.add(sha256_bytes(raw_message))
        for raw_path, line, column in extract_locations(raw_row):
            path, kind = redact_path(raw_path, removed)
            rule = choose_rule(index[source_id], path)
            observed = raw_row.get("severity", metadata.get("severity"))
            effective_observed = "secure" if isinstance(observed, str) and observed.lower() == "good" else observed.lower() if isinstance(observed, str) else observed
            if isinstance(effective_observed, str) and effective_observed != rule["raw_severity"]:
                raise AssessmentError(f"MobSF raw severity drift for rule {source_id}")
            location = {"kind": kind, "path": path, "line": max(0, line), "column": max(0, column)}
            message_sha256 = sha256_bytes(raw_message)
            evidence_projection = {"rule": source_id, "location": location, "raw": raw_row}
            evidence_sha256 = sha256_bytes(canonical_bytes(evidence_projection))
            removed.add(evidence_sha256)
            finding_projection = {
                "domain": "BGOW_MOBSF_FINDING_V1", "platform": platform, "rule_id": rule["rule_id"],
                "location": location, "message_sha256": message_sha256,
            }
            findings.append({
                "finding_id": sha256_bytes(canonical_bytes(finding_projection)), "rule_id": rule["rule_id"],
                "severity": rule["normalized_severity"], "location": location, "message_sha256": message_sha256,
                "evidence_sha256": evidence_sha256, "disposition": "UNALLOWLISTED",
            })
    findings.sort(key=lambda row: row["finding_id"])
    unique: list[dict[str, object]] = []
    for finding in findings:
        if unique and unique[-1]["finding_id"] == finding["finding_id"]:
            if unique[-1] != finding:
                raise AssessmentError("finding-id collision after normalization")
            continue
        unique.append(finding)
    return unique, sorted(removed)


def validate_redaction_evidence(
    redaction: dict[str, object], request: dict[str, object], raw_report: bytes, policy_raw: bytes,
) -> None:
    exact_fields(
        redaction,
        ("schema_version", "profile_id", "run_id", "artifact_sha256", "raw_report_sha256",
         "policy_sha256", "applied_rule_ids", "removed_value_sha256", "outcome"),
        "redaction evidence",
    )
    expected_scalars = {
        "schema_version": 1,
        "profile_id": PROFILE_ID,
        "run_id": request["run_id"],
        "artifact_sha256": request["artifact_sha256"],
        "raw_report_sha256": sha256_bytes(raw_report),
        "policy_sha256": sha256_bytes(policy_raw),
        "outcome": "PASS",
    }
    if any(redaction.get(key) != value for key, value in expected_scalars.items()):
        raise AssessmentError("redaction evidence request/report/policy binding drift")
    if redaction.get("applied_rule_ids") != list(REDACTION_RULES):
        raise AssessmentError("redaction evidence applied-rule set/order drift")
    removed = redaction.get("removed_value_sha256")
    if not isinstance(removed, list) or removed != sorted(set(removed)):
        raise AssessmentError("redaction evidence removed-value digests are not sorted unique")
    for index, digest in enumerate(removed):
        require_digest(digest, f"redaction evidence removed_value_sha256[{index}]")


def validate_normalized_result(
    result: dict[str, object], result_schema: dict[str, object], request: dict[str, object],
    request_raw: bytes, static_tool: dict[str, object], redaction_raw: bytes,
) -> None:
    validate_schema_instance(result, result_schema, "normalized assessment result")
    expected = {
        "schema_version": 1,
        "profile_id": PROFILE_ID,
        "execution_overlay": OVERLAY,
        "run_id": request["run_id"],
        "platform": request["platform"],
        "artifact_id": request["artifact_id"],
        "artifact_sha256": request["artifact_sha256"],
        "assessment_request_sha256": sha256_bytes(request_raw),
        "qualification_lock_sha256": request["qualification_lock_sha256"],
        "toolchains_lock_sha256": request["toolchains_lock_sha256"],
        "assessed_at": request["assessed_at"],
        "trusted_time_proof_jws_sha256": request["trusted_time_proof_jws_sha256"],
        "redaction_evidence_sha256": sha256_bytes(redaction_raw),
        "allowlist_matches": [],
        "outcome": "PASS",
    }
    if any(result.get(key) != value for key, value in expected.items()):
        raise AssessmentError("normalized result request/redaction/time binding drift")
    if canonical_bytes(result.get("static_assessment_tool")) != canonical_bytes(static_tool):
        raise AssessmentError("normalized result static tool differs from the accepted lock row")
    findings = result.get("findings")
    if not isinstance(findings, list):
        raise AssessmentError("normalized result findings are not an array")
    finding_ids = [finding["finding_id"] for finding in findings]
    if finding_ids != sorted(set(finding_ids)):
        raise AssessmentError("normalized findings are not sorted unique by finding_id")
    for finding in findings:
        location = finding["location"]
        path = normalized_repo_path(location["path"], "normalized finding path", allow_empty=True)
        if (location["kind"] == "GLOBAL") != (path == ""):
            raise AssessmentError("normalized finding GLOBAL/path semantics drift")
        projection = {
            "domain": "BGOW_MOBSF_FINDING_V1",
            "platform": request["platform"],
            "rule_id": finding["rule_id"],
            "location": location,
            "message_sha256": finding["message_sha256"],
        }
        if finding["finding_id"] != sha256_bytes(canonical_bytes(projection)):
            raise AssessmentError("normalized finding_id projection drift")
    expected_counts = {severity: sum(1 for finding in findings if finding["severity"] == severity) for severity in SEVERITIES}
    expected_counts["ALLOWLISTED"] = 0
    if result.get("counts") != expected_counts:
        raise AssessmentError("normalized result counts do not recompute from findings")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "UNKNOWN"):
        if expected_counts[severity] != 0:
            raise AssessmentError(f"normalized result does not satisfy zero-{severity} policy")


def produce_outputs(
    report: dict[str, object], raw_report: bytes, request: dict[str, object], request_raw: bytes,
    static_tool: dict[str, object], policy_raw: bytes, rules: dict[str, object], output: Path,
    redaction_output: Path, result_schema: dict[str, object],
) -> None:
    findings, removed = normalize_report(report, request["platform"], rules)
    if len(findings) > 100000:
        raise AssessmentError("normalized finding count exceeds the profile limit")
    counts = {severity: sum(1 for finding in findings if finding["severity"] == severity) for severity in SEVERITIES}
    counts["ALLOWLISTED"] = 0
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "UNKNOWN"):
        if counts[severity] != 0:
            raise AssessmentError(f"MobSF policy rejected {counts[severity]} {severity} finding(s)")
    redaction = {
        "schema_version": 1, "profile_id": PROFILE_ID, "run_id": request["run_id"],
        "artifact_sha256": request["artifact_sha256"], "raw_report_sha256": sha256_bytes(raw_report),
        "policy_sha256": sha256_bytes(policy_raw), "applied_rule_ids": list(REDACTION_RULES),
        "removed_value_sha256": removed, "outcome": "PASS",
    }
    validate_redaction_evidence(redaction, request, raw_report, policy_raw)
    redaction_raw = canonical_bytes(redaction)
    if len(redaction_raw) > 4194304:
        raise AssessmentError("redaction evidence exceeds its profile byte limit")
    result = {
        "schema_version": 1, "profile_id": PROFILE_ID, "execution_overlay": OVERLAY,
        "run_id": request["run_id"], "platform": request["platform"], "artifact_id": request["artifact_id"],
        "artifact_sha256": request["artifact_sha256"], "assessment_request_sha256": sha256_bytes(request_raw),
        "qualification_lock_sha256": request["qualification_lock_sha256"],
        "toolchains_lock_sha256": request["toolchains_lock_sha256"], "static_assessment_tool": static_tool,
        "assessed_at": request["assessed_at"], "trusted_time_proof_jws_sha256": request["trusted_time_proof_jws_sha256"],
        "redaction_evidence_sha256": sha256_bytes(redaction_raw), "findings": findings, "counts": counts,
        "allowlist_matches": [], "outcome": "PASS",
    }
    validate_normalized_result(result, result_schema, request, request_raw, static_tool, redaction_raw)
    result_raw = canonical_bytes(result)
    if len(result_raw) > 4194304:
        raise AssessmentError("normalized result exceeds its profile byte limit")
    with redaction_output.open("xb") as stream:
        stream.write(redaction_raw)
    with output.open("xb") as stream:
        stream.write(result_raw)


def execute(args: argparse.Namespace) -> None:
    output = args.output.resolve()
    redaction_output = safe_output_directory(output)
    request_schema, request_schema_raw = load_embedded_schema(EMBEDDED_REQUEST_SCHEMA, "embedded request schema", 262144)
    result_schema, result_schema_raw = load_embedded_schema(EMBEDDED_RESULT_SCHEMA, "embedded result schema")
    android_qualification_schema, _ = load_embedded_schema(
        EMBEDDED_ANDROID_QUALIFICATION_SCHEMA, "embedded Android qualification schema",
    )
    ios_qualification_schema, _ = load_embedded_schema(
        EMBEDDED_IOS_QUALIFICATION_SCHEMA, "embedded iOS qualification schema",
    )
    policy, policy_raw = load_jcs(args.policy, "policy", 262144)
    config, config_raw = load_jcs(args.config, "config", 4194304)
    rules, rules_raw = load_jcs(args.rules, "rule data", 4194304)
    request, request_raw = load_jcs(args.request, "assessment request", 262144)
    qualification, qualification_raw = load_jcs(args.qualification_lock, "qualification lock", 1048576)
    toolchains, toolchains_raw = load_jcs(args.toolchains_lock, "toolchains lock", 33554432)
    proof_raw = require_regular(args.trusted_time_proof, maximum_bytes=MAX_TRUSTED_TIME_PROOF_BYTES)
    static_tool = validate_lock_and_inputs(
        request, request_raw, qualification, qualification_raw, toolchains, toolchains_raw, proof_raw,
        args.input, policy, policy_raw, config, config_raw, rules, rules_raw,
        request_schema, request_schema_raw, result_schema_raw,
        {"ANDROID": android_qualification_schema, "IOS": ios_qualification_schema},
    )
    if WORK_ROOT.exists():
        raise AssessmentError("ephemeral MobSF work root already exists")
    WORK_ROOT.mkdir(mode=0o700)
    process: subprocess.Popen[bytes] | None = None
    raw_report = b""
    try:
        copied = copy_artifact_to_tmpfs(args.input, request["artifact_filename"], request["artifact_sha256"])
        process, api_key = start_mobsf(config["limits"]["timeout_seconds"])
        upload = upload_artifact(copied, request["artifact_filename"], api_key, config["limits"]["maximum_raw_report_bytes"], config["limits"]["timeout_seconds"])
        report, raw_report = run_scan(upload, api_key, config["limits"]["maximum_raw_report_bytes"], config["limits"]["timeout_seconds"])
    finally:
        cleanup_runtime(process)
    if not raw_report:
        raise AssessmentError("MobSF did not produce a raw report")
    produce_outputs(
        report, raw_report, request, request_raw, static_tool, policy_raw, rules,
        output, redaction_output, result_schema,
    )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    result.add_argument("--config", required=True, type=Path)
    result.add_argument("--policy", required=True, type=Path)
    result.add_argument("--rules", required=True, type=Path)
    result.add_argument("--input", required=True, type=Path)
    result.add_argument("--request", required=True, type=Path)
    result.add_argument("--qualification-lock", required=True, type=Path)
    result.add_argument("--toolchains-lock", required=True, type=Path)
    result.add_argument("--trusted-time-proof", required=True, type=Path)
    result.add_argument("--output", required=True, type=Path)
    return result


def main() -> None:
    try:
        execute(parser().parse_args())
    except (AssessmentError, OSError, subprocess.SubprocessError, http.client.HTTPException) as error:
        print(f"mobile static assessment failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
