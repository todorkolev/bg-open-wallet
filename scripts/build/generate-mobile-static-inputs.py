#!/usr/bin/env python3
"""Generate the four immutable BGOW-owned MobSF JCS inputs from MobSF v4.5.1."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import yaml


MOBSF_VERSION = "4.5.1"
MOBSF_SOURCE_COMMIT = "62563ca429a75b3e5d47a13b958e1d2e7d5e2bbf"
MOBSF_PARENT_AMD64_MANIFEST_SHA256 = "8f58f86f26c3ec0cf1f727d115ce3167254d1afa0fce27a26d028bd2472bfe6a"
RULE_FILES = {
    "mobsf/MalwareAnalyzer/views/android/rules/behaviour_rules.yaml": ("d2ada23584657174a1ad854a3d37e9fcd7482979f29a1c856b366b0e15e16a11", "ANDROID"),
    "mobsf/StaticAnalyzer/views/android/rules/android_apis.yaml": ("f8a59d2bf5d1ee7d01504ab36ac43b04a1b2b548b3776c94a8b398ead2ebc3f3", "ANDROID"),
    "mobsf/StaticAnalyzer/views/android/rules/android_niap.yaml": ("03b8d77a8d74363f2f687621418faa6d16aedbe2e93dc4b16b926bd87bba13a5", "ANDROID"),
    "mobsf/StaticAnalyzer/views/android/rules/android_permissions.yaml": ("f90a50aafc0c536e8017bf85d4829d8cf1fb17e7072887b11bdc6723e96a62db", "ANDROID"),
    "mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml": ("e8da9812fb96f52772beaa367a06ffda7f47623050053474224556a2406e9b3a", "ANDROID"),
    "mobsf/StaticAnalyzer/views/ios/rules/ios_apis.yaml": ("b01f5df22f1ad82ba4c0c5d12c5c6724e105527b4418b00e4747e0e51acc6ec3", "IOS"),
    "mobsf/StaticAnalyzer/views/ios/rules/objective_c_rules.yaml": ("6fc85ac7fd9fd6e2d9480ca1910aa3510a23625db7561ca6f1fd7432f1a51124", "IOS"),
    "mobsf/StaticAnalyzer/views/ios/rules/swift_rules.yaml": ("f5946465bc3df2e7be8a92ba01d2339268c0f5072577966c47d5f6eb6842f5fb", "IOS"),
}
CONTAINER_SOURCE_PREFIX = Path("home/mobsf/Mobile-Security-Framework-MobSF")
SEVERITY_MAPPING = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "info": "INFO",
    "informational": "INFO",
    "low": "LOW",
    "medium": "MEDIUM",
    "secure": "INFO",
    "warning": "MEDIUM",
}


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rule_id(platform: str, relative: str, raw_rule_id: str) -> str:
    identifier = f"{platform}:{Path(relative).stem}:{raw_rule_id}"
    if not 1 <= len(identifier) <= 128 or any(ord(char) < 33 or ord(char) > 126 for char in identifier):
        raise ValueError(f"invalid generated rule id: {identifier!r}")
    return identifier


def generate(source_root: Path) -> dict[str, object]:
    files: list[dict[str, str]] = []
    rules: list[dict[str, object]] = []
    for relative, (expected_sha256, platform) in sorted(RULE_FILES.items()):
        source_path = source_root / relative
        raw = source_path.read_bytes()
        actual_sha256 = sha256(raw)
        if actual_sha256 != expected_sha256:
            raise ValueError(f"MobSF rule bytes drift at {source_path}: {actual_sha256}")
        container_path = (CONTAINER_SOURCE_PREFIX / relative).as_posix()
        files.append({"path": container_path, "sha256": actual_sha256})
        loaded = yaml.safe_load(raw)
        if not isinstance(loaded, list) or not loaded:
            raise ValueError(f"MobSF rule file is not a nonempty list: {source_path}")
        for row in loaded:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                raise ValueError(f"MobSF rule row lacks a string id: {source_path}")
            raw_severity = row.get("severity", "unknown")
            if not isinstance(raw_severity, str):
                raise ValueError(f"MobSF rule severity is not a string: {source_path}")
            raw_severity = raw_severity.lower()
            # Pinned MobSF v4.5.1's appsec normalization boundary converts its
            # native YAML `good` category to the public scorecard `secure`
            # category before policy mapping. Keep the original YAML digest,
            # but record the effective raw category consumed by BGOW.
            if raw_severity == "good":
                raw_severity = "secure"
            rules.append(
                {
                    "rule_id": rule_id(platform, relative, row["id"]),
                    "platforms": [platform],
                    "source_path": container_path,
                    "raw_severity": raw_severity,
                    "normalized_severity": SEVERITY_MAPPING.get(raw_severity, "UNKNOWN"),
                }
            )
    rules.sort(key=lambda row: row["rule_id"])
    ids = [row["rule_id"] for row in rules]
    if len(rules) != 715 or len(set(ids)) != 715:
        raise ValueError(f"expected exactly 715 unique MobSF rule rows, got {len(rules)}/{len(set(ids))}")

    policy = {
        "schema_version": 1,
        "policy_id": "SYNTHETIC_MOBILE_STATIC_V1",
        "profile_id": "onboarding-synthetic-v1",
        "execution_overlay": "SYNTHETIC_E2E_V1",
        "fail_thresholds": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "UNKNOWN": 0},
        "allowlist": [],
        "evidence_redaction": [
            "ABSOLUTE_RUNNER_PATH",
            "CREDENTIAL_OR_TOKEN",
            "ENVIRONMENT_DUMP",
            "HOLDER_OR_BUSINESS_IDENTIFIER",
            "PRIVATE_KEY_OR_PROFILE_BYTES",
            "RAW_DEVICE_IDENTIFIER",
        ],
    }
    config = {
        "schema_version": 1,
        "config_id": "SYNTHETIC_MOBSF_OFFLINE_V1",
        "platform_artifacts": [
            {
                "platform": "ANDROID",
                "artifact_ids": ["android-verifier-apk", "android-wallet-apk"],
                "filename_extension": ".apk",
            },
            {
                "platform": "IOS",
                "artifact_ids": ["ios-wallet-physical-ipa"],
                "filename_extension": ".ipa",
            },
        ],
        "severity_mapping": [
            {"raw_severity": raw, "normalized_severity": normalized}
            for raw, normalized in sorted(SEVERITY_MAPPING.items())
        ],
        "enabled_check_ids": ids,
        "disabled_check_ids": [],
        "limits": {
            "maximum_artifact_bytes": 4294967296,
            "maximum_raw_report_bytes": 67108864,
            "maximum_normalized_result_bytes": 4194304,
            "maximum_findings": 100000,
            "timeout_seconds": 1800,
        },
    }
    command = {
        "schema_version": 1,
        "command_id": "SYNTHETIC_MOBSF_OFFLINE_ASSESS_V1",
        "argv": [
            "/opt/bgow/bin/mobsf-offline-assess",
            "--config", "/policy/config.json",
            "--policy", "/policy/policy.json",
            "--rules", "/policy/rules.json",
            "--input", "/input/artifact",
            "--request", "/input/assessment-request.json",
            "--qualification-lock", "/input/qualification-lock.json",
            "--toolchains-lock", "/input/toolchains.lock.json",
            "--trusted-time-proof", "/input/trusted-time-proof.jws",
            "--output", "/output/result.json",
        ],
        "environment": {},
        "network": "NONE_LOOPBACK_ONLY",
        "read_only_rootfs": True,
        "mounts": [
            {"source_role": "ARTIFACT", "target": "/input/artifact", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "ASSESSMENT_REQUEST", "target": "/input/assessment-request.json", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "QUALIFICATION_LOCK", "target": "/input/qualification-lock.json", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "TOOLCHAINS_LOCK", "target": "/input/toolchains.lock.json", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "TRUSTED_TIME_PROOF", "target": "/input/trusted-time-proof.jws", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "RESULT_DIRECTORY", "target": "/output", "access": "WRITE_ONLY_EMPTY_DIRECTORY"},
            {"source_role": "CONFIG", "target": "/policy/config.json", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "POLICY", "target": "/policy/policy.json", "access": "READ_ONLY_REGULAR_FILE"},
            {"source_role": "RULE_DATA", "target": "/policy/rules.json", "access": "READ_ONLY_REGULAR_FILE"},
        ],
        "tmpfs": ["/tmp", "/work"],
        "timeout_seconds": 1800,
        "output_path": "/output/result.json",
    }
    rule_data = {
        "schema_version": 1,
        "rule_data_id": "MOBSF_PINNED_RULE_INVENTORY_V1",
        "files": files,
        "rules": rules,
    }
    return {"policy": policy, "config": config, "command": command, "rule_data": rule_data}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).parent / "mobile-static-assessment")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = generate(args.source_root.resolve())
    names = {
        "policy": "mobsf-policy-v1.jcs.json",
        "config": "mobsf-config-v1.jcs.json",
        "command": "mobsf-command-v1.jcs.json",
        "rule_data": "mobsf-rule-data-v1.jcs.json",
    }
    for key, filename in names.items():
        path = args.output_dir / filename
        expected = canonical_bytes(generated[key])
        if args.check:
            if not path.is_file() or path.read_bytes() != expected:
                raise SystemExit(f"generated MobSF input drift: {path}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(expected)
        print(f"{sha256(expected)}  {path}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"MobSF input generation failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
