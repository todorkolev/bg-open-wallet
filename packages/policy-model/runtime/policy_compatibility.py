#!/usr/bin/env python3
"""Self-contained BGOW installed policy compatibility helper."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

PROFILE_ID = "onboarding-synthetic-v1"
PROFILE_SHA256 = "40aee8895be1e7a95e21fc54318845d65e8bb6a0a670cff2d1e757e6925d17d0"
OVERLAY = "SYNTHETIC_E2E_V1"
CANONICAL_SNAPSHOT_SHA256 = "14a1c5fad6d70c0e0691b873b90be0b6682927c0f16ece04a0c8b60770d4f9a3"
SOURCE_BASE_COMMIT = "f5b6d1cb0c83e6c2a8808a4fd5445a465e593660"
MEMBER_SPECS = [{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.pid-claim-mapping.v1+jcs","member_id":"COMPILED_PID_CANONICAL_CLAIM_MAPPING","path":"packages/policy-model/onboarding/v1/compiled/pid-canonical-claim-mapping.json","role":"COMPILED_POLICY_INPUT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.pid-configuration-profile.v1+jcs","member_id":"COMPILED_PID_CREDENTIAL_CONFIGURATION_PROFILE","path":"packages/policy-model/onboarding/v1/compiled/pid-credential-configuration-profile.json","role":"COMPILED_POLICY_INPUT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.rp-disclosure-policy.v1+jcs","member_id":"COMPILED_RP_DISCLOSURE_POLICY","path":"packages/policy-model/onboarding/v1/compiled/rp-disclosure-policy.json","role":"COMPILED_POLICY_INPUT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"COMPILED_SCHEMA_PID_CANONICAL_CLAIM_MAPPING","path":"packages/policy-model/onboarding/v1/compiled/pid-canonical-claim-mapping.schema.json","role":"COMPILED_POLICY_INPUT_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"COMPILED_SCHEMA_PID_CREDENTIAL_CONFIGURATION_PROFILE","path":"packages/policy-model/onboarding/v1/compiled/pid-credential-configuration-profile.schema.json","role":"COMPILED_POLICY_INPUT_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"COMPILED_SCHEMA_RP_DISCLOSURE_POLICY","path":"packages/policy-model/onboarding/v1/compiled/rp-disclosure-policy.schema.json","role":"COMPILED_POLICY_INPUT_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"COMPILED_SCHEMA_STATUS_NAMESPACE_PROFILE","path":"packages/policy-model/onboarding/v1/compiled/status-namespace-profile.schema.json","role":"COMPILED_POLICY_INPUT_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"COMPILED_SCHEMA_VALIDATION_POLICY","path":"packages/policy-model/onboarding/v1/compiled/validation-policy.schema.json","role":"COMPILED_POLICY_INPUT_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.status-namespace-profile.v1+jcs","member_id":"COMPILED_STATUS_NAMESPACE_PROFILE","path":"packages/policy-model/onboarding/v1/compiled/status-namespace-profile.json","role":"COMPILED_POLICY_INPUT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.validation-policy.v1+jcs","member_id":"COMPILED_VALIDATION_POLICY","path":"packages/policy-model/onboarding/v1/compiled/validation-policy.json","role":"COMPILED_POLICY_INPUT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_ACTOR_PURPOSE_BASIS","path":"packages/policy-model/privacy/v1/actor-purpose-basis.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_CATALOGUE_PROVENANCE","path":"packages/policy-model/privacy/v1/catalogue-provenance.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_DATA_FIELD","path":"packages/policy-model/privacy/v1/data-fields.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_IDENTIFIER_OBSERVER","path":"packages/policy-model/privacy/v1/identifier-observer.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_INTENDED_USE_DISCLOSURE","path":"packages/policy-model/privacy/v1/intended-use-disclosure.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_LIFECYCLE_VOCABULARY","path":"packages/policy-model/privacy/v1/lifecycle-vocabulary.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_PROCESSING_ACTIVITY","path":"packages/policy-model/privacy/v1/processing-activities.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_RECIPIENT_PROCESSOR_TRANSFER","path":"packages/policy-model/privacy/v1/recipient-processor-transfer.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_RECORD_FAMILY","path":"packages/policy-model/privacy/v1/record-families.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_RETENTION_DELETION","path":"packages/policy-model/privacy/v1/retention-deletion.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_RIGHTS_CONTROLLER_INVENTORY","path":"packages/policy-model/privacy/v1/rights-controller-inventory.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-model.v1+jcs","member_id":"MODEL_TELEMETRY_RISK","path":"packages/policy-model/privacy/v1/telemetry-risk.json","role":"AUTHORITATIVE_POLICY_MODEL","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"POLICY_BUNDLE_SCHEMA","path":"packages/policy-model/onboarding/v1/policy.schema.json","role":"POLICY_BUNDLE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.policy-compatibility-operations.v1+jcs","member_id":"POLICY_COMPATIBILITY_OPERATIONS","path":"packages/policy-model/compatibility/v1/policy-compatibility-operations-v1.json","role":"EXECUTABLE_POLICY_COMPATIBILITY_OPERATION_CONTRACT","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"POLICY_COMPATIBILITY_OPERATIONS_SCHEMA","path":"packages/policy-model/compatibility/v1/policy-compatibility-operations-v1.schema.json","role":"EXECUTABLE_POLICY_COMPATIBILITY_OPERATION_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"text/x-python","member_id":"POLICY_COMPATIBILITY_RUNTIME_HELPER","path":"packages/policy-model/runtime/policy_compatibility.py","role":"PACKAGE_FACING_POLICY_COMPATIBILITY_RUNTIME","schema_version":"PYTHON_3_STDLIB"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"POLICY_ENVELOPE_SCHEMA","path":"packages/policy-model/core/v1/policy-envelope.schema.json","role":"POLICY_ENVELOPE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.rights-examples.v1+jcs","member_id":"RIGHTS_EXAMPLES","path":"packages/policy-model/data-rights/v1/rights-examples.json","role":"RIGHTS_EXAMPLE_SET","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_EXAMPLES_SCHEMA","path":"packages/policy-model/data-rights/v1/rights-examples.schema.json","role":"RIGHTS_EXAMPLE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_DELETION_MARKER","path":"packages/policy-model/data-rights/v1/deletion-marker.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_PROCESSOR_CONFIRMATION","path":"packages/policy-model/data-rights/v1/processor-confirmation.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_RESTORE_RECONCILIATION","path":"packages/policy-model/data-rights/v1/restore-reconciliation.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_RIGHTS_ACKNOWLEDGEMENT","path":"packages/policy-model/data-rights/v1/rights-acknowledgement.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_RIGHTS_DISPOSITION","path":"packages/policy-model/data-rights/v1/rights-disposition.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_RIGHTS_REQUEST","path":"packages/policy-model/data-rights/v1/rights-request.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_MESSAGE_SCHEMA_VERIFICATION_EVIDENCE","path":"packages/policy-model/data-rights/v1/verification-evidence.schema.json","role":"RIGHTS_MESSAGE_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/vnd.bg-open-wallet.rights-policy.v1+jcs","member_id":"RIGHTS_POLICY","path":"packages/policy-model/data-rights/v1/rights-policy.json","role":"RIGHTS_POLICY_INSTANCE","schema_version":"1.0.0"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"RIGHTS_POLICY_SCHEMA","path":"packages/policy-model/data-rights/v1/rights.schema.json","role":"RIGHTS_POLICY_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_ACTOR_PURPOSE_BASIS","path":"packages/policy-model/privacy/v1/actor-purpose-basis.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_CATALOGUE_PROVENANCE","path":"packages/policy-model/privacy/v1/catalogue-provenance.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_DATA_FIELD","path":"packages/policy-model/privacy/v1/data-fields.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_IDENTIFIER_OBSERVER","path":"packages/policy-model/privacy/v1/identifier-observer.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_INTENDED_USE_DISCLOSURE","path":"packages/policy-model/privacy/v1/intended-use-disclosure.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_LIFECYCLE_VOCABULARY","path":"packages/policy-model/privacy/v1/lifecycle-vocabulary.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_PROCESSING_ACTIVITY","path":"packages/policy-model/privacy/v1/processing-activities.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_RECIPIENT_PROCESSOR_TRANSFER","path":"packages/policy-model/privacy/v1/recipient-processor-transfer.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_RECORD_FAMILY","path":"packages/policy-model/privacy/v1/record-families.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_RETENTION_DELETION","path":"packages/policy-model/privacy/v1/retention-deletion.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_RIGHTS_CONTROLLER_INVENTORY","path":"packages/policy-model/privacy/v1/rights-controller-inventory.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"ACTIVE","media_type":"application/schema+json","member_id":"SCHEMA_TELEMETRY_RISK","path":"packages/policy-model/privacy/v1/telemetry-risk.schema.json","role":"AUTHORITATIVE_POLICY_MODEL_SCHEMA","schema_version":"2020-12"},{"applicability_state":"NOT_APPLICABLE_SYNTHETIC","media_type":"application/vnd.bg-open-wallet.wallet-migration-gate.v1+jcs","member_id":"WALLET_MIGRATION_GATE","path":"packages/policy-model/compatibility/v1/wallet-migration-gate.json","role":"DISABLED_TS10_GATE","schema_version":"1.0.0"},{"applicability_state":"NOT_APPLICABLE_SYNTHETIC","media_type":"application/schema+json","member_id":"WALLET_MIGRATION_GATE_SCHEMA","path":"packages/policy-model/compatibility/v1/wallet-migration-gate.schema.json","role":"DISABLED_TS10_GATE_SCHEMA","schema_version":"2020-12"}]
FUTURE_FIXTURE = json.loads(r"""{"executable_migration":false,"expected_classification":"EXPLICIT_MIGRATION_REQUIRED","fixture_id":"FUTURE_BREAKING_MAJOR_CLASSIFICATION_ONLY","release_scope":"NON_RELEASE","target_version":"2.0.0"}""")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _jcs(value: Any) -> bytes:
    if isinstance(value, float):
        raise RuntimeError("POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID")
    if isinstance(value, dict):
        for child in value.values():
            _jcs(child)
    elif isinstance(value, list):
        for child in value:
            _jcs(child)
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def _pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, child in rows:
        if key in value:
            raise RuntimeError("POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID")
        value[key] = child
    return value


def _constant(_: str) -> None:
    raise RuntimeError("POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID")


def _strict_manifest(raw: bytes, trusted_digest: str) -> dict[str, Any]:
    if not isinstance(trusted_digest, str) or not _DIGEST_RE.fullmatch(trusted_digest):
        raise RuntimeError("POLICY_COMPATIBILITY_TRUST_ANCHOR_INVALID")
    if not isinstance(raw, bytes) or _sha256(raw) != trusted_digest:
        raise RuntimeError("POLICY_COMPATIBILITY_TRUST_ANCHOR_MISMATCH")
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RuntimeError) as exc:
        raise RuntimeError("POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID") from exc
    if not isinstance(value, dict) or raw != _jcs(value):
        raise RuntimeError("POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID")
    expected_top = {
        "canonical_input_set_digest": CANONICAL_SNAPSHOT_SHA256,
        "compatibility_baseline": {
            "kind": "NONE_INITIAL_VERSION",
            "manifest_sha256": None,
            "version": None,
        },
        "execution_overlay": OVERLAY,
        "policy_release_version": "1.0.0",
        "policy_set_id": "BGOW_SYNTHETIC_E2E_V1_POLICY_SET",
        "profile_approval_state": "APPROVED_PROJECT_PROFILE",
        "profile_id": PROFILE_ID,
        "profile_sha256": PROFILE_SHA256,
        "release_admission_state": (
            "G1_CANDIDATE_PENDING_SIGNED_RELEASE_MANIFEST"
        ),
        "schema_version": "1.0.0",
        "source_base_commit": SOURCE_BASE_COMMIT,
    }
    if set(value) != {*expected_top, "members"} or any(
        value.get(key) != expected for key, expected in expected_top.items()
    ):
        raise RuntimeError("POLICY_SET_MANIFEST_STRUCTURE_INVALID")
    members = value.get("members")
    if not isinstance(members, list) or len(members) != len(MEMBER_SPECS):
        raise RuntimeError("POLICY_SET_MEMBER_SET_INVALID")
    for row, spec in zip(members, MEMBER_SPECS, strict=True):
        if (
            not isinstance(row, dict)
            or set(row) != {*spec, "sha256"}
            or any(row.get(key) != child for key, child in spec.items())
            or not isinstance(row.get("sha256"), str)
            or not _DIGEST_RE.fullmatch(row["sha256"])
        ):
            raise RuntimeError("POLICY_SET_MEMBER_BINDING_MISMATCH")
    return value


def _platform_flags() -> tuple[int, int, int]:
    if (
        not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_DIRECTORY")
        or os.open not in os.supports_dir_fd
    ):
        raise RuntimeError("POLICY_SET_SECURE_OPEN_UNAVAILABLE")
    return os.O_RDONLY | os.O_CLOEXEC, os.O_NOFOLLOW, os.O_DIRECTORY


def _load_members(manifest: dict[str, Any], repo: Path) -> dict[str, bytes]:
    open_flags, nofollow, directory = _platform_flags()
    try:
        root_fd = os.open(repo, open_flags | nofollow | directory)
    except OSError as exc:
        raise RuntimeError("POLICY_SET_REPOSITORY_ROOT_INVALID") from exc
    outputs: dict[str, bytes] = {}
    try:
        if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
            raise RuntimeError("POLICY_SET_REPOSITORY_ROOT_INVALID")
        for row, spec in zip(manifest["members"], MEMBER_SPECS, strict=True):
            relative = Path(spec["path"])
            if (
                relative.is_absolute()
                or not relative.parts
                or ".." in relative.parts
                or any(part in {"", "."} for part in relative.parts)
            ):
                raise RuntimeError("POLICY_SET_MEMBER_PATH_INVALID")
            cursor_fd = os.dup(root_fd)
            member_fd: int | None = None
            try:
                for part in relative.parts[:-1]:
                    try:
                        next_fd = os.open(
                            part,
                            open_flags | nofollow | directory,
                            dir_fd=cursor_fd,
                        )
                    except OSError as exc:
                        raise RuntimeError(
                            "POLICY_SET_MEMBER_FILE_IDENTITY_MISMATCH"
                        ) from exc
                    # Hand ownership over before closing, so a failure closing
                    # the old descriptor cannot strand the new one.
                    previous_fd, cursor_fd = cursor_fd, next_fd
                    os.close(previous_fd)
                try:
                    member_fd = os.open(
                        relative.parts[-1],
                        open_flags | nofollow,
                        dir_fd=cursor_fd,
                    )
                except FileNotFoundError as exc:
                    raise RuntimeError("POLICY_SET_MEMBER_FILE_MISSING") from exc
                except OSError as exc:
                    raise RuntimeError(
                        "POLICY_SET_MEMBER_FILE_IDENTITY_MISMATCH"
                    ) from exc
                if not stat.S_ISREG(os.fstat(member_fd).st_mode):
                    raise RuntimeError("POLICY_SET_MEMBER_FILE_IDENTITY_MISMATCH")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(member_fd, 1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 64 * 1024 * 1024:
                        raise RuntimeError("POLICY_SET_MEMBER_FILE_TOO_LARGE")
                    chunks.append(chunk)
                raw = b"".join(chunks)
            finally:
                # Close both even if the first close raises; skipping the
                # second on failure leaks it. Written inline rather than via a
                # helper because this block is also emitted into the generated
                # runtime, which has no such helper.
                failure = None
                for descriptor in (member_fd, cursor_fd):
                    if descriptor is None:
                        continue
                    try:
                        os.close(descriptor)
                    except OSError as error:
                        if failure is None:
                            failure = error
                if failure is not None:
                    raise failure
            if _sha256(raw) != row["sha256"]:
                raise RuntimeError("POLICY_SET_MEMBER_DIGEST_MISMATCH")
            outputs[spec["path"]] = raw
    finally:
        os.close(root_fd)
    return outputs


def execute_policy_compatibility_operation(
    operation: str,
    *,
    candidate_manifest_bytes: bytes,
    repo: Path,
    trusted_policy_set_manifest_sha256: str,
    baseline_manifest_bytes: bytes | None = None,
    explicit_migration: bool = False,
    migrated_manifest_bytes: bytes | None = None,
    non_release_future_fixture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if operation not in {
        "VALIDATE_MANIFEST", "CLASSIFY", "VERIFY_IDENTITY", "MIGRATE",
        "VERIFY_ROUND_TRIP",
    }:
        raise RuntimeError("POLICY_COMPATIBILITY_UNKNOWN_OPERATION")
    manifest = _strict_manifest(
        candidate_manifest_bytes, trusted_policy_set_manifest_sha256
    )
    _load_members(manifest, repo)
    candidate = {
        "manifest_sha256": _sha256(candidate_manifest_bytes),
        "policy_release_version": "1.0.0",
        "profile_id": PROFILE_ID,
        "profile_sha256": PROFILE_SHA256,
    }
    if non_release_future_fixture is not None:
        if operation != "CLASSIFY" or non_release_future_fixture != FUTURE_FIXTURE:
            raise RuntimeError("POLICY_COMPATIBILITY_FUTURE_FIXTURE_INVALID")
        return {
            "classification": "EXPLICIT_MIGRATION_REQUIRED",
            "fixture_id": FUTURE_FIXTURE["fixture_id"],
            "release_scope": "NON_RELEASE",
            "result": "PASS_NON_RELEASE_CLASSIFICATION_FIXTURE",
        }
    if operation == "VALIDATE_MANIFEST":
        return {"identity": candidate, "result": "VALID"}
    if operation == "CLASSIFY" and baseline_manifest_bytes is None:
        return {
            "baseline": "NONE_INITIAL_VERSION",
            "candidate": candidate,
            "classification": "INITIAL_MAJOR",
            "result": "PASS_INITIAL_MAJOR",
        }
    if baseline_manifest_bytes is None:
        raise RuntimeError("POLICY_COMPATIBILITY_BASELINE_REQUIRED")
    if baseline_manifest_bytes != candidate_manifest_bytes:
        raise RuntimeError("POLICY_COMPATIBILITY_SAME_VERSION_DIGEST_CONFLICT")
    if operation == "CLASSIFY":
        return {
            "baseline": candidate,
            "candidate": candidate,
            "classification": "IDENTICAL",
            "result": "PASS_IDENTICAL",
        }
    if operation == "VERIFY_IDENTITY":
        return {
            "manifest_sha256": candidate["manifest_sha256"],
            "result": "BYTE_IDENTICAL",
        }
    if not explicit_migration:
        raise RuntimeError("POLICY_COMPATIBILITY_IMPLICIT_MIGRATION")
    migrated = bytes(candidate_manifest_bytes)
    if operation == "MIGRATE":
        return {
            "output_manifest_bytes": migrated,
            "output_manifest_sha256": _sha256(migrated),
            "result": "IDENTITY_MIGRATION_APPLIED",
        }
    if migrated_manifest_bytes is None:
        raise RuntimeError("POLICY_COMPATIBILITY_MIGRATION_OUTPUT_REQUIRED")
    if migrated_manifest_bytes != candidate_manifest_bytes:
        raise RuntimeError("POLICY_COMPATIBILITY_MIGRATION_OUTPUT_INVALID")
    return {
        "restored_manifest_bytes": bytes(migrated_manifest_bytes),
        "restored_manifest_sha256": _sha256(migrated_manifest_bytes),
        "result": "PASS_EXACT_BYTE_ROUND_TRIP",
    }


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return {
            "base64url": base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii"),
            "sha256": _sha256(value),
        }
    if isinstance(value, dict):
        return {key: _json_safe(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_json_safe(child) for child in value]
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=(
        "VALIDATE_MANIFEST", "CLASSIFY", "VERIFY_IDENTITY", "MIGRATE",
        "VERIFY_ROUND_TRIP",
    ))
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--migrated", type=Path)
    parser.add_argument("--trusted-manifest-sha256", required=True)
    parser.add_argument("--explicit-migration", action="store_true")
    args = parser.parse_args(argv)
    result = execute_policy_compatibility_operation(
        args.operation,
        candidate_manifest_bytes=args.candidate.read_bytes(),
        repo=args.repo,
        trusted_policy_set_manifest_sha256=args.trusted_manifest_sha256,
        baseline_manifest_bytes=(args.baseline.read_bytes() if args.baseline else None),
        explicit_migration=args.explicit_migration,
        migrated_manifest_bytes=(args.migrated.read_bytes() if args.migrated else None),
    )
    print(json.dumps(_json_safe(result), ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
