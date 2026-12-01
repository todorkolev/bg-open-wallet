"""Fail-closed finalization boundary for the synthetic release candidate.

This module owns no runner and allocates no release context.  It validates the
offline material that BGOW-001.44 can establish, and represents every absent
external oracle as a typed row whose own input is the only possible trigger.
Candidate freeze is impossible while even one row remains unresolved.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping

from . import canonical, crypto, lock_index, security_exit
from .canonical import CanonicalError

ROOT = Path(__file__).resolve().parents[2]
LEDGER_PATH = Path("infra/platform/release/unresolved-qualification.tsv")
COMPONENT_NEGATIVE_GATES_PATH = Path(
    "infra/platform/release/component-negative-gates.tsv"
)
RUN_CONTEXT_PATH = Path("infra/platform/local/locks/synthetic-release-run-context-v1.lock.json")
RECEIPT_TYPE = "application/vnd.bg-open-wallet.synthetic-finalization-receipt.v1+jcs"
RECEIPT_AUTHORITIES: Mapping[str, bytes] = {}


class TriggerKind(str, Enum):
    ARTIFACT = "ARTIFACT"
    EXECUTION_EVIDENCE = "EXECUTION_EVIDENCE"


@dataclass(frozen=True)
class UnresolvedRow:
    oracle: str
    criteria: tuple[str, ...]
    missing_input: str
    trigger_kind: TriggerKind
    trigger_target: str
    trigger_selector: str


_HEADERS = (
    "oracle", "criteria", "state", "missing_input", "owner_task",
    "trigger_kind", "trigger_target", "trigger_selector",
)

_ARTIFACT_TARGETS = {
    "PHYSICAL_IPA": "infra/platform/release/inputs/ios-wallet-physical.ipa",
    "RUN_CONTEXT": RUN_CONTEXT_PATH.as_posix(),
    **{
        f"OWNER_LOCK_{index + 1}": row["path"]
        for index, row in enumerate(lock_index.REQUIRED_OWNER_LOCKS)
        if index != 5
    },
}

_OPERATIONS = (
    "IPA_PUBLICATION_RETENTION_RUN", "OSV_ACQUISITION_RUN", "TRIVY_DB_ACQUISITION_RUN",
    "TRIVY_JAVA_DB_ACQUISITION_RUN", "TRIVY_REBUILD_REVIEW_RUN", "TEARDOWN_INVENTORY_SEAL_RUN",
    "ANDROID_DIAGNOSTICS_RUN", "IOS_DIAGNOSTICS_RUN", "ANDROID_UPGRADE_ROLLBACK_RUN",
    "IOS_UPGRADE_ROLLBACK_RUN", "KEYCLOAK_IMAGE_PULL_RUN", "OPENBAO_IMAGE_PULL_RUN",
    "NGINX_EDGE_IMAGE_PULL_RUN", "SPIRE_IMAGE_PULL_RUN", "GUACAMOLE_IMAGE_PULL_RUN",
    "ONLINE_CROSS_SESSION_UNLINKABILITY_RUN", "ONLINE_TWO_RP_UNLINKABILITY_RUN",
    "ONLINE_ISSUER_PROVIDER_COLLUSION_RUN", "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN",
    "PROXIMITY_TWO_RP_UNLINKABILITY_RUN", "PROXIMITY_ISSUER_PROVIDER_COLLUSION_RUN",
)
_EVIDENCE_TARGETS = {
    name: f"infra/platform/release/results/{name.lower().replace('_', '-')}.dsse.json"
    for name in _OPERATIONS
}
_EXPECTED_ORACLES = frozenset(_ARTIFACT_TARGETS) | frozenset(_EVIDENCE_TARGETS)


def _error(reason: str, detail: str) -> CanonicalError:
    return CanonicalError(f"{reason}: {detail}")


def parse_unresolved_ledger(*, root: Path = ROOT) -> tuple[UnresolvedRow, ...]:
    lines = (root / LEDGER_PATH).read_text(encoding="utf-8").splitlines()
    if not lines or tuple(lines[0].split("\t")) != _HEADERS:
        raise _error("FINALIZATION_LEDGER_HEADERS", "header drift")
    rows: list[UnresolvedRow] = []
    for number, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) != len(_HEADERS) or any(not cell for cell in cells):
            raise _error("FINALIZATION_LEDGER_ROW", f"line {number}")
        item = dict(zip(_HEADERS, cells, strict=True))
        if item["state"] != "UNRESOLVED_QUALIFICATION" or item["owner_task"] != "BGOW-001.44":
            raise _error("FINALIZATION_LEDGER_STATE", item["oracle"])
        try:
            kind = TriggerKind(item["trigger_kind"])
        except ValueError as error:
            raise _error("FINALIZATION_TRIGGER_KIND", item["oracle"]) from error
        authority = _ARTIFACT_TARGETS if kind is TriggerKind.ARTIFACT else _EVIDENCE_TARGETS
        expected = authority.get(item["trigger_selector"])
        if expected != item["trigger_target"]:
            raise _error("FINALIZATION_TRIGGER_BINDING", item["oracle"])
        rows.append(UnresolvedRow(
            oracle=item["oracle"], criteria=tuple(item["criteria"].split(",")),
            missing_input=item["missing_input"], trigger_kind=kind,
            trigger_target=item["trigger_target"], trigger_selector=item["trigger_selector"],
        ))
    if {row.oracle for row in rows} != _EXPECTED_ORACLES or len(rows) != len(_EXPECTED_ORACLES):
        raise _error("FINALIZATION_LEDGER_TOTAL", "required oracle set is missing or duplicated")
    evidence_targets = [row.trigger_target for row in rows if row.trigger_kind is TriggerKind.EXECUTION_EVIDENCE]
    if len(evidence_targets) != len(set(evidence_targets)):
        raise _error("FINALIZATION_EVIDENCE_TARGET_REUSE", "operation receipts must be distinct")
    return tuple(rows)


def unresolved_rows(
    *, root: Path = ROOT, authorities: Mapping[str, bytes] = RECEIPT_AUTHORITIES,
    expected_run_id: str | None = None,
) -> tuple[UnresolvedRow, ...]:
    result = []
    resolved_receipts: dict[str, dict[str, Any]] = {}
    for row in parse_unresolved_ledger(root=root):
        try:
            if row.trigger_kind is TriggerKind.ARTIFACT:
                _validate_artifact(row, root)
            else:
                resolved_receipts[row.trigger_selector] = validate_execution_receipt(
                    row, root=root, authorities=authorities, expected_run_id=expected_run_id
                )
        except (CanonicalError, OSError, ValueError):
            result.append(row)
    acquisitions = {"OSV_ACQUISITION_RUN", "TRIVY_DB_ACQUISITION_RUN", "TRIVY_JAVA_DB_ACQUISITION_RUN"}
    if acquisitions.issubset(resolved_receipts):
        fetched = [
            canonical.instant(resolved_receipts[name]["bindings"]["fetched_at"])
            for name in acquisitions
        ]
        if max(fetched) - min(fetched) > 900:
            already = {row.oracle for row in result}
            result.extend(
                row for row in parse_unresolved_ledger(root=root)
                if row.trigger_selector in acquisitions and row.oracle not in already
            )
    return tuple(result)


def _validate_artifact(row: UnresolvedRow, root: Path) -> None:
    path = root / row.trigger_target
    if not path.is_file() or path.is_symlink():
        raise _error("FINALIZATION_ARTIFACT_ABSENT", row.oracle)
    if row.trigger_selector.startswith("OWNER_LOCK_"):
        index = int(row.trigger_selector.rsplit("_", 1)[1]) - 1
        lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[index])
    elif row.trigger_selector == "RUN_CONTEXT":
        owner = next(item for item in lock_index.REQUIRED_OWNER_LOCKS if item["path"] == RUN_CONTEXT_PATH.as_posix())
        lock_index.validate_owner_lock_contents(root, owner)
    elif row.trigger_selector == "PHYSICAL_IPA":
        from .archives import validate_ipa_archive

        validate_ipa_archive(path.read_bytes())


def validate_execution_receipt(
    row: UnresolvedRow, *, root: Path = ROOT, authorities: Mapping[str, bytes] = RECEIPT_AUTHORITIES,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    if row.trigger_kind is not TriggerKind.EXECUTION_EVIDENCE:
        raise _error("FINALIZATION_NOT_EXECUTION_ROW", row.oracle)
    envelope = canonical.load_canonical((root / row.trigger_target).read_bytes(), "finalization receipt")
    obj = canonical.require_exact_fields(envelope, ("payloadType", "payload", "signatures"), "finalization receipt")
    canonical.require_const(obj["payloadType"], RECEIPT_TYPE, "finalization receipt.payloadType")
    signatures = obj["signatures"]
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise _error("FINALIZATION_RECEIPT_SIGNATURE_COUNT", row.oracle)
    sig = canonical.require_exact_fields(signatures[0], ("keyid", "sig"), "finalization signature")
    key = authorities.get(sig["keyid"])
    if key is None:
        raise _error("FINALIZATION_NO_RECEIPT_AUTHORITY", row.oracle)
    try:
        payload_raw = base64.b64decode(obj["payload"], validate=True)
        signature = base64.b64decode(sig["sig"], validate=True)
    except Exception as error:
        raise _error("FINALIZATION_RECEIPT_BASE64", row.oracle) from error
    pae = b"DSSEv1 " + str(len(RECEIPT_TYPE)).encode() + b" " + RECEIPT_TYPE.encode() + b" " + str(len(payload_raw)).encode() + b" " + payload_raw
    try:
        crypto.verify_p256_p1363(pae, signature, key, label="finalization receipt")
    except CanonicalError as error:
        raise _error("FINALIZATION_RECEIPT_SIGNATURE", str(error)) from error
    payload = canonical.require_exact_fields(
        canonical.load_canonical(payload_raw, "finalization receipt payload"),
        ("schema_version", "oracle", "operation", "run_id", "performed_at", "outcome", "bindings"),
        "finalization receipt payload",
    )
    canonical.require_const(payload["schema_version"], 1, "receipt.schema_version")
    canonical.require_const(payload["oracle"], row.oracle, "receipt.oracle")
    canonical.require_const(payload["operation"], row.trigger_selector, "receipt.operation")
    canonical.require_const(payload["outcome"], "PASS", "receipt.outcome")
    canonical.require_rfc3339_utc(payload["performed_at"], "receipt.performed_at")
    if expected_run_id is None or payload["run_id"] != expected_run_id:
        raise _error("FINALIZATION_RECEIPT_RUN_BINDING", row.oracle)
    validate_operation_bindings(row.trigger_selector, payload["bindings"], root=root)
    if row.trigger_selector in {"OSV_ACQUISITION_RUN", "TRIVY_DB_ACQUISITION_RUN", "TRIVY_JAVA_DB_ACQUISITION_RUN"}:
        fetched = canonical.instant(payload["bindings"]["fetched_at"])
        performed = canonical.instant(payload["performed_at"])
        if performed < fetched or performed - fetched >= 86400:
            raise _error("FEED_ACQUISITION_FRESHNESS_INVALID", row.oracle)
    if row.trigger_selector == "TEARDOWN_INVENTORY_SEAL_RUN":
        context = root / RUN_CONTEXT_PATH
        if not context.is_file():
            raise _error("TEARDOWN_SEAL_CONTEXT_ABSENT", row.oracle)
        validate_teardown_seal_bindings(
            payload["bindings"],
            expected_inventory_digest=canonical.sha256_hex(
                (root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()
            ),
            expected_context_digest=canonical.sha256_hex(context.read_bytes()),
            expected_controller_digest=canonical.sha256_hex(
                (root / "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json").read_bytes()
            ),
        )
    return payload


def _digest(value: Any, label: str) -> None:
    try:
        canonical.require_bare_digest(value, label)
    except CanonicalError as error:
        raise _error("FINALIZATION_OPERATION_BINDING_DIGEST", str(error)) from error


def validate_operation_bindings(operation: str, value: Any, *, root: Path = ROOT) -> None:
    """Validate the operation-specific facts authenticated by a receipt."""

    if operation == "TEARDOWN_INVENTORY_SEAL_RUN":
        return
    if operation == "IPA_PUBLICATION_RETENTION_RUN":
        fields = (
            "physical_ipa_sha256", "later_of_boundary", "authorized_digest_verified_stream",
            "public_endpoint_absent", "cdn_cache_absent", "d0_archive_absent",
            "installable_before_boundary", "crypto_erasure_complete",
            "public_digest_evidence_verifies_after_erasure", "approval_refs_non_linkable",
        )
        bindings = canonical.require_exact_fields(value, fields, "IPA publication bindings")
        _digest(bindings["physical_ipa_sha256"], "IPA publication.physical_ipa_sha256")
        canonical.require_rfc3339_utc(bindings["later_of_boundary"], "IPA publication.later_of_boundary")
        for name in fields[2:]:
            if bindings[name] is not True:
                raise _error("IPA_PUBLICATION_ASSERTION_FAILED", name)
        return
    acquisition = {
        "OSV_ACQUISITION_RUN": ("https://storage.googleapis.com/osv-vulnerabilities/all.zip", 2**32),
        "TRIVY_DB_ACQUISITION_RUN": ("oci://ghcr.io/aquasecurity/trivy-db:2", 2**32),
        "TRIVY_JAVA_DB_ACQUISITION_RUN": ("oci://ghcr.io/aquasecurity/trivy-java-db:1", 2**32),
    }
    if operation in acquisition:
        bindings = canonical.require_exact_fields(
            value, ("source_uri", "object_sha256", "stored_bytes", "fetched_at", "time_proof_sha256"),
            "feed acquisition bindings",
        )
        expected_uri, maximum = acquisition[operation]
        if bindings["source_uri"] != expected_uri:
            raise _error("FEED_ACQUISITION_SOURCE_MISMATCH", operation)
        _digest(bindings["object_sha256"], "feed acquisition.object_sha256")
        _digest(bindings["time_proof_sha256"], "feed acquisition.time_proof_sha256")
        if not isinstance(bindings["stored_bytes"], int) or isinstance(bindings["stored_bytes"], bool) or not 0 < bindings["stored_bytes"] <= maximum:
            raise _error("FEED_ACQUISITION_SIZE_INVALID", operation)
        canonical.require_rfc3339_utc(bindings["fetched_at"], "feed acquisition.fetched_at")
        return
    if operation == "TRIVY_REBUILD_REVIEW_RUN":
        bindings = canonical.require_exact_fields(
            value, ("image_digest", "feed_bundle_sha256", "preactivation_sha256", "signature_bundle_sha256", "accepted_status", "clean_rebuild", "review_outcome"),
            "Trivy activation bindings",
        )
        for name in ("feed_bundle_sha256", "preactivation_sha256", "signature_bundle_sha256"):
            _digest(bindings[name], f"Trivy activation.{name}")
        validate_image_reference(bindings["image_digest"], "Trivy activation image")
        if bindings["accepted_status"] != "ACCEPTED_RELEASE_TRUST_INPUT" or bindings["clean_rebuild"] is not True or bindings["review_outcome"] != "PASS":
            raise _error("TRIVY_ACTIVATION_ASSERTION_FAILED", operation)
        return
    if operation.endswith("_IMAGE_PULL_RUN"):
        bindings = canonical.require_exact_fields(value, ("image_reference", "manifest_sha256", "pulled_at"), "image pull bindings")
        validate_image_reference(bindings["image_reference"], operation)
        _digest(bindings["manifest_sha256"], "image pull.manifest_sha256")
        canonical.require_rfc3339_utc(bindings["pulled_at"], "image pull.pulled_at")
        return
    if operation.endswith("_DIAGNOSTICS_RUN"):
        fields = ("dependency", "process", "api", "filesystem", "dns", "packet", "endpoint", "no_stable_install_id", "retention_at_most_24h")
        bindings = canonical.require_exact_fields(value, fields, "diagnostics bindings")
        if any(bindings[name] is not True for name in fields):
            raise _error("MOBILE_DIAGNOSTICS_ASSERTION_FAILED", operation)
        return
    if operation.endswith("_UPGRADE_ROLLBACK_RUN"):
        fields = ("transactional_migration", "injected_crash_rollback", "no_partial_store", "nonexportable_keys_not_exported", "prohibited_downgrade_rejected")
        bindings = canonical.require_exact_fields(value, fields, "upgrade bindings")
        if any(bindings[name] is not True for name in fields):
            raise _error("MOBILE_UPGRADE_ASSERTION_FAILED", operation)
        return
    privacy_operations = {
        "ONLINE_CROSS_SESSION_UNLINKABILITY_RUN": ("PID_SD_JWT_VC", "CROSS_SESSION"),
        "ONLINE_TWO_RP_UNLINKABILITY_RUN": ("PID_SD_JWT_VC", "TWO_RP"),
        "ONLINE_ISSUER_PROVIDER_COLLUSION_RUN": ("PID_SD_JWT_VC", "ISSUER_PROVIDER_COLLUSION"),
        "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN": ("PID_MDOC", "CROSS_SESSION"),
        "PROXIMITY_TWO_RP_UNLINKABILITY_RUN": ("PID_MDOC", "TWO_RP"),
        "PROXIMITY_ISSUER_PROVIDER_COLLUSION_RUN": ("PID_MDOC", "ISSUER_PROVIDER_COLLUSION"),
    }
    if operation in privacy_operations:
        bindings = canonical.require_exact_fields(
            value,
            (
                "format", "comparison", "session_observation_count",
                "relying_party_observation_count", "colluding_parties",
                "wire_visible_values", "permitted_log_fields", "linked_values",
            ),
            "presentation privacy comparison bindings",
        )
        expected_format, expected_comparison = privacy_operations[operation]
        canonical.require_const(bindings["format"], expected_format, "privacy comparison.format")
        canonical.require_const(bindings["comparison"], expected_comparison, "privacy comparison.comparison")
        for name in ("session_observation_count", "relying_party_observation_count"):
            count = bindings[name]
            if not isinstance(count, int) or isinstance(count, bool) or count < 1:
                raise _error("PRIVACY_COMPARISON_COUNT", f"{operation}:{name}")
        if bindings["session_observation_count"] < 2:
            raise _error("PRIVACY_COMPARISON_SESSION_COUNT", operation)
        if expected_comparison == "TWO_RP" and bindings["relying_party_observation_count"] < 2:
            raise _error("PRIVACY_COMPARISON_RP_COUNT", operation)
        parties = bindings["colluding_parties"]
        if expected_comparison == "ISSUER_PROVIDER_COLLUSION" and parties != ["ISSUER", "WALLET_PROVIDER"]:
            raise _error("PRIVACY_COMPARISON_PARTIES", operation)
        for name in ("wire_visible_values", "permitted_log_fields", "linked_values"):
            items = bindings[name]
            if not isinstance(items, list) or len(items) != len(set(items)) or any(not isinstance(item, str) or not item for item in items):
                raise _error("PRIVACY_COMPARISON_VALUE_SET", f"{operation}:{name}")
        inventory = _load(Path("infra/platform/release/presentation-privacy-inventory.jcs.json"), root)
        row = next(item for item in inventory["formats"] if item["format"] == expected_format)
        if set(bindings["wire_visible_values"]) != set(row["wire_visible_values"]):
            raise _error("PRIVACY_COMPARISON_WIRE_INVENTORY_MISMATCH", operation)
        if set(bindings["permitted_log_fields"]) != set(row["permitted_log_fields"]):
            raise _error("PRIVACY_COMPARISON_LOG_INVENTORY_MISMATCH", operation)
        if set(bindings["linked_values"]) & set(row["forbidden_stable_values"]):
            raise _error("PRIVACY_COMPARISON_FORBIDDEN_LINK", operation)
        allowed_residuals = _declared_residual_values(row)
        if not set(bindings["linked_values"]).issubset(allowed_residuals):
            raise _error("PRIVACY_COMPARISON_UNDECLARED_RESIDUAL", operation)
        return
    raise _error("FINALIZATION_OPERATION_BINDING_UNKNOWN", operation)


def _declared_residual_values(row: Mapping[str, Any]) -> set[str]:
    residuals = row["declared_linkable_residuals"]
    allowed = set(residuals)
    known_fields = set(row["wire_visible_values"]) | set(row["permitted_log_fields"])
    for entry in residuals:
        for token in re.findall(r"[A-Za-z0-9_]+", entry):
            if token in known_fields or re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+", token):
                allowed.add(token)
    return allowed


def validate_teardown_seal_bindings(
    value: Any, *, expected_inventory_digest: str, expected_context_digest: str,
    expected_controller_digest: str,
) -> None:
    fields = (
        "inventory_sha256", "context_lock_sha256", "controller_sha256", "source_commit",
        "previous_slot_state", "seal_sequence", "planned_environment_teardown_at",
        "root_horizon", "leaf_horizon", "status_horizon", "credential_horizon",
        "retention_cap_horizon",
    )
    bindings = canonical.require_exact_fields(value, fields, "teardown seal bindings")
    canonical.require_const(bindings["inventory_sha256"], expected_inventory_digest, "teardown seal.inventory_sha256")
    canonical.require_const(bindings["context_lock_sha256"], expected_context_digest, "teardown seal.context_lock_sha256")
    canonical.require_const(bindings["controller_sha256"], expected_controller_digest, "teardown seal.controller_sha256")
    canonical.require_source_commit(bindings["source_commit"], "teardown seal.source_commit")
    if bindings["previous_slot_state"] != "EMPTY" or bindings["seal_sequence"] != 1:
        raise _error("TEARDOWN_SECOND_SEAL_REJECTED", "slot is not the one empty one-way slot")
    horizon = canonical.require_rfc3339_utc(
        bindings["planned_environment_teardown_at"], "teardown seal.planned_environment_teardown_at"
    )
    for name in ("root_horizon", "leaf_horizon", "status_horizon", "credential_horizon", "retention_cap_horizon"):
        if bindings[name] != horizon:
            raise _error("TEARDOWN_HORIZON_DIVERGENCE", name)


def continue_release_context(*, root: Path = ROOT) -> dict[str, Any]:
    """Read and validate .50's context; this function has no allocation path."""
    row = next(item for item in parse_unresolved_ledger(root=root) if item.trigger_selector == "RUN_CONTEXT")
    _validate_artifact(row, root)
    return canonical.load_canonical((root / RUN_CONTEXT_PATH).read_bytes(), "release run context")


def validate_image_reference(reference: str, label: str) -> None:
    if not isinstance(reference, str) or "@sha256:" not in reference:
        raise _error("FINALIZATION_IMAGE_NOT_DIGEST_PINNED", label)
    digest = reference.rsplit("@sha256:", 1)[1]
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or digest == "0" * 64:
        raise _error("FINALIZATION_IMAGE_DIGEST_INVALID", label)


def assert_candidate_freeze(*, root: Path = ROOT) -> None:
    """Exercise all offline gates, then reject until every oracle is real."""
    validate_offline_material(root=root)
    pending = unresolved_rows(root=root)
    if pending:
        raise _error("FINALIZATION_UNRESOLVED_QUALIFICATION", ",".join(row.oracle for row in pending))


def validate_offline_material(*, root: Path = ROOT) -> None:
    _validate_indexed_and_published_inputs(root)
    validate_security_map(root)
    validate_privacy_inventory(root)
    validate_upstream_disposition(root)
    validate_teardown_inventory(root)
    validate_compose_image_resolution(root)
    # This call intentionally reaches the real repository, over the profile
    # the build selects.  Its current exact result is an absent first owner
    # lock, never an accepted partial index.
    try:
        lock_index.expected_repository_rows(root, lock_index.SELECTED_LOCK_INDEX)
    except CanonicalError as error:
        if "required tracked input is absent" not in str(error):
            raise


def validate_compose_image_resolution(root: Path) -> None:
    text = (root / "infra/iam/compose.yaml").read_text(encoding="utf-8")
    required = {
        "keycloak": "KEYCLOAK_IMAGE_PULL_RUN", "openbao": "OPENBAO_IMAGE_PULL_RUN",
        "edge": "NGINX_EDGE_IMAGE_PULL_RUN", "spire": "SPIRE_IMAGE_PULL_RUN",
        "guacamole": "GUACAMOLE_IMAGE_PULL_RUN",
    }
    rows = {row.trigger_selector for row in parse_unresolved_ledger(root=root)}
    current = None
    images: dict[str, str] = {}
    services_seen: set[str] = set()
    for line in text.splitlines():
        service = re.fullmatch(r"  ([a-z0-9-]+):", line)
        if service:
            current = service.group(1)
            services_seen.add(current)
        image = re.fullmatch(r'    image:\s*["\']?([^"\']+)["\']?', line)
        if image and current is not None:
            images[current] = image.group(1).strip()
    for service, oracle in required.items():
        if service not in services_seen:
            raise _error("FINALIZATION_IMAGE_COMPONENT_ABSENT", service)
        if service in images:
            validate_image_reference(images[service], service)
        elif oracle not in rows:
            raise _error("FINALIZATION_IMAGE_UNRESOLVED_ROW_ABSENT", service)


def _validate_indexed_and_published_inputs(root: Path) -> None:
    """Recompute every available baseline/schema/manifest/MobSF input pin."""

    required_baseline = (
        "baseline/versions.lock",
        "baseline/conformance-profile.md",
        "baseline/test-profiles/onboarding-synthetic-v1.yaml",
    )
    for relative in required_baseline:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            raise _error("PUBLISHED_BASELINE_INPUT_ABSENT", relative)
    registry = _component_registry()
    try:
        registry.validate_repository(root)
    except Exception as error:
        raise _error("PUBLISHED_COMPONENT_MANIFEST_CLOSURE", str(error)) from error
    for owner in lock_index.REQUIRED_OWNER_LOCKS:
        schema = root / owner["schema_path"]
        if not schema.is_file() or schema.is_symlink():
            raise _error("PUBLISHED_OWNER_SCHEMA_ABSENT", owner["schema_path"])
    common = root / lock_index.COMPONENT_MANIFEST_SCHEMA_PATH
    if not common.is_file() or common.is_symlink():
        raise _error("PUBLISHED_COMPONENT_SCHEMA_ABSENT", common.as_posix())
    toolchains = canonical.load_canonical(
        (root / "scripts/build/toolchains.lock.json").read_bytes(), "toolchains lock"
    )
    lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[5])
    expected_baseline = canonical.sha256_hex((root / "baseline/versions.lock").read_bytes())
    if toolchains.get("baseline_versions_lock_sha256") != expected_baseline:
        raise _error("PUBLISHED_BASELINE_DIGEST_MISMATCH", "toolchains lock")
    mobile = toolchains.get("mobile_static_assessment")
    if not isinstance(mobile, dict) or mobile.get("tool_id") != "MOBSF":
        raise _error("MOBSF_AUTHORITATIVE_ROW_ABSENT", "toolchains lock")
    pairs = (
        ("policy_path", "policy_sha256"), ("config_path", "config_sha256"),
        ("command_path", "command_sha256"), ("rule_data_path", "rule_data_sha256"),
        ("assessment_request_schema_path", "assessment_request_schema_sha256"),
        ("normalized_result_schema_path", "normalized_result_schema_sha256"),
    )
    for path_field, digest_field in pairs:
        relative = mobile.get(path_field)
        if not isinstance(relative, str) or not (root / relative).is_file():
            raise _error("MOBSF_STATIC_INPUT_ABSENT", path_field)
        if canonical.sha256_hex((root / relative).read_bytes()) != mobile.get(digest_field):
            raise _error("MOBSF_STATIC_INPUT_DIGEST_MISMATCH", relative)
    config = canonical.load_canonical((root / mobile["config_path"]).read_bytes(), "MobSF config")
    if config.get("disabled_check_ids") != []:
        raise _error("MOBSF_ALLOWLIST_NOT_ZERO", "disabled_check_ids")
    schema_b64 = (root / "infra/platform/release/fixtures/osv-schema-v1.8.0.json.b64").read_bytes()
    try:
        schema_raw = base64.b64decode(b"".join(schema_b64.split()), validate=True)
    except Exception as error:
        raise _error("OSV_SCHEMA_FIXTURE_BASE64", str(error)) from error
    from .supply_chain import validate_osv_schema_pin

    validate_osv_schema_pin(schema_raw, root)
    dossier_sections = (
        "## Purpose and boundary", "## Interfaces and dependencies",
        "## State, data and trust", "## Security, privacy and failure handling",
        "## Deployment and operations", "## Verification and traceability",
        "## Decisions, risks and deviations",
    )
    for component in registry.COMPONENTS:
        if not component.active:
            continue
        relative = f"docs/components/{component.component_id.lower()}.md"
        path = root / relative
        if not path.is_file():
            raise _error("GOV003_DOSSIER_ABSENT", component.component_id)
        text = path.read_text(encoding="utf-8")
        missing = [section for section in dossier_sections if section not in text]
        if missing:
            raise _error("GOV003_DOSSIER_INCOMPLETE", f"{component.component_id}:{missing[0]}")


def _load(path: Path, root: Path) -> dict[str, Any]:
    value = canonical.load_canonical((root / path).read_bytes(), path.as_posix())
    return canonical.require_object(value, path.as_posix())


def _component_registry() -> Any:
    path = ROOT / "scripts/build/component_registry.py"
    spec = importlib.util.spec_from_file_location("_bgow_finalization_registry", path)
    if spec is None or spec.loader is None:
        raise _error("FINALIZATION_COMPONENT_REGISTRY", "cannot load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def validate_security_map(root: Path) -> None:
    obj = _load(Path("infra/platform/release/component-abuse-case-map.jcs.json"), root)
    canonical.require_exact_fields(
        obj,
        ("schema_version", "profile_id", "execution_overlay", "execution_producer", "applicability_groups"),
        "component abuse-case map",
    )
    canonical.require_const(obj["schema_version"], 1, "component abuse-case map.schema_version")
    # The map is a RELEASE-TIME active-component bijection, so its profile and
    # overlay are the selected ones rather than retyped parent literals.
    registry_module = _component_registry()
    canonical.require_const(
        obj["profile_id"],
        registry_module.SELECTED_PROFILE_ID,
        "component abuse-case map.profile_id",
    )
    canonical.require_const(
        obj["execution_overlay"],
        registry_module.SELECTED_OVERLAY,
        "component abuse-case map.execution_overlay",
    )
    canonical.require_const(
        obj["execution_producer"],
        {
            "record": "scripts/release/SECURITY-EXIT.json",
            "public_gate": "make verify-build-foundation",
            "executed_test": "SecurityExitRecordTests.test_every_mapping_passes_control_and_fails_its_own_deletion",
        },
        "component abuse-case map.execution_producer",
    )
    try:
        security_record = json.loads(
            (root / "scripts/release/SECURITY-EXIT.json").read_text(encoding="utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _error("SECURITY_MAP_EXECUTION_SOURCE", str(error)) from error
    security_rows = security_record.get("abuse_case_mappings")
    if not isinstance(security_rows, list):
        raise _error("SECURITY_MAP_EXECUTION_SOURCE", "security exit mappings absent")
    executed = {
        row.get("abuse_case_id"): row
        for row in security_rows
        if isinstance(row, dict)
    }
    if set(executed) != security_exit.APPLICABLE_ABUSE_CASES or security_record.get("unresolved_findings") != []:
        raise _error("SECURITY_MAP_EXECUTION_SOURCE", "independent executed case set is incomplete")
    rows = obj.get("applicability_groups")
    if not isinstance(rows, list) or not rows:
        raise _error("SECURITY_MAP_SCHEMA", "applicability_groups")
    expected = {item.component_id for item in _component_registry().COMPONENTS if item.active}
    actual: set[str] = set()
    mapped: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"group_id", "components", "applicable_abuse_cases"}:
            raise _error("SECURITY_MAP_COMPONENT_SCHEMA", "applicability group")
        components = row["components"]
        if not isinstance(components, list) or not components or len(components) != len(set(components)) or not set(components) <= expected:
            raise _error("SECURITY_MAP_COMPONENT_BIJECTION", row.get("group_id", "?"))
        actual.update(components)
        cases = row.get("applicable_abuse_cases")
        if not isinstance(cases, list) or not cases:
            raise _error("SECURITY_MAP_UNMAPPED_APPLICABLE_CASE", row["group_id"])
        if len(cases) != len(set(cases)) or any(case not in executed for case in cases):
            raise _error("SECURITY_MAP_UNEXECUTED_CASE", row["group_id"])
        mapped.update(cases)
    if actual != expected:
        raise _error("SECURITY_MAP_COMPONENT_BIJECTION", "active component mismatch")
    baseline_group = next((row for row in rows if row.get("group_id") == "ALL_ACTIVE_RELEASE_TARGETS"), None)
    if baseline_group is None or set(baseline_group["components"]) != expected or not {
        "ARTIFACT_SET_DRIFT", "SECURITY_EXIT_MAPPING_OR_GATE_BYPASS"
    }.issubset(baseline_group["applicable_abuse_cases"]):
        raise _error("SECURITY_MAP_EXIT_GATE_BYPASS", "all active release targets")
    if mapped != security_exit.APPLICABLE_ABUSE_CASES:
        raise _error("SECURITY_MAP_UNMAPPED_APPLICABLE_CASE", "system-wide executed case set")
    _validate_component_negative_gates(root, expected)


def _validate_component_negative_gates(root: Path, expected: set[str]) -> None:
    """Bind each active component to one concrete negative gate or exact gap."""

    headers = (
        "component_id", "abuse_case_id", "state", "source", "selector",
        "public_gate", "observed_outcome",
    )
    lines = (root / COMPONENT_NEGATIVE_GATES_PATH).read_text(encoding="utf-8").splitlines()
    if not lines or tuple(lines[0].split("\t")) != headers:
        raise _error("SECURITY_COMPONENT_GATE_HEADERS", "header drift")
    rows: list[dict[str, str]] = []
    for number, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) != len(headers) or any(not cell for cell in cells):
            raise _error("SECURITY_COMPONENT_GATE_ROW", f"line {number}")
        rows.append(dict(zip(headers, cells, strict=True)))
    components = [row["component_id"] for row in rows]
    if components != sorted(expected) or len(components) != len(set(components)):
        raise _error("SECURITY_COMPONENT_GATE_BIJECTION", "active component set")
    if len({row["abuse_case_id"] for row in rows}) != len(rows):
        raise _error("SECURITY_COMPONENT_ABUSE_CASE_DUPLICATE", "abuse_case_id")
    registry = {item.component_id: item for item in _component_registry().COMPONENTS}
    repository_tests = _repository_test_sources(root)
    for row in rows:
        component = registry[row["component_id"]]
        reachable = _component_negative_sources(root, component, repository_tests)
        if row["state"] == "EXECUTED_BY_REQUIRED_GATE":
            if row["public_gate"] not in {
                "./scripts/build/run-target.sh verify", "make verify-build-foundation",
            } or row["observed_outcome"] != "REJECTION_ASSERTED_BY_TEST":
                raise _error("SECURITY_COMPONENT_GATE_NOT_EXECUTED", row["component_id"])
            source = root / row["source"]
            if source not in reachable:
                raise _error("SECURITY_COMPONENT_GATE_SOURCE", row["component_id"])
            if row["selector"] not in source.read_text(encoding="utf-8"):
                raise _error("SECURITY_COMPONENT_GATE_SELECTOR", row["component_id"])
        elif row["state"] == "NO_COMPONENT_NEGATIVE_PATH_REACHABLE_OFFLINE":
            if (row["source"], row["selector"], row["public_gate"], row["observed_outcome"]) != (
                "NONE", "NONE", "NONE", "UNREACHABLE_OFFLINE",
            ):
                raise _error("SECURITY_COMPONENT_GATE_GAP", row["component_id"])
            if reachable:
                relative = reachable[0].relative_to(root).as_posix()
                raise _error(
                    "SECURITY_COMPONENT_GATE_REACHABLE_BUT_UNMAPPED",
                    f"{row['component_id']}:{relative}",
                )
        else:
            raise _error("SECURITY_COMPONENT_GATE_STATE", row["component_id"])


def _repository_test_sources(root: Path) -> tuple[Path, ...]:
    """Enumerate the whole repository test-source space, not component roots."""

    suffixes = {".go", ".js", ".kt", ".mjs", ".py", ".swift", ".ts", ".tsx"}
    listed = subprocess.run(
        [
            "git", "-C", str(root), "ls-files", "--cached", "--others",
            "--exclude-standard", "-z",
        ],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if listed.returncode == 0:
        paths = (root / raw.decode("utf-8") for raw in listed.stdout.split(b"\0") if raw)
    else:
        # Mutation tests use a minimal repository-shaped scratch tree without
        # Git metadata. It is small, so the same repository-wide walk is safe.
        paths = root.rglob("*")
    return tuple(sorted(
        (
            path for path in paths
            if path.is_file() and not path.is_symlink()
            and path.suffix in suffixes
            and any(marker in path.name.lower() for marker in ("test", "spec"))
        ),
        key=lambda path: path.relative_to(root).as_posix(),
    ))


def _component_negative_sources(
    root: Path, component: Any, repository_tests: tuple[Path, ...]
) -> tuple[Path, ...]:
    """Find component negatives anywhere their test source can be stored."""

    component_root = Path(component.path).parent
    component_reference = component_root.as_posix()
    result = []
    for path in repository_tests:
        relative = path.relative_to(root)
        local = relative == component_root or component_root in relative.parents
        if local:
            result.append(path)
            continue
        text = path.read_text(encoding="utf-8")
        if component.component_id in text or component_reference in text:
            result.append(path)
    return tuple(result)


def validate_privacy_inventory(root: Path) -> None:
    obj = _load(Path("infra/platform/release/presentation-privacy-inventory.jcs.json"), root)
    canonical.require_exact_fields(
        obj, ("schema_version", "profile_id", "formats"), "presentation privacy inventory"
    )
    canonical.require_const(obj["schema_version"], 1, "presentation privacy inventory.schema_version")
    canonical.require_const(obj["profile_id"], "onboarding-synthetic-v1", "presentation privacy inventory.profile_id")
    formats = obj.get("formats")
    if not isinstance(formats, list) or {row.get("format") for row in formats} != {"PID_MDOC", "PID_SD_JWT_VC"}:
        raise _error("PRIVACY_FORMAT_SET", "both presentation formats required")
    for row in formats:
        expected_producers = {
            "PID_MDOC": {
                "public_entrypoint": "bg.openwallet.androidwallet.ProximityPresentationClient.respond",
                "required_gate": "./scripts/build/run-target.sh verify",
                "test": "qr-ble-four-keys-readerauth-ac1",
                "source": "integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/ProximityPresentationE2eTest.kt",
            },
            "PID_SD_JWT_VC": {
                "public_entrypoint": "bg.openwallet.verifier.VerifierFacade.start",
                "required_gate": "./scripts/build/run-target.sh verify",
                "test": "happy-path-ac1-ac5",
                "source": "integration/presentation/online/src/test/kotlin/bg/openwallet/integration/presentationonline/OnlinePresentationE2eTest.kt",
            },
        }
        if row.get("execution_producer") != expected_producers[row["format"]]:
            raise _error("PRIVACY_PUBLIC_PATH_PRODUCER", row["format"])
        producer_source = (root / row["execution_producer"]["source"]).read_text(encoding="utf-8")
        required_source_tokens = {
            "PID_MDOC": ("ProximityPresentationClient()", "wallet.respond(", "preparedProximityFlow()"),
            "PID_SD_JWT_VC": ("verifier.facade.start(PresentationIntent", "OnlinePresentationClient()", "preparedOnlineFlow()"),
        }
        if any(token not in producer_source for token in required_source_tokens[row["format"]]):
            raise _error("PRIVACY_PUBLIC_PATH_PRODUCER", row["format"])
        forbidden = row.get("forbidden_stable_values")
        if not isinstance(forbidden, list) or not forbidden:
            raise _error("PRIVACY_FORBIDDEN_SET", row.get("format", "?"))
        visible = row.get("wire_visible_values")
        logs = row.get("permitted_log_fields")
        residuals = row.get("declared_linkable_residuals")
        if not all(isinstance(value, list) for value in (visible, logs, residuals)):
            raise _error("PRIVACY_INVENTORY_SCHEMA", row["format"])
        if set(forbidden) & set(visible + logs):
            raise _error("PRIVACY_FORBIDDEN_VALUE_PRESENT", row["format"])
        _validate_presentation_observation_source(root, row["format"], row["execution_producer"])

    # Credential/status and lifecycle facts are independent verifier inputs,
    # so bind both formats to the committed trust/status and lifecycle result
    # sets rather than copying candidate-authored outcomes into this inventory.
    for composition_path in (
        "integration/presentation/trust-status/trust-status-composition-v1.jcs.json",
        "integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json",
    ):
        composition = canonical.load_canonical(
            (root / composition_path).read_bytes(), f"privacy observation {composition_path}"
        )
        if "integration_results" in composition:
            result_path = composition["integration_results"]["expected_results"]
            result_digest = composition["integration_results"]["expected_results_sha256"]
        else:
            result_path = composition["expected_results"]
            result_digest = composition["expected_results_sha256"]
        result_raw = (root / result_path).read_bytes()
        canonical.load_canonical(result_raw, f"privacy observation {result_path}")
        if canonical.sha256_hex(result_raw) != result_digest:
            raise _error("PRIVACY_OBSERVATION_DIGEST_MISMATCH", result_path)

    required_comparisons = {
        "ONLINE_CROSS_SESSION_UNLINKABILITY_RUN",
        "ONLINE_TWO_RP_UNLINKABILITY_RUN",
        "ONLINE_ISSUER_PROVIDER_COLLUSION_RUN",
        "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN",
        "PROXIMITY_TWO_RP_UNLINKABILITY_RUN",
        "PROXIMITY_ISSUER_PROVIDER_COLLUSION_RUN",
    }
    ledger_operations = {row.trigger_selector for row in parse_unresolved_ledger(root=root)}
    if not required_comparisons <= ledger_operations:
        raise _error("PRIVACY_COMPARISON_UNRESOLVED_ROW_ABSENT", "six format-specific comparisons")


def _validate_presentation_observation_source(
    root: Path, format_id: str, producer: Mapping[str, str]
) -> None:
    sources = {
        "PID_MDOC": (
            "integration/presentation/proximity/proximity-presentation-composition-v1.jcs.json",
            "AC1_QR_BLE_SUITE1_FOUR_KEYS_RP_READERAUTH_BOTH_CLIENTS",
            ("preparedProximityFlow()", "PASS AC1_QR_BLE_SUITE1_FOUR_KEYS_RP_READERAUTH_BOTH_CLIENTS"),
        ),
        "PID_SD_JWT_VC": (
            "integration/presentation/online/online-presentation-composition-v1.jcs.json",
            "AC1_ATOMIC_PID_MINIMIZED_BOTH_CLIENTS",
            ("preparedOnlineFlow()", "PASS AC1_ATOMIC_PID_MINIMIZED_BOTH_CLIENTS"),
        ),
    }
    composition_path, acceptance_proof, transcript_tokens = sources[format_id]
    composition = canonical.load_canonical(
        (root / composition_path).read_bytes(), f"presentation composition {format_id}"
    )
    results = composition["integration_results"]
    expected_raw = (root / results["expected_results"]).read_bytes()
    expected = canonical.load_canonical(expected_raw, f"presentation expected results {format_id}")
    if canonical.sha256_hex(expected_raw) != results["expected_results_sha256"]:
        raise _error("PRIVACY_OBSERVATION_DIGEST_MISMATCH", format_id)
    if acceptance_proof not in expected.get("acceptance_proofs", []):
        raise _error("PRIVACY_OBSERVATION_ACCEPTANCE_PROOF", format_id)
    if format_id == "PID_MDOC":
        if expected.get("disclosure", {}).get("attributes") != {"age_over_18": True} or expected.get("transport", {}).get("network_sockets") != 0:
            raise _error("PRIVACY_OBSERVATION_RESULT_SHAPE", format_id)
    elif expected.get("encryption", {}).get("alg") != "ECDH-ES" or expected.get("encryption", {}).get("curve") != "P-256":
        raise _error("PRIVACY_OBSERVATION_RESULT_SHAPE", format_id)
    transcript_source = (root / producer["source"]).read_text(encoding="utf-8")
    if any(token not in transcript_source for token in transcript_tokens):
        raise _error("PRIVACY_OBSERVATION_TRANSCRIPT_PRODUCER", format_id)


def validate_upstream_disposition(root: Path) -> None:
    obj = _load(Path("infra/platform/release/upstream-reuse-disposition.jcs.json"), root)
    rows = obj.get("components")
    required = {"path", "gitlink_commit", "reuse_class", "decision", "bounded_scope", "licence_disposition", "sbom_disposition", "synthetic_hardening_gaps", "prohibited_demo_defaults", "maintenance_owner"}
    if not isinstance(rows, list) or not rows:
        raise _error("UPSTREAM_DISPOSITION_EMPTY", "components")
    stack = (root / "docs/architecture/implementation-technology-stack.md").read_text(encoding="utf-8")
    adoption = stack.split("## 3. EU reuse ядро", 1)[1].split("\n## ", 1)[0]
    expected_paths: set[str] = set()
    for line in adoption.splitlines():
        if "SELECTED" in line or "isolated test-only dependency" in line:
            expected_paths.update(
                match.removeprefix("../../")
                for match in re.findall(r"\(\.\./\.\./(upstream/[^)]+)\)", line)
            )
    declared_paths = {row.get("path") for row in rows if isinstance(row, dict)}
    if declared_paths != expected_paths or len(rows) != len(expected_paths):
        raise _error("UPSTREAM_DISPOSITION_BIJECTION", "adopted component mismatch")
    output = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--stage", "-z"],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    index: dict[str, tuple[str, str]] = {}
    for record in output.split(b"\0"):
        if record:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_id, stage = metadata.decode("ascii").split()
            if stage == "0":
                index[raw_path.decode("utf-8")] = (mode, object_id)
    for row in rows:
        if set(row) != required:
            raise _error("UPSTREAM_DISPOSITION_FIELDS", str(row.get("path")))
        entry = index.get(row["path"])
        if entry is None or entry[0] != "160000" or entry[1] != row["gitlink_commit"]:
            raise _error("UPSTREAM_GITLINK_MISMATCH", row["path"])
        for field in required - {"synthetic_hardening_gaps", "prohibited_demo_defaults"}:
            if not row[field]:
                raise _error("UPSTREAM_DISPOSITION_MISSING", f"{row['path']}:{field}")
        if not row["synthetic_hardening_gaps"] or not row["prohibited_demo_defaults"]:
            raise _error("UPSTREAM_HARDENING_UNBOUNDED", row["path"])
        if any(item.get("state") != "BLOCKED_OR_REMOVED" for item in row["prohibited_demo_defaults"]):
            raise _error("UPSTREAM_DEMO_DEFAULT_ACTIVE", row["path"])


def validate_teardown_inventory(root: Path) -> None:
    inventory = _load(Path("infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json"), root)
    schema = json.loads(
        (root / "packages/contracts/generated/evidence/release-teardown-inventory-v1.schema.json").read_text(encoding="utf-8")
    )
    try:
        from .supply_chain import _validate_json_schema

        _validate_json_schema(inventory, schema, schema, "teardown inventory")
    except Exception as error:
        raise _error("TEARDOWN_INVENTORY_SCHEMA", str(error)) from error
    sources = _derive_teardown_topology(root)
    for name in ("static_routes", "dynamic_route_cases", "purge_surfaces"):
        rows = inventory.get(name)
        if not isinstance(rows, list) or len({canonical.canonicalize(row) for row in rows}) != len(rows):
            raise _error("TEARDOWN_DUPLICATE_ROW", name)
        source_rows = sources.get(name)
        if not isinstance(source_rows, list):
            raise _error("TEARDOWN_SOURCE_SCHEMA", name)
        declared = {canonical.canonicalize(row) for row in rows}
        authoritative = {canonical.canonicalize(row) for row in source_rows}
        if authoritative - declared:
            raise _error(f"TEARDOWN_{name.upper()}_INVENTORY_MISSING", "authoritative row absent")
        if declared - authoritative:
            raise _error(f"TEARDOWN_{name.upper()}_INVENTORY_EXTRA", "undeployed row present")
    expected_contract_routes: set[str] = set()
    for path in sorted((root / "packages/contracts").glob("*/v1/contract-model.json")):
        model = json.loads(path.read_text(encoding="utf-8"))
        if model.get("execution_disposition") == "READY":
            expected_contract_routes.update(
                f"{model['contract_id'].lower()}-{message['name'].lower().replace('_', '-')}"
                for message in model["messages"]
            )
    declared_contract_routes = {
        row["route_id"] for row in inventory["dynamic_route_cases"]
        if row["case_kind"] == "DECLARED_DYNAMIC_ROUTE"
    }
    if declared_contract_routes - expected_contract_routes:
        raise _error("TEARDOWN_HTTP_CONTRACT_EXTRA", sorted(declared_contract_routes - expected_contract_routes)[0])
    if expected_contract_routes - declared_contract_routes:
        raise _error("TEARDOWN_HTTP_CONTRACT_MISSING", sorted(expected_contract_routes - declared_contract_routes)[0])
    closure_raw = (root / "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json").read_bytes()
    digest = canonical.sha256_hex(closure_raw)
    if inventory.get("teardown_controller_artifact_sha256") != digest:
        raise _error("TEARDOWN_CONTROLLER_CLOSURE_MISMATCH", digest)
    closure = canonical.load_canonical(closure_raw, "teardown controller closure")
    adapters = {row["controller_adapter_id"]: row for row in closure["controller_adapters"]}
    for surface in inventory["purge_surfaces"]:
        adapter = adapters.get(surface["controller_adapter_id"])
        if adapter is None or surface["surface_kind"] not in adapter["supported_surface_kinds"] or not {"DELETE", "INSPECT_ABSENCE", "RESTART_PROBE", "RESTORE_PROBE"}.issubset(adapter["operations"]):
            raise _error("TEARDOWN_CONTROLLER_ADAPTER_UNRESOLVED", surface["surface_id"])


def _derive_teardown_topology(root: Path) -> dict[str, list[dict[str, Any]]]:
    """Derive the independent side from pre-BGOW-001.44 runtime artefacts.

    Static and fixed-unknown route cases come from the lifecycle controller's
    committed route definitions; declared dynamic cases come from READY
    contract models.  Purge surfaces come from component data-inventory tables
    and committed Compose named volumes.  No candidate-authored topology map is
    an input to this derivation.
    """

    fixture = canonical.load_canonical(
        (root / "integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json").read_bytes(),
        "lifecycle route definitions",
    )
    empty_digest = canonical.sha256_hex(b"")
    dynamic: list[dict[str, Any]] = []
    for path in sorted((root / "packages/contracts").glob("*/v1/contract-model.json")):
        model = json.loads(path.read_text(encoding="utf-8"))
        if model.get("execution_disposition") != "READY":
            continue
        for message in model["messages"]:
            route_id = f"{model['contract_id'].lower()}-{message['name'].lower().replace('_', '-')}"
            dynamic.append({
                "authority": "edge.bg-open-wallet.test",
                "case_id": f"declared-{route_id}",
                "case_kind": "DECLARED_DYNAMIC_ROUTE",
                "method": "POST",
                "path": f"/g1/{route_id}",
                "request_body_sha256": empty_digest,
                "route_id": route_id,
            })
    dynamic.extend(
        row for row in fixture["dynamic_route_cases"]
        if row["case_kind"] != "DECLARED_DYNAMIC_ROUTE"
    )

    surfaces: list[dict[str, Any]] = []
    registry = _component_registry()
    for component in registry.COMPONENTS:
        if not component.active:
            continue
        dossier = root / "docs/components" / f"{component.component_id.lower()}.md"
        if dossier.is_file():
            surfaces.extend(_data_inventory_surfaces(component.component_id, dossier.read_text(encoding="utf-8")))
        compose = root / Path(component.path).parent / "compose.yaml"
        if compose.is_file():
            surfaces.extend(_compose_volume_surfaces(component.component_id, compose.read_text(encoding="utf-8")))
    runtime_compose = root / "infra/platform/local/runtime.synthetic.yml"
    surfaces.extend(_compose_volume_surfaces("OPS-PLATFORM", runtime_compose.read_text(encoding="utf-8")))
    unique = {row["surface_id"]: row for row in surfaces}
    if len(unique) != len(surfaces):
        raise _error("TEARDOWN_SOURCE_DUPLICATE_SURFACE", "derived surface identifier collision")
    return {
        "static_routes": sorted(fixture["static_routes"], key=lambda row: (row["route_id"], row["authority"], row["path"])),
        "dynamic_route_cases": sorted(dynamic, key=lambda row: (row["case_id"], row["route_id"], row["authority"], row["path"], row["method"])),
        "purge_surfaces": sorted(surfaces, key=lambda row: (row["surface_id"], row["component_id"], row["surface_kind"])),
    }


def _surface_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", re.sub(r"`[^`]+`", "", value.lower())).strip("-")
    return slug[:160] or "state"


def _data_inventory_surfaces(component_id: str, dossier: str) -> list[dict[str, Any]]:
    marker = "## State, data and trust"
    if marker not in dossier:
        return []
    section = dossier.split(marker, 1)[1].split("\n## ", 1)[0]
    result: list[dict[str, Any]] = []
    for line in section.splitlines():
        if not line.startswith("|") or "Asset/state" in line or re.match(r"^\|[- :|]+$", line):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 5:
            continue
        asset, data_class, location, retention, _protection = cells
        searchable = " ".join((asset, data_class, location, retention)).lower()
        location_lower = location.lower()
        storage_words = ("store", "database", " db", "cache", "index", "journal", "archive", "boundary")
        teardown_words = ("teardown", "purge", "delete", "15 min", "15 минут", "24h", "24 h", "24 часа", "synthetic schedule", "environment lifecycle")
        if not any(word in location_lower for word in storage_words) or not any(word in searchable for word in teardown_words):
            continue
        if "cache" in location_lower:
            kind = "CACHE"
        elif "outbox" in searchable or "queue" in searchable:
            kind = "QUEUE"
        elif any(word in searchable for word in ("identity", "credential", "pid", "account", "holder", "person")):
            kind = "IDENTITY_STORE"
        else:
            kind = "APPLICATION_STORE"
        result.append({
            "component_id": component_id,
            "controller_adapter_id": "FIXTURE_FILESYSTEM_PURGE_ADAPTER",
            "hard_delete_seconds": 86400,
            "restore_probe_required": True,
            "surface_id": f"{component_id.lower()}-data-{_surface_slug(asset)}",
            "surface_kind": kind,
            "target_delete_seconds": 900,
        })
    return result


def _compose_volume_surfaces(component_id: str, text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    in_volumes = False
    result: list[dict[str, Any]] = []
    for line in lines:
        if line == "volumes:":
            in_volumes = True
            continue
        if in_volumes and line and not line.startswith((" ", "\t", "#")):
            break
        match = re.fullmatch(r"  ([A-Za-z0-9_.-]+):(?:\s*\{\})?", line) if in_volumes else None
        if match:
            name = match.group(1)
            result.append({
                "component_id": component_id,
                "controller_adapter_id": "FIXTURE_FILESYSTEM_PURGE_ADAPTER",
                "hard_delete_seconds": 86400,
                "restore_probe_required": True,
                "surface_id": f"{component_id.lower()}-compose-volume-{name.lower()}",
                "surface_kind": "PERSISTENT_VOLUME",
                "target_delete_seconds": 900,
            })
    return result
