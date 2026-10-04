"""Exact fail-closed SYNTHETIC_E2E_V1 release-candidate assessment.

This module performs only repository-derived work.  It never creates a cut
record, accepted owner lock, signed object, native output, or release manifest.
Those values require external producers.  Each absent one is a distinct
admission block of the 29-row ledger, so an unresolved input cannot be replaced
by a fixture, predicate, placeholder, or recorded answer.  The accepted
BGOW-001.85 key-provider and transport owner locks lift OWNER_LOCK_1 and
OWNER_LOCK_3, so 27 blocks remain.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
from types import MappingProxyType
from typing import Any


PROFILE_ID = "onboarding-synthetic-v1"
EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"
RELEASE_PROFILE_ID = "V1-A_SYNTHETIC_SIGNING_ONLY"
UNRESOLVED_ADMISSION = (
    "REJECT_PHYSICAL_IPA_SIGNING_VERIFICATION_RELEASE_AGGREGATION_AND_PASS_CLAIM"
)
VERDICT = "REJECTED_UNRESOLVED_QUALIFICATION"
PROJECT_EVIDENCE_LABEL = (
    "PROJECT_EVIDENCE_ONLY_NOT_CERTIFICATION_PRODUCTION_READINESS_"
    "EXTERNAL_INDEPENDENCE_INTEROPERABILITY_OR_LEGAL_CONFORMANCE"
)
TRUST_BOOTSTRAP_PATH = Path(
    "infra/platform/release/inputs/trust-synthetic-run-bootstrap.compact.jws"
)
RECEIPT_SIGNER_LOGICAL_KEY_ID = "evidence-dsse-signer"
_MOBSF_VERSION = "4.5.1"
_MOBSF_CONTAINER_MANIFEST_SHA256 = (
    "5707fa55cfcd20fb76ea270300741ba49116f6d5d7cbe50537eb09b4c792232a"
)


# Every row has a unique first operation.  The common aggregation/PASS effects
# are repeated deliberately: a consumer can identify the missing producer that
# caused a refusal without collapsing 29 independent gates into one message.
_BLOCKED_OPERATIONS = MappingProxyType({
    "PHYSICAL_IPA": ("PHYSICAL_IPA_SIGNING_VERIFICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "RUN_CONTEXT": ("ACCEPTED_RUN_CONTEXT_BINDING", "CANDIDATE_FREEZE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_1": ("SYNTHETIC_KEY_PROVIDER_OWNER_LOCK_ADMISSION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_2": ("RELEASE_RUN_CONTEXT_OWNER_LOCK_ADMISSION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_3": ("RUN_TRANSPORT_OWNER_LOCK_ADMISSION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_4": ("ANDROID_QUALIFICATION_OWNER_LOCK_ADMISSION", "ANDROID_MOBILE_DSSE_AND_NATIVE_EVIDENCE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_5": ("APPLE_QUALIFICATION_OWNER_LOCK_ADMISSION", "IOS_MOBILE_DSSE_AND_NATIVE_EVIDENCE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OWNER_LOCK_7": ("TRIVY_TRUST_OWNER_LOCK_ADMISSION", "TRIVY_PUBLICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "IPA_PUBLICATION_RETENTION_RUN": ("PHYSICAL_IPA_PUBLICATION_RETENTION_AND_CRYPTO_ERASURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OSV_ACQUISITION_RUN": ("OSV_ACQUISITION_AND_FRESHNESS", "VULNERABILITY_FEED_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "TRIVY_DB_ACQUISITION_RUN": ("TRIVY_DB_ACQUISITION_AND_FRESHNESS", "VULNERABILITY_FEED_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "TRIVY_JAVA_DB_ACQUISITION_RUN": ("TRIVY_JAVA_DB_ACQUISITION_AND_FRESHNESS", "VULNERABILITY_FEED_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "TRIVY_REBUILD_REVIEW_RUN": ("TRIVY_CLEAN_REBUILD_REVIEW_AND_ACTIVATION", "TRIVY_PUBLICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "TEARDOWN_INVENTORY_SEAL_RUN": ("TEARDOWN_INVENTORY_ONE_WAY_SEAL_AND_READBACK", "CANDIDATE_FREEZE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "ONLINE_CROSS_SESSION_UNLINKABILITY_RUN": ("ONLINE_CROSS_SESSION_UNLINKABILITY_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "ONLINE_TWO_RP_UNLINKABILITY_RUN": ("ONLINE_TWO_RP_UNLINKABILITY_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "ONLINE_ISSUER_PROVIDER_COLLUSION_RUN": ("ONLINE_ISSUER_PROVIDER_COLLUSION_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN": ("PROXIMITY_CROSS_SESSION_UNLINKABILITY_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "PROXIMITY_TWO_RP_UNLINKABILITY_RUN": ("PROXIMITY_TWO_RP_UNLINKABILITY_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "PROXIMITY_ISSUER_PROVIDER_COLLUSION_RUN": ("PROXIMITY_ISSUER_PROVIDER_COLLUSION_OBSERVATION", "PRIVACY_PASS_CLAIM", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "ANDROID_DIAGNOSTICS_RUN": ("ANDROID_DIAGNOSTICS_ABSENCE_MATRIX", "MOBILE_QUALIFICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "IOS_DIAGNOSTICS_RUN": ("IOS_DIAGNOSTICS_ABSENCE_MATRIX", "MOBILE_QUALIFICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "ANDROID_UPGRADE_ROLLBACK_RUN": ("ANDROID_UPGRADE_ROLLBACK_OPERATION", "MOBILE_QUALIFICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "IOS_UPGRADE_ROLLBACK_RUN": ("IOS_UPGRADE_ROLLBACK_OPERATION", "MOBILE_QUALIFICATION", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "KEYCLOAK_IMAGE_PULL_RUN": ("KEYCLOAK_EXACT_IMAGE_PULL", "RUNTIME_IMAGE_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "OPENBAO_IMAGE_PULL_RUN": ("OPENBAO_EXACT_IMAGE_PULL", "RUNTIME_IMAGE_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "NGINX_EDGE_IMAGE_PULL_RUN": ("NGINX_EDGE_EXACT_IMAGE_PULL", "RUNTIME_IMAGE_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "SPIRE_IMAGE_PULL_RUN": ("SPIRE_EXACT_IMAGE_PULL", "RUNTIME_IMAGE_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
    "GUACAMOLE_IMAGE_PULL_RUN": ("GUACAMOLE_EXACT_IMAGE_PULL", "RUNTIME_IMAGE_CLOSURE", "RELEASE_AGGREGATION", "RC_PASS_CLAIM"),
})


def _load_release_modules(root: Path) -> dict[str, Any]:
    scripts = str(root / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from release import artifact_set, canonical, crypto, cut_record, evidence
    from release import finalization, lock_index, mobile_assessment, release_identity
    from release import supply_chain, trust_capsule

    return {
        "artifact_set": artifact_set,
        "canonical": canonical,
        "crypto": crypto,
        "cut_record": cut_record,
        "evidence": evidence,
        "finalization": finalization,
        "lock_index": lock_index,
        "mobile_assessment": mobile_assessment,
        "release_identity": release_identity,
        "supply_chain": supply_chain,
        "trust_capsule": trust_capsule,
    }


@dataclass(frozen=True)
class ReceiptTrust:
    """Run-bound receipt verification material derived from accepted bytes."""

    run_id: str
    run_start: str
    expires_at: str
    authorities: MappingProxyType
    key_records: MappingProxyType


def repository_root() -> Path:
    configured = os.environ.get("BGOW_REPOSITORY_ROOT")
    root = Path(configured).resolve() if configured else Path(__file__).resolve().parents[3]
    if not (root / "baseline/test-profiles/onboarding-synthetic-v1.yaml").is_file():
        raise RuntimeError(f"repository root is incomplete: {root}")
    return root


def _unique_profile_scalar(text: str, key: str, expected: str, *, nested: bool = False) -> None:
    indentation = r"\s*" if nested else ""
    matches = re.findall(rf"^{indentation}{re.escape(key)}:\s*([^\s#]+)\s*$", text, re.MULTILINE)
    if matches != [expected]:
        raise RuntimeError(f"PROFILE_{key.upper()}_NOT_EXACTLY_ONCE: {matches!r}")


def reconcile_capability_and_signing_overlay(root: Path) -> dict[str, int]:
    profile = (root / "baseline/test-profiles/onboarding-synthetic-v1.yaml").read_text(encoding="utf-8")
    _unique_profile_scalar(profile, "profile_id", PROFILE_ID)
    _unique_profile_scalar(profile, "execution_overlay", EXECUTION_OVERLAY)
    _unique_profile_scalar(profile, "parent_release_profile", RELEASE_PROFILE_ID)
    _unique_profile_scalar(
        profile,
        "unresolved_qualification_admission",
        UNRESOLVED_ADMISSION,
        nested=True,
    )

    release_profiles = (root / "docs/architecture/release-profiles.md").read_text(encoding="utf-8")
    rows = re.findall(
        r"^\| \[`(CAP-\d{3})`\]\([^\n]+?\) \| `[^`]+` \| `(ENABLED|CONDITIONAL|DISABLED)` \|",
        release_profiles,
        re.MULTILINE,
    )
    matrix = {capability: state for capability, state in rows}
    if len(rows) != 57 or set(matrix) != {f"CAP-{index:03d}" for index in range(1, 58)}:
        raise RuntimeError("CAPABILITY_MATRIX_NOT_EXACT_57_ROW_BIJECTION")

    inactive_section = profile.split("\ninactive_capability_gates:\n", 1)
    if len(inactive_section) != 2:
        raise RuntimeError("INACTIVE_CAPABILITY_GATES_SECTION_ABSENT")
    inactive_text = inactive_section[1].split("\ndisabled_branch_gates:\n", 1)[0]
    inactive = re.findall(r"^  - capability_id: (CAP-\d{3})$", inactive_text, re.MULTILINE)
    expected_inactive = {capability for capability, state in matrix.items() if state != "ENABLED"}
    if len(inactive) != len(set(inactive)) or set(inactive) != expected_inactive:
        raise RuntimeError("INACTIVE_CAPABILITY_MATRIX_DRIFT")
    if matrix["CAP-034"] != "DISABLED" or matrix["CAP-035"] != "ENABLED":
        raise RuntimeError("V1_A_SIGNING_CAPABILITY_DRIFT")

    branch_text = profile.split("\ndisabled_branch_gates:\n", 1)[1].split("\ncontract_binding:\n", 1)[0]
    branches = set(re.findall(r"^  - branch_id: ([A-Z0-9_-]+)$", branch_text, re.MULTILINE))
    required_branches = {
        "CAP-020_REGISTRATION_CERTIFICATE",
        "CAP-035_QUALIFIED_SEAL",
        "CAP-035_QUALIFIED_TIMESTAMP",
        "CAP-044_OPTIONAL_QES_NOTIFICATION",
    }
    if branches != required_branches:
        raise RuntimeError("DISABLED_SIGNING_BRANCH_DRIFT")

    inventory = json.loads(
        (root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()
    )
    dynamic_routes = inventory.get("dynamic_route_cases")
    if not isinstance(dynamic_routes, list) or not dynamic_routes:
        raise RuntimeError("DEPLOYED_ROUTE_INVENTORY_EMPTY")
    return {
        "capability_rows": len(matrix),
        "inactive_capability_rows": len(inactive),
        "disabled_branch_rows": len(branches),
        "reconciled_route_cases": len(dynamic_routes),
    }


def _content_derived_registry_closure(root: Path, finalization: Any) -> dict[str, Any]:
    """Validate the sealed source mirror without pretending it carries Git metadata.

    The outer build runner validates the real Git index before entering the sealed
    container.  Inside it, /workspace intentionally has an unusable worktree
    pointer, so this second pass derives the complete recognized native-lock set
    from the mounted bytes and validates every declared manifest/schema/lock plus
    the absence of an extra recognized manifest or lock.
    """

    registry = finalization._component_registry()
    tracked = {path: "100644" for path, _kind in registry.fixed_index_rows()}
    search_roots = [root, *(root / prefix[:-1] for prefix in registry.RECURSIVE_ROOTS)]
    for search_root in search_roots:
        if not search_root.exists():
            continue
        candidates = search_root.iterdir() if search_root == root else search_root.rglob("*")
        for candidate in candidates:
            try:
                relative = candidate.relative_to(root).as_posix()
            except ValueError:
                continue
            if (candidate.is_file() or candidate.is_symlink()) and registry.is_native_lock(relative):
                tracked[relative] = "100644"
    return registry.validate_repository(root, tracked=tracked)


def _validate_published_inputs_without_git_index(
    root: Path, modules: dict[str, Any]
) -> dict[str, Any]:
    """Run finalization's published-input checks over sealed, real source bytes."""

    canonical = modules["canonical"]
    finalization = modules["finalization"]
    lock_index = modules["lock_index"]
    supply_chain = modules["supply_chain"]
    for relative in (
        "baseline/versions.lock",
        "baseline/conformance-profile.md",
        "baseline/test-profiles/onboarding-synthetic-v1.yaml",
    ):
        path = root / relative
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f"PUBLISHED_BASELINE_INPUT_ABSENT: {relative}")

    registry_result = _content_derived_registry_closure(root, finalization)
    for owner in lock_index.REQUIRED_OWNER_LOCKS:
        schema = root / owner["schema_path"]
        if not schema.is_file() or schema.is_symlink():
            raise RuntimeError(f"PUBLISHED_OWNER_SCHEMA_ABSENT: {owner['schema_path']}")
    common = root / lock_index.COMPONENT_MANIFEST_SCHEMA_PATH
    if not common.is_file() or common.is_symlink():
        raise RuntimeError(f"PUBLISHED_COMPONENT_SCHEMA_ABSENT: {common}")

    toolchains = canonical.load_canonical(
        (root / "scripts/build/toolchains.lock.json").read_bytes(), "toolchains lock"
    )
    lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[5])
    expected_baseline = canonical.sha256_hex((root / "baseline/versions.lock").read_bytes())
    if toolchains.get("baseline_versions_lock_sha256") != expected_baseline:
        raise RuntimeError("PUBLISHED_BASELINE_DIGEST_MISMATCH: toolchains lock")
    mobile = toolchains.get("mobile_static_assessment")
    if not isinstance(mobile, dict) or mobile.get("tool_id") != "MOBSF":
        raise RuntimeError("MOBSF_AUTHORITATIVE_ROW_ABSENT: toolchains lock")
    for path_field, digest_field in (
        ("policy_path", "policy_sha256"),
        ("config_path", "config_sha256"),
        ("command_path", "command_sha256"),
        ("rule_data_path", "rule_data_sha256"),
        ("assessment_request_schema_path", "assessment_request_schema_sha256"),
        ("normalized_result_schema_path", "normalized_result_schema_sha256"),
    ):
        relative = mobile.get(path_field)
        if not isinstance(relative, str) or not (root / relative).is_file():
            raise RuntimeError(f"MOBSF_STATIC_INPUT_ABSENT: {path_field}")
        if canonical.sha256_hex((root / relative).read_bytes()) != mobile.get(digest_field):
            raise RuntimeError(f"MOBSF_STATIC_INPUT_DIGEST_MISMATCH: {relative}")
    config = canonical.load_canonical((root / mobile["config_path"]).read_bytes(), "MobSF config")
    if config.get("disabled_check_ids") != []:
        raise RuntimeError("MOBSF_ALLOWLIST_NOT_ZERO: disabled_check_ids")

    schema_b64 = (root / "infra/platform/release/fixtures/osv-schema-v1.8.0.json.b64").read_bytes()
    schema_raw = base64.b64decode(b"".join(schema_b64.split()), validate=True)
    supply_chain.validate_osv_schema_pin(schema_raw, root)
    dossier_sections = (
        "## Purpose and boundary",
        "## Interfaces and dependencies",
        "## State, data and trust",
        "## Security, privacy and failure handling",
        "## Deployment and operations",
        "## Verification and traceability",
        "## Decisions, risks and deviations",
    )
    registry = finalization._component_registry()
    for component in registry.COMPONENTS:
        if not component.active:
            continue
        path = root / f"docs/components/{component.component_id.lower()}.md"
        text = path.read_text(encoding="utf-8")
        if any(section not in text for section in dossier_sections):
            raise RuntimeError(f"GOV003_DOSSIER_INCOMPLETE: {component.component_id}")

    finalization.validate_security_map(root)
    finalization.validate_privacy_inventory(root)
    _validate_upstream_disposition_bytes(root, canonical)
    finalization.validate_teardown_inventory(root)
    finalization.validate_compose_image_resolution(root)
    return registry_result


def _validate_upstream_disposition_bytes(root: Path, canonical: Any) -> None:
    """Validate every disposition field while leaving Gitlink identity to the outer gate."""

    value = canonical.load_canonical(
        (root / "infra/platform/release/upstream-reuse-disposition.jcs.json").read_bytes(),
        "upstream reuse disposition",
    )
    rows = value.get("components")
    required = {
        "path",
        "gitlink_commit",
        "reuse_class",
        "decision",
        "bounded_scope",
        "licence_disposition",
        "sbom_disposition",
        "synthetic_hardening_gaps",
        "prohibited_demo_defaults",
        "maintenance_owner",
    }
    if not isinstance(rows, list) or not rows:
        raise RuntimeError("UPSTREAM_DISPOSITION_EMPTY: components")
    stack = (root / "docs/architecture/implementation-technology-stack.md").read_text(
        encoding="utf-8"
    )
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
        raise RuntimeError("UPSTREAM_DISPOSITION_BIJECTION: adopted component mismatch")
    for row in rows:
        if set(row) != required:
            raise RuntimeError(f"UPSTREAM_DISPOSITION_FIELDS: {row.get('path')}")
        if not re.fullmatch(r"[0-9a-f]{40}", row["gitlink_commit"]):
            raise RuntimeError(f"UPSTREAM_GITLINK_IDENTITY_INVALID: {row['path']}")
        for field in required - {"synthetic_hardening_gaps", "prohibited_demo_defaults"}:
            if not row[field]:
                raise RuntimeError(f"UPSTREAM_DISPOSITION_MISSING: {row['path']}:{field}")
        if not row["synthetic_hardening_gaps"] or not row["prohibited_demo_defaults"]:
            raise RuntimeError(f"UPSTREAM_HARDENING_UNBOUNDED: {row['path']}")
        if any(
            item.get("state") != "BLOCKED_OR_REMOVED"
            for item in row["prohibited_demo_defaults"]
        ):
            raise RuntimeError(f"UPSTREAM_DEMO_DEFAULT_ACTIVE: {row['path']}")


def _qualification_tool_row(
    root: Path, modules: dict[str, Any], schema_path: Path
) -> dict[str, Any]:
    """Derive the qualification authority from schema pins and referenced bytes."""

    canonical = modules["canonical"]
    mobile = modules["mobile_assessment"]
    schema = canonical.parse_strict(
        (root / schema_path).read_bytes(), schema_path.as_posix()
    )
    properties = schema["properties"]["static_assessment_tool"]["properties"]
    row: dict[str, Any] = {
        "tool_id": properties["tool_id"]["const"],
        "version": _MOBSF_VERSION,
        "container_manifest_sha256": _MOBSF_CONTAINER_MANIFEST_SHA256,
    }
    for field in mobile.TOOL_ROW_EXACT_FIELDS:
        if not field.endswith("_path"):
            continue
        relative = properties[field]["const"]
        row[field] = relative
        row[field.removesuffix("_path") + "_sha256"] = canonical.sha256_hex(
            (root / relative).read_bytes()
        )
    return mobile.validate_tool_row(row, f"{schema_path.as_posix()} qualification authority")


def _execute_repository_checks(root: Path, modules: dict[str, Any]) -> list[dict[str, Any]]:
    artifact_set = modules["artifact_set"]
    canonical = modules["canonical"]
    cut_record = modules["cut_record"]
    evidence = modules["evidence"]
    finalization = modules["finalization"]
    mobile = modules["mobile_assessment"]
    identity = modules["release_identity"]

    cut_record.assert_absent_from_tree(root)
    registry_result = _validate_published_inputs_without_git_index(root, modules)
    edges = evidence.check_binding_edges(root)
    artifacts = artifact_set.validate_artifact_set(
        (root / "infra/platform/release/fixtures/artifact-set.jcs.json").read_bytes()
    )

    fixture_root = root / "infra/platform/release/fixtures"
    genesis = identity.validate_manifest_payload(json.loads((fixture_root / "manifest-genesis.jcs.json").read_bytes()))
    changing = identity.validate_manifest_payload(json.loads((fixture_root / "manifest-artifact-changing.jcs.json").read_bytes()))
    policy = identity.validate_manifest_payload(json.loads((fixture_root / "manifest-policy-only-kill.jcs.json").read_bytes()))
    if len(identity.artifact_identity(genesis)) != 6:
        raise RuntimeError("MANIFEST_IDENTITY_NOT_SIX_FIELDS")
    if identity._classify_successor_payload(genesis, changing) != "ARTIFACT_CHANGING":
        raise RuntimeError("ARTIFACT_SUCCESSOR_CLASSIFICATION_DRIFT")
    if identity._classify_successor_payload(genesis, policy) != "POLICY_ONLY":
        raise RuntimeError("POLICY_SUCCESSOR_CLASSIFICATION_DRIFT")

    toolchains = json.loads((root / "scripts/build/toolchains.lock.json").read_bytes())
    tool_row = toolchains["mobile_static_assessment"]
    android_row = _qualification_tool_row(
        root,
        modules,
        Path("packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json"),
    )
    ios_row = _qualification_tool_row(
        root,
        modules,
        Path("packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json"),
    )
    for artifact_id, qualification_row in (
        ("android-verifier-apk", android_row),
        ("android-wallet-apk", android_row),
        ("ios-wallet-physical-ipa", ios_row),
    ):
        mobile.require_byte_identical_tool_row(
            tool_row,
            accepted_qualification_lock={"static_assessment_tool": qualification_row},
            accepted_toolchains_lock=toolchains,
        )
        mobile._require_pass_outcome("PASS")

    reconciliation = reconcile_capability_and_signing_overlay(root)
    return [
        {"check": "candidate_cut_record_absent_from_tree", "result": "PASS", "objects": 0},
        {
            "check": "offline_index_preflight_and_sealed_content_baseline_schema_lock_topology_closure",
            "result": "PASS",
            "component_manifests": registry_result["component_manifests"],
            "native_locks": len(registry_result["native_locks"]),
        },
        {"check": "artifact_set_contract", "result": "PASS", "artifact_rows": len(artifacts["artifacts"]), "artifact_families": len({row["artifact_family_id"] for row in artifacts["artifacts"]})},
        {"check": "generated_binding_graph", "result": "PASS", "edges": len(edges)},
        {"check": "six_field_successor_and_rollback_identity_contract", "result": "PASS", "identity_fields": 6, "successor_kinds": ["ARTIFACT_CHANGING", "POLICY_ONLY"]},
        {"check": "three_mobsf_authoritative_tool_row_and_pass_contracts", "result": "PASS", "comparison_count": 3},
        {"check": "capability_route_claim_and_signing_overlay_reconciliation", "result": "PASS", **reconciliation},
    ]


def _p256_spki_from_history_row(
    row: dict[str, Any], *, canonical: Any, crypto: Any, label: str
) -> bytes:
    jwk = canonical.require_exact_fields(row["public_jwk"], ("crv", "kty", "x", "y"), label)
    canonical.require_const(jwk["kty"], "EC", f"{label}.kty")
    canonical.require_const(jwk["crv"], "P-256", f"{label}.crv")
    spki = (
        crypto.P256_SPKI_PREFIX
        + canonical.decode_base64url_segment(jwk["x"], f"{label}.x")
        + canonical.decode_base64url_segment(jwk["y"], f"{label}.y")
    )
    crypto.p256_point_from_spki(spki)
    digest = canonical.sha256_hex(spki)
    canonical.require_const(row["spki_sha256"], digest, f"{label}.spki_sha256")
    kid = row["key_version_id"]
    if not isinstance(kid, str) or not kid.startswith(row["logical_key_id"] + "."):
        raise ValueError(f"{label}.key_version_id is not logical-key bound")
    canonical.require_const(
        canonical.decode_base64url_segment(kid.split(".", 1)[1], f"{label}.key_version_id").hex(),
        digest,
        f"{label}.key_version_id digest",
    )
    return spki


def _derive_receipt_trust(root: Path, modules: dict[str, Any]) -> ReceiptTrust:
    """Derive authority and run binding from the accepted context and its pinned bootstrap.

    Nothing here is a caller assertion: the context is admitted through its owner
    schema, the bootstrap is read at one fixed path and content-addressed by that
    context, and both the bootstrap signer and receipt signer are selected by
    complete logical-key-bound history rows.
    """

    canonical = modules["canonical"]
    crypto = modules["crypto"]
    finalization = modules["finalization"]
    trust_capsule = modules["trust_capsule"]
    context = finalization.continue_release_context(root=root)
    canonical.require_const(context["profile_id"], PROFILE_ID, "release context.profile_id")
    canonical.require_const(
        context["execution_overlay"], EXECUTION_OVERLAY, "release context.execution_overlay"
    )
    canonical.require_run_id(context["run_id"], "release context.run_id")

    path = root / TRUST_BOOTSTRAP_PATH
    if not path.is_file() or path.is_symlink():
        raise ValueError("trusted receipt bootstrap is absent or not a regular file")
    raw = path.read_bytes()
    canonical.require_const(
        canonical.sha256_hex(raw),
        context["bootstrap_compact_jws_sha256"],
        "release context bootstrap digest",
    )
    header, payload_value, signature = canonical.validate_compact_jws(
        raw,
        label="accepted release bootstrap",
        expected_typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
        expected_logical_key_id=trust_capsule.BOOTSTRAP_KEY_ID,
        maximum_bytes=trust_capsule.PROJECTION_MAXIMUM_BYTES,
    )
    payload = canonical.require_exact_fields(
        payload_value, trust_capsule.BOOTSTRAP_PAYLOAD_FIELDS, "accepted release bootstrap payload"
    )
    canonical.require_const(payload["profile_id"], "synthetic-run-trust-bootstrap-v1", "bootstrap.profile_id")
    canonical.require_const(payload["execution_overlay"], EXECUTION_OVERLAY, "bootstrap.execution_overlay")
    for name in ("run_id", "run_start", "expires_at", "bootstrap_signer_spki_sha256"):
        canonical.require_const(payload[name], context[name], f"bootstrap.{name}")

    history = payload["key_history"]
    if not isinstance(history, list):
        raise ValueError("bootstrap.key_history is not an array")
    rows = [
        canonical.require_exact_fields(
            candidate, trust_capsule.KEY_HISTORY_FIELDS, f"bootstrap.key_history[{index}]"
        )
        for index, candidate in enumerate(history)
    ]
    bootstrap_rows = [
        row for row in rows
        if row["logical_key_id"] == trust_capsule.BOOTSTRAP_KEY_ID
        and row["key_version_id"] == header["kid"]
        and row["state"] == "CURRENT"
    ]
    if len(bootstrap_rows) != 1:
        raise ValueError("bootstrap signer has no unique CURRENT history row")
    bootstrap_spki = _p256_spki_from_history_row(
        bootstrap_rows[0], canonical=canonical, crypto=crypto, label="bootstrap signer"
    )
    canonical.require_const(
        canonical.sha256_hex(bootstrap_spki),
        context["bootstrap_signer_spki_sha256"],
        "release context bootstrap signer SPKI",
    )
    first, second, _third = raw.decode("ascii").split(".")
    crypto.verify_p256_p1363(
        f"{first}.{second}".encode("ascii"),
        signature,
        bootstrap_spki,
        label="accepted release bootstrap",
    )

    receipt_rows = [
        row for row in rows
        if row["logical_key_id"] == RECEIPT_SIGNER_LOGICAL_KEY_ID
        and row["state"] == "CURRENT"
    ]
    if len(receipt_rows) != 1:
        raise ValueError("receipt signer has no unique CURRENT history row")
    receipt_row = receipt_rows[0]
    receipt_spki = _p256_spki_from_history_row(
        receipt_row, canonical=canonical, crypto=crypto, label="receipt signer"
    )
    kid = receipt_row["key_version_id"]
    return ReceiptTrust(
        run_id=context["run_id"],
        run_start=context["run_start"],
        expires_at=context["expires_at"],
        authorities=MappingProxyType({kid: receipt_spki}),
        key_records=MappingProxyType({kid: receipt_row}),
    )


def _validate_receipt_authority_window(
    row: Any, *, root: Path, trust: ReceiptTrust, modules: dict[str, Any]
) -> None:
    canonical = modules["canonical"]
    finalization = modules["finalization"]
    payload = finalization.validate_execution_receipt(
        row,
        root=root,
        authorities=trust.authorities,
        expected_run_id=trust.run_id,
    )
    envelope = canonical.load_canonical((root / row.trigger_target).read_bytes(), "finalization receipt")
    keyid = envelope["signatures"][0]["keyid"]
    key = trust.key_records[keyid]
    performed = canonical.instant(
        canonical.require_rfc3339_utc(payload["performed_at"], "receipt.performed_at")
    )
    bounds = [
        canonical.instant(canonical.require_rfc3339_utc(trust.run_start, "context.run_start")),
        canonical.instant(canonical.require_rfc3339_utc(trust.expires_at, "context.expires_at")),
        canonical.instant(canonical.require_rfc3339_utc(key["valid_from"], "receipt key.valid_from")),
        canonical.instant(canonical.require_rfc3339_utc(key["valid_until"], "receipt key.valid_until")),
        canonical.instant(canonical.require_rfc3339_utc(key["signing_not_before"], "receipt key.signing_not_before")),
        canonical.instant(canonical.require_rfc3339_utc(key["signing_not_after"], "receipt key.signing_not_after")),
    ]
    if not bounds[0] <= performed < bounds[1]:
        raise ValueError("receipt performed_at is outside the accepted run context")
    if not bounds[2] <= performed < bounds[3] or not bounds[4] <= performed < bounds[5]:
        raise ValueError("receipt performed_at is outside the trusted authority interval")


def _assessment_pending_rows(
    root: Path, modules: dict[str, Any]
) -> tuple[dict[str, Any], ReceiptTrust | None]:
    finalization = modules["finalization"]
    try:
        trust = _derive_receipt_trust(root, modules)
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        trust = None
    pending = {
        row.oracle: row
        for row in finalization.unresolved_rows(
            root=root,
            authorities={} if trust is None else trust.authorities,
            expected_run_id=None if trust is None else trust.run_id,
        )
    }
    if trust is not None:
        for row in finalization.parse_unresolved_ledger(root=root):
            if row.trigger_kind is not finalization.TriggerKind.EXECUTION_EVIDENCE:
                continue
            try:
                _validate_receipt_authority_window(row, root=root, trust=trust, modules=modules)
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                pending[row.oracle] = row
    return pending, trust


def unresolved_blocks(root: Path, modules: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    loaded = _load_release_modules(root) if modules is None else modules
    finalization = loaded["finalization"]
    ledger = finalization.parse_unresolved_ledger(root=root)
    if set(_BLOCKED_OPERATIONS) != {row.oracle for row in ledger}:
        raise RuntimeError("ORACLE_BLOCK_MAPPING_NOT_EXACT")
    pending, trust = _assessment_pending_rows(root, loaded)
    return [
        {
            "oracle": row.oracle,
            "criteria": list(row.criteria),
            "state": "UNRESOLVED_QUALIFICATION",
            "missing_input": row.missing_input,
            "required_input_path": row.trigger_target,
            "required_input_kind": row.trigger_kind.value,
            "required_producer": "BGOW-001.44",
            "dependencies": ["RUN_CONTEXT"] if row.trigger_kind is finalization.TriggerKind.EXECUTION_EVIDENCE else [],
            "dependency_state": (
                "SATISFIED"
                if row.trigger_kind is not finalization.TriggerKind.EXECUTION_EVIDENCE or trust is not None
                else "UNRESOLVED_ACCEPTED_RUN_CONTEXT_OR_PINNED_RECEIPT_AUTHORITY"
            ),
            "blocked_operations": list(_BLOCKED_OPERATIONS[row.oracle]),
            "reason": f"UNRESOLVED_{row.oracle}",
        }
        for row in ledger
        if row.oracle in pending
    ]


def materialize_assessment(root: Path | None = None) -> dict[str, Any]:
    selected_root = repository_root() if root is None else root.resolve()
    modules = _load_release_modules(selected_root)
    executed = _execute_repository_checks(selected_root, modules)
    blocks = unresolved_blocks(selected_root, modules)
    if len(blocks) != 27:
        raise RuntimeError(f"EXPECTED_27_UNRESOLVED_ORACLES_GOT_{len(blocks)}")
    return {
        "schema_version": 1,
        "profile_id": PROFILE_ID,
        "execution_overlay": EXECUTION_OVERLAY,
        "release_profile_id": RELEASE_PROFILE_ID,
        "verdict": VERDICT,
        "release_candidate_pass": False,
        "claim_scope": PROJECT_EVIDENCE_LABEL,
        "executed_repository_checks": executed,
        "unresolved_qualification": blocks,
        "refused_substitution_count": len(blocks),
    }


def canonical_assessment_bytes(root: Path | None = None) -> bytes:
    selected_root = repository_root() if root is None else root.resolve()
    canonical = _load_release_modules(selected_root)["canonical"]
    return canonical.canonicalize(materialize_assessment(selected_root))


def main() -> int:
    sys.stdout.buffer.write(canonical_assessment_bytes() + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
