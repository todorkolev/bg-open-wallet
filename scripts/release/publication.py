"""Channel-aware publication routing for every release object kind.

One table decides, for a given object kind, which path serves it, what cache
directive it carries and what the public object endpoint must answer. The
physical iOS IPA is the one artifact that is never public: the public path
returns the same constant not-found for its digest, for an unknown digest and
for an unauthorized caller, so no existence or timing oracle exists.

Nothing here speaks a protocol. There is no listener, no TLS and no SPIFFE
identity at this gate -- entries NX-04, NX-05, NX-06 and NX-08 record that with
their producing tasks. What is delivered is the routing decision itself, which
is the part a later transport must not be free to reinvent.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from . import (
    archives,
    artifact_set,
    canonical,
    crypto,
    evidence,
    mobile_assessment,
    oci,
    release_identity,
    supply_chain,
)
from .canonical import CanonicalError

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
MACHINE_PROFILE_PATH = (
    REPOSITORY_ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
)


def _load_profile() -> dict[str, Any]:
    return yaml.safe_load(MACHINE_PROFILE_PATH.read_text(encoding="utf-8"))


MACHINE_PROFILE = _load_profile()

PUBLIC_OBJECT_PATH_TEMPLATE = "/objects/sha256/{digest}"
PROTECTED_OBJECT_PATH_TEMPLATE = "/protected/objects/sha256/{digest}"
MANIFEST_PATH_TEMPLATE = "/synthetic-e2e-v1/{run_id}/manifest.jws"
TRANSPARENCY_PATH_TEMPLATE = (
    "/synthetic-e2e-v1/{run_id}/transparency/by-manifest-sha256/{digest}.json"
)

PUBLIC_OBJECT_CACHE_CONTROL = "public,max-age=31536000,immutable"
MANIFEST_CACHE_CONTROL = "no-cache,must-revalidate"
PROTECTED_CACHE_CONTROL = "private,no-store"

CONSTANT_NOT_FOUND = 404
REDIRECT_COUNT = 0

PROTECTED_ARTIFACT_ID = "ios-wallet-physical-ipa"
PROTECTED_WORKLOAD_IDENTITIES = (
    "spiffe://bg-open-wallet.test/reviewer/mobile-release",
    "spiffe://bg-open-wallet.test/runner/ios-qualification",
)
PROTECTED_MAXIMUM_RESPONSE_BYTES = 536870912
PROTECTED_RESPONSE_CONTENT_TYPE = "application/octet-stream"
PROTECTED_MAPPING_RETENTION_DAYS = 180
PROTECTED_MINIMUM_DELETE_AFTER_TEARDOWN_DAYS = 31
PROTECTED_MAPPING_RETENTION_SECONDS = 180 * 24 * 60 * 60
PROTECTED_MINIMUM_DELETE_SECONDS = 31 * 24 * 60 * 60

PROHIBITED_PROTECTED_COPIES = (
    "BACKUP",
    "BROWSER_DISK_CACHE",
    "CDN_OR_SHARED_PROXY_CACHE",
    "HISTORY_EXPORT",
    "LEGAL_HOLD",
    "PLAINTEXT_TEMPORARY_FILE",
)

PUBLIC_PROJECTION_OF_PROTECTED_ARTIFACT = (
    "ARTIFACT_DIGEST",
    "NATIVE_SIGNATURE_EVIDENCE",
    "PROVENANCE",
    "REDACTED_QUALIFICATION_RESULT",
    "SBOM",
)

ACCESS_AUDIT_FIELDS = (
    "decision",
    "digest",
    "purpose",
    "run_id",
    "trusted_time",
    "workload_identity",
)
ACCESS_AUDIT_PROHIBITED_FIELDS = (
    "ipa_content",
    "provisioning_profile_bytes",
    "raw_device_identifier",
)

PROTECTED_OBJECT_FIELDS = (
    "schema_version",
    "artifact_id",
    "run_id",
    "plaintext_sha256",
    "encryption_algorithm",
    "data_key_bits",
    "nonce_base64url",
    "authenticated_data",
    "wrapped_data_key_sha256",
    "ciphertext_sha256",
    "storage_locations",
    "created_at",
    "delete_after",
    "legal_hold",
)
PROTECTED_STORAGE_LOCATIONS = (
    "PROTECTED_ENCRYPTED_REPLICA",
    "PROTECTED_PRIMARY",
)
PROTECTED_MAPPING_FIELDS = (
    "schema_version",
    "public_approval_ref",
    "workforce_mapping_sha256",
    "created_at",
    "expires_at",
    "access_scope",
)
DELETION_EVIDENCE_FIELDS = (
    "schema_version",
    "artifact_digest",
    "deleted_at",
    "ciphertext_absent",
    "metadata_absent",
    "wrapped_data_key_destroyed",
    "restore_probe",
    "locations_checked",
    "outcome",
)

PUBLICATION_PLAN_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "manifest_digest",
    "trivy",
    "mobsf",
    "scans",
    "objects",
)
TRIVY_CLOSURE_FIELDS = (
    "image_manifest_digest",
    "image_config_digest",
    "image_layer_digests",
    "preactivation_digest",
    "rebuild_recipe_digest",
    "source_diff_digest",
    "review_evidence_digest",
    "feed_bundle_digest",
    "osv_schema_digest",
    "feed_object_digests",
    "feed_config_digests",
    "feed_layer_digests",
    "time_proof_digests",
    "signature_bundle_digest",
)
MOBSF_CLOSURE_FIELDS = (
    "image_manifest_digest",
    "image_config_digest",
    "image_layer_digests",
    "static_input_digests",
)
SCAN_CLOSURE_FIELDS = (
    "artifact_id",
    "artifact_digest",
    "request_digest",
    "result_digest",
    "redaction_digest",
    "time_proof_digest",
)
PUBLICATION_OBJECT_FIELDS = ("digest", "role", "media_type", "size", "access")
MOBILE_SCAN_ARTIFACTS = tuple(
    artifact_id
    for row in MACHINE_PROFILE["distribution"]["mobile_static_assessment"][
        "config_contract"
    ]["platform_artifact_rows"]
    for artifact_id in row["artifact_ids"]
)

MAXIMUM_RESPONSE_BYTES_BY_KIND = {
    "artifact": 2147483648,
    "artifact_set": 262144,
    "implementation_lock_index": 1048576,
    "implementation_lock_input": 33554432,
    "manifest": 262144,
    "provenance": 4194304,
    "release_candidate_cut_record": 262144,
    "release_verification_trust_capsule": 1048576,
    "release_verification_trust_projection_history_object": 262144,
    "sbom": 33554432,
    "signature_evidence": 4194304,
    "transparency_bundle": 4194304,
}
RESPONSE_CONTENT_TYPE_BY_KIND = {
    "manifest": "application/vnd.bg-open-wallet.release-manifest.v1+jws",
    "implementation_lock_index": "application/vnd.bg-open-wallet.implementation-lock-index.v1+jcs",
    "implementation_lock_input": "application/octet-stream",
    "release_candidate_cut_record": "application/vnd.bg-open-wallet.release-candidate-cut-record.v1+jcs",
    "artifact_set": "application/vnd.bg-open-wallet.release-artifact-set.v1+jcs",
    "sbom": "application/vnd.cyclonedx+json",
    "provenance": "application/vnd.dsse.envelope.v1+json",
    "signature_evidence": "application/vnd.dsse.envelope.v1+json",
    "transparency_bundle": "application/vnd.bg-open-wallet.release-transparency-bundle.v1+jcs",
    "release_verification_trust_capsule": (
        "application/vnd.bg-open-wallet.release-verification-trust-capsule.v1+jcs"
    ),
    "release_verification_trust_projection_history_object": (
        "application/vnd.bg-open-wallet.trust-projection.v1+jws"
    ),
}


class Route(NamedTuple):
    path_template: str
    cache_control: str
    public: bool


class RoleContract(NamedTuple):
    media_type: str
    maximum_bytes: int
    validator: str
    allowed_media_types: tuple[str, ...] = ()


def derive_publication_role_contract(
    profile: dict[str, Any],
    *,
    trivy_image_layer_count: int = 1,
    mobsf_image_layer_count: int = 1,
) -> dict[str, RoleContract]:
    """Derive one complete role registry from committed profile tables.

    Image layer cardinality comes from the descriptor-bound manifest closure,
    not a hard-coded ``[0]``.  The role's validator, media type and bound still
    come only from the profile; the publication plan cannot select them.
    """

    distribution = profile["distribution"]
    oci_layer_media_types = tuple(
        distribution["release_artifact_set"]["oci_artifact_byte_contract"][
            "layer_media_type_allowlist"
        ]
    )
    retrieval = distribution["retrieval_contract"]
    trivy = distribution["content_addressed_closure_retention"][
        "trivy_activation_closure"
    ]
    trivy_limits = trivy["maximum_bytes_by_role"]
    feed = supply_chain.feed_contract()
    time_limit = profile["trusted_time"]["live_refresh_bootstrap"][
        "response_maximum_bytes"
    ]
    roles: dict[str, RoleContract] = {}

    def add(
        role: str,
        media_type: str,
        maximum: int,
        validator: str,
        *,
        allowed_media_types: tuple[str, ...] = (),
    ) -> None:
        if role in roles:
            raise CanonicalError(f"publication role registry duplicates {role}")
        roles[role] = RoleContract(
            media_type, maximum, validator, allowed_media_types
        )

    # The closure roots and cardinalities are taken from the Trivy activation
    # table and its generated vulnerability-feed contract.
    direct = set(trivy["required_direct_digest_fields"])
    required_direct = {
        "image_digest",
        "preactivation_digest",
        "rebuild_recipe_digest",
        "source_diff_digest",
        "review_evidence_digest",
        "vulnerability_feed_bundle_digest",
        "signature_bundle_digest",
    }
    if direct != required_direct:
        raise CanonicalError("publication profile: Trivy direct closure fields drifted")
    add(
        "TRIVY_IMAGE_MANIFEST_DIGEST",
        oci.MANIFEST_MEDIA_TYPE,
        trivy_limits["image_manifest"],
        "OCI_MANIFEST",
    )
    add(
        "TRIVY_IMAGE_CONFIG_DIGEST",
        oci.CONFIG_MEDIA_TYPE,
        trivy_limits["image_config"],
        "OCI_CONFIG",
    )
    if not 1 <= trivy_image_layer_count <= oci.LAYER_DESCRIPTOR_MAXIMUM:
        raise CanonicalError("publication profile: invalid Trivy image layer count")
    for index in range(trivy_image_layer_count):
        add(
            f"TRIVY_IMAGE_LAYER_DIGESTS[{index}]",
            "application/vnd.oci.image.layer.v1.tar+gzip",
            trivy_limits["image_layer"],
            "OCI_LAYER",
            allowed_media_types=oci_layer_media_types,
        )
    for role, limit_name, validator in (
        ("TRIVY_PREACTIVATION_DIGEST", "preactivation_object", "TRIVY_PREACTIVATION"),
        ("TRIVY_REBUILD_RECIPE_DIGEST", "rebuild_recipe", "TRIVY_REBUILD"),
        ("TRIVY_SOURCE_DIFF_DIGEST", "source_diff", "TRIVY_SOURCE_DIFF"),
        ("TRIVY_REVIEW_EVIDENCE_DIGEST", "review_evidence", "TRIVY_REVIEW"),
    ):
        add(role, "application/json", trivy_limits[limit_name], validator)
    add(
        "TRIVY_FEED_BUNDLE_DIGEST",
        feed["bundle"]["media_type"],
        trivy_limits["vulnerability_feed_bundle"],
        "FEED_BUNDLE",
    )
    add(
        "TRIVY_OSV_SCHEMA_DIGEST",
        "application/schema+json",
        max(trivy_limits["osv_validation_schema"], feed["osv"]["schema_bytes"]),
        "OSV_SCHEMA",
    )
    for index, feed_id in enumerate(feed["feed_row"]["feed_ids_ordered_exact"]):
        add(
            f"TRIVY_FEED_OBJECT_DIGESTS[{index}]",
            (
                "application/zip"
                if feed_id == "OSV"
                else "application/vnd.oci.image.manifest.v1+json"
            ),
            trivy_limits["vulnerability_feed_object"],
            f"FEED_OBJECT_{feed_id}",
        )
    oci_feed_ids = tuple(feed["oci_manifest"]["applicable_feed_ids"])
    for index, feed_id in enumerate(oci_feed_ids):
        add(
            f"TRIVY_FEED_CONFIG_DIGESTS[{index}]",
            feed["oci_manifest"]["config"]["mediaType"],
            trivy_limits["image_config"],
            f"FEED_CONFIG_{feed_id}",
        )
        add(
            f"TRIVY_FEED_LAYER_DIGESTS[{index}]",
            feed["oci_feeds"][feed_id]["layer_media_type"],
            trivy_limits["image_layer"],
            f"FEED_LAYER_{feed_id}",
        )
    for index in range(len(feed["feed_row"]["feed_ids_ordered_exact"]) + 1):
        add(
            f"TRIVY_TIME_PROOF_DIGESTS[{index}]",
            "application/jose",
            time_limit,
            "TIME_PROOF",
        )
    add(
        "TRIVY_SIGNATURE_BUNDLE_DIGEST",
        "application/vnd.dsse.envelope.v1+json",
        trivy_limits["signature_bundle"],
        "DSSE",
    )

    # MobSF's image closure, authoritative row and all six fixed inputs are
    # anchored in the profile rather than selected by the publication plan.
    mobsf = distribution["mobile_static_assessment"]
    if set(mobsf["fixed_paths"]) != {
        "policy_path",
        "config_path",
        "command_path",
        "rule_data_path",
        "assessment_request_schema_path",
        "normalized_result_schema_path",
    }:
        raise CanonicalError("publication profile: MobSF fixed input table drifted")
    add(
        "MOBSF_IMAGE_MANIFEST_DIGEST",
        oci.MANIFEST_MEDIA_TYPE,
        trivy_limits["image_manifest"],
        "OCI_MANIFEST",
    )
    add(
        "MOBSF_IMAGE_CONFIG_DIGEST",
        oci.CONFIG_MEDIA_TYPE,
        trivy_limits["image_config"],
        "OCI_CONFIG",
    )
    if not 1 <= mobsf_image_layer_count <= oci.LAYER_DESCRIPTOR_MAXIMUM:
        raise CanonicalError("publication profile: invalid MobSF image layer count")
    for index in range(mobsf_image_layer_count):
        add(
            f"MOBSF_IMAGE_LAYER_DIGESTS[{index}]",
            "application/vnd.oci.image.layer.v1.tar+gzip",
            trivy_limits["image_layer"],
            "OCI_LAYER",
            allowed_media_types=oci_layer_media_types,
        )
    fixed_input_fields = ("AUTHORITATIVE_TOOL_ROW", *mobsf["fixed_paths"])
    for index, field in enumerate(fixed_input_fields):
        add(
            f"MOBSF_STATIC_INPUT_DIGESTS[{index}]",
            (
                "application/schema+json"
                if field.endswith("_schema_path")
                else "application/json"
            ),
            retrieval["maximum_response_bytes_by_kind"][
                "implementation_lock_input"
            ],
            f"MOBSF_STATIC_INPUT_{field}",
        )

    templates = {
        row["artifact_id"]: row
        for row in distribution["release_artifact_set"]["artifact_templates"]
    }
    scan_artifacts = tuple(
        artifact_id
        for row in mobsf["config_contract"]["platform_artifact_rows"]
        for artifact_id in row["artifact_ids"]
    )
    if scan_artifacts != MOBILE_SCAN_ARTIFACTS:
        raise CanonicalError("publication profile: MobSF scan artifact table drifted")
    request = mobsf["assessment_request"]
    result = mobsf["normalized_result"]
    for artifact_id in scan_artifacts:
        template = templates[artifact_id]
        prefix = f"SCAN_{artifact_id}_"
        add(
            prefix + "ARTIFACT_DIGEST",
            template["media_type"],
            retrieval["maximum_response_bytes_by_kind"]["artifact"],
            f"SCAN_ARTIFACT_{artifact_id}",
        )
        add(
            prefix + "REQUEST_DIGEST",
            request["media_type"],
            request["maximum_bytes"],
            "SCAN_REQUEST",
        )
        add(
            prefix + "RESULT_DIGEST",
            result["media_type"],
            result["maximum_bytes"],
            "SCAN_RESULT",
        )
        add(
            prefix + "REDACTION_DIGEST",
            "application/json",
            result["maximum_bytes"],
            "SCAN_REDACTION",
        )
        add(
            prefix + "TIME_PROOF_DIGEST",
            "application/jose",
            time_limit,
            "TIME_PROOF",
        )
    return roles


PUBLICATION_ROLE_CONTRACT = derive_publication_role_contract(MACHINE_PROFILE)


def media_type_for_publication_role(role: str) -> str:
    """Return the independently registered media type for one closure role."""

    contract = _contract_for_publication_role(role)
    if contract is None:
        raise CanonicalError(f"publication role registry: unknown role {role!r}")
    return contract.media_type


def _contract_for_publication_role(role: str) -> RoleContract | None:
    contract = PUBLICATION_ROLE_CONTRACT.get(role)
    if contract is not None:
        return contract
    for prefix, keyword in (
        ("TRIVY_IMAGE_LAYER_DIGESTS[", "trivy_image_layer_count"),
        ("MOBSF_IMAGE_LAYER_DIGESTS[", "mobsf_image_layer_count"),
    ):
        if role.startswith(prefix) and role.endswith("]"):
            text = role[len(prefix) : -1]
            if text.isdigit() and int(text) < oci.LAYER_DESCRIPTOR_MAXIMUM:
                counts = {keyword: int(text) + 1}
                return derive_publication_role_contract(
                    MACHINE_PROFILE, **counts
                ).get(role)
    return None


def _manifest_bound_artifact_set(
    artifact_set_raw: bytes,
    manifest_jws: bytes,
    manifest_public_key_spki_der: bytes,
    accepted_manifest_history: list[bytes],
) -> dict[str, Any]:
    """Admit the exact artifact set selected by one release manifest.

    The artifact-set table is unsigned; its authority is the digest in the
    signed manifest.  Routing from caller-selected table bytes without this
    relation lets a valid table swap the physical IPA digest with a public row.
    """

    manifest = release_identity.admit_manifest_jws(
        manifest_jws,
        accepted_history=accepted_manifest_history,
        public_key_spki_der=manifest_public_key_spki_der,
    )
    _require_artifact_set_manifest_digest(artifact_set_raw, manifest)
    return artifact_set.validate_artifact_set(artifact_set_raw)


def _require_artifact_set_manifest_digest(
    artifact_set_raw: bytes, manifest: dict[str, Any]
) -> None:
    canonical.require_const(
        canonical.sha256_hex(artifact_set_raw),
        manifest["artifact_set_digest"],
        "artifact routing artifact-set digest from manifest",
    )


def _protected_artifact_digests(
    artifact_set_raw: bytes,
    manifest_jws: bytes,
    manifest_public_key_spki_der: bytes,
    accepted_manifest_history: list[bytes],
) -> frozenset[str]:
    admitted_set = _manifest_bound_artifact_set(
        artifact_set_raw,
        manifest_jws,
        manifest_public_key_spki_der,
        accepted_manifest_history,
    )
    protected = frozenset(
        row["artifact_digest"]
        for row in admitted_set["artifacts"]
        if row["artifact_id"] == PROTECTED_ARTIFACT_ID
    )
    if len(protected) != 1:
        raise CanonicalError(
            "object registry: committed artifact set has no unique physical IPA"
        )
    return protected


def route_for(
    kind: str,
    *,
    digest: str | None = None,
    artifact_set_raw: bytes | None = None,
    manifest_jws: bytes | None = None,
    manifest_public_key_spki_der: bytes | None = None,
    accepted_manifest_history: list[bytes] | None = None,
    artifact_id: str | None = None,
) -> Route:
    """Return the routing decision for one object kind."""

    if kind == "manifest":
        return Route(MANIFEST_PATH_TEMPLATE, MANIFEST_CACHE_CONTROL, True)
    if kind == "transparency_bundle":
        return Route(TRANSPARENCY_PATH_TEMPLATE, PUBLIC_OBJECT_CACHE_CONTROL, True)
    if kind not in MAXIMUM_RESPONSE_BYTES_BY_KIND:
        raise CanonicalError(f"unknown release object kind: {kind!r}")
    if kind == "artifact":
        if (
            digest is None
            or artifact_set_raw is None
            or manifest_jws is None
            or manifest_public_key_spki_der is None
            or accepted_manifest_history is None
        ):
            raise CanonicalError(
                "artifact route: exact digest, manifest and admitted artifact-set bytes are required"
            )
        canonical.require_bare_digest(digest, "artifact route digest")
        admitted = _manifest_bound_artifact_set(
            artifact_set_raw,
            manifest_jws,
            manifest_public_key_spki_der,
            accepted_manifest_history,
        )
        rows = [
            row for row in admitted["artifacts"] if row["artifact_digest"] == digest
        ]
        if len(rows) != 1:
            raise CanonicalError(
                "artifact route: digest is not a unique committed artifact"
            )
        if artifact_id is not None:
            canonical.require_const(
                rows[0]["artifact_id"],
                artifact_id,
                "artifact route caller artifact_id consistency",
            )
        if digest in _protected_artifact_digests(
            artifact_set_raw,
            manifest_jws,
            manifest_public_key_spki_der,
            accepted_manifest_history,
        ):
            return Route(
                PROTECTED_OBJECT_PATH_TEMPLATE, PROTECTED_CACHE_CONTROL, False
            )
    return Route(PUBLIC_OBJECT_PATH_TEMPLATE, PUBLIC_OBJECT_CACHE_CONTROL, True)


def public_response_for(
    digest: str,
    *,
    public_objects_by_digest: dict[str, bytes],
    artifact_set_raw: bytes,
    manifest_jws: bytes,
    manifest_public_key_spki_der: bytes,
    accepted_manifest_history: list[bytes],
) -> tuple[int, bytes]:
    """Return the public object endpoint's answer.

    A protected digest, an unknown digest and an unauthorized caller all get
    the identical constant. The function takes no caller identity precisely so
    that it cannot branch on one.
    """

    protected_digests = _protected_artifact_digests(
        artifact_set_raw,
        manifest_jws,
        manifest_public_key_spki_der,
        accepted_manifest_history,
    )
    canonical.require_bare_digest(digest, "object digest")
    if digest in protected_digests:
        return (CONSTANT_NOT_FOUND, b"")
    raw = public_objects_by_digest.get(digest)
    if raw is None:
        return (CONSTANT_NOT_FOUND, b"")
    if canonical.sha256_hex(raw) != digest:
        raise CanonicalError("public object registry: key does not equal the stored object digest")
    return (200, raw)


def validate_remote_object(raw: bytes, *, expected_digest: str, kind: str) -> bytes:
    """Validate exact remotely retrieved bytes before parsing or use."""

    canonical.require_bare_digest(expected_digest, "remote object expected digest")
    validate_response_bound(kind, len(raw))
    _require_remote_object_digest(raw, expected_digest)
    return raw


def _require_remote_object_digest(raw: bytes, expected_digest: str) -> None:
    canonical.require_const(
        canonical.sha256_hex(raw), expected_digest, "remote object response digest"
    )


def _require_ipa_stored_object_digest(raw: bytes, expected_digest: str) -> None:
    _require_remote_object_digest(raw, expected_digest)


def _require_simulator_stored_object_digest(
    raw: bytes, expected_digest: str
) -> None:
    _require_remote_object_digest(raw, expected_digest)


def validate_retrieval_response(
    raw: bytes,
    *,
    expected_digest: str,
    kind: str,
    content_type: str,
    redirect_count: int,
    artifact_id: str | None = None,
    artifact_set_raw: bytes | None = None,
) -> bytes:
    """Admit digest, size, media type and zero redirects before object use."""

    if kind == "artifact":
        canonical.require_bare_digest(expected_digest, "remote object expected digest")
        validate_response_bound(kind, len(raw))
    else:
        validate_remote_object(raw, expected_digest=expected_digest, kind=kind)
    canonical.require_const(redirect_count, REDIRECT_COUNT, "retrieval redirect_count")
    expected_content_type = RESPONSE_CONTENT_TYPE_BY_KIND.get(kind)
    if kind == "artifact":
        if artifact_set_raw is None:
            raise CanonicalError(
                "artifact retrieval: admitted artifact-set bytes are required"
            )
        admitted = artifact_set.validate_artifact_set(artifact_set_raw)
        row = _artifact_row_for_digest(admitted, expected_digest, artifact_id)
        if row["artifact_id"] == "ios-wallet-physical-ipa":
            _require_ipa_stored_object_digest(raw, expected_digest)
        elif row["artifact_id"] == "ios-wallet-simulator-app-tar":
            _require_simulator_stored_object_digest(raw, expected_digest)
        else:
            _require_remote_object_digest(raw, expected_digest)
        expected_content_type = row["media_type"]
    if expected_content_type is None:
        raise CanonicalError(f"retrieval response: no registered content type for {kind!r}")
    canonical.require_const(
        content_type, expected_content_type, "retrieval response content_type"
    )
    return raw


def _artifact_row_for_digest(
    admitted_artifact_set: dict[str, Any],
    expected_digest: str,
    artifact_id: str | None = None,
) -> dict[str, Any]:
    """Derive artifact identity and media type from the committed digest."""

    rows = [
        row
        for row in admitted_artifact_set["artifacts"]
        if row["artifact_digest"] == expected_digest
    ]
    if len(rows) != 1:
        raise CanonicalError(
            "artifact retrieval: expected digest is not a unique committed artifact"
        )
    row = rows[0]
    if artifact_id is not None:
        canonical.require_const(
            row["artifact_id"],
            artifact_id,
            "artifact retrieval caller artifact_id consistency",
        )
    return row


def authorize_protected_fetch(
    *,
    workload_identity: str,
    run_id: str,
    digest: str,
    purpose: str,
    expected_run_id: str,
    expected_digest: str,
    trusted_time: str,
) -> dict[str, Any]:
    """Authorize one protected physical-IPA fetch, or raise.

    Run, digest, workload identity and purpose are all required to match. A
    partial match is a rejection, not a weaker grant.
    """

    _require_protected_fetch_bindings(
        workload_identity=workload_identity,
        run_id=run_id,
        digest=digest,
        purpose=purpose,
        expected_run_id=expected_run_id,
        expected_digest=expected_digest,
    )
    canonical.require_rfc3339_utc(trusted_time, "protected fetch trusted_time")
    return {
        "decision": "ALLOW",
        "digest": digest,
        "purpose": purpose,
        "run_id": run_id,
        "trusted_time": trusted_time,
        "workload_identity": workload_identity,
    }


def _require_protected_fetch_bindings(
    *,
    workload_identity: str,
    run_id: str,
    digest: str,
    purpose: str,
    expected_run_id: str,
    expected_digest: str,
) -> None:
    if workload_identity not in PROTECTED_WORKLOAD_IDENTITIES:
        raise CanonicalError("protected fetch: workload identity is not on the exact allowlist")
    canonical.require_run_id(run_id, "protected fetch run_id")
    canonical.require_bare_digest(digest, "protected fetch digest")
    if run_id != expected_run_id:
        raise CanonicalError("protected fetch: run identifier does not match")
    if digest != expected_digest:
        raise CanonicalError("protected fetch: artifact digest does not match")
    if purpose != "IOS_PHYSICAL_QUALIFICATION_REVERIFY":
        raise CanonicalError("protected fetch: purpose is not the authorized purpose")


def validate_access_audit_record(record: Any) -> dict[str, Any]:
    """Require the audit record to carry the exact fields and none of the banned ones."""

    obj = canonical.require_exact_fields(record, ACCESS_AUDIT_FIELDS, "access audit record")
    for banned in ACCESS_AUDIT_PROHIBITED_FIELDS:
        if banned in obj:
            raise CanonicalError(f"access audit record: {banned} must never be recorded")
    if obj["decision"] not in ("ALLOW", "DENY"):
        raise CanonicalError("access audit record.decision: expected ALLOW or DENY")
    canonical.require_bare_digest(obj["digest"], "access audit record.digest")
    canonical.require_run_id(obj["run_id"], "access audit record.run_id")
    canonical.require_rfc3339_utc(obj["trusted_time"], "access audit record.trusted_time")
    if (
        not isinstance(obj["purpose"], str)
        or not obj["purpose"]
        or obj["workload_identity"] not in PROTECTED_WORKLOAD_IDENTITIES
    ):
        raise CanonicalError("access audit record: purpose and exact SPIFFE identity are required")
    return obj


def validate_protected_object_record(record: Any) -> dict[str, Any]:
    """Validate the enforceable per-object encryption/storage decision record."""

    obj = canonical.require_exact_fields(record, PROTECTED_OBJECT_FIELDS, "protected object")
    canonical.require_const(obj["schema_version"], 1, "protected object.schema_version")
    canonical.require_const(obj["artifact_id"], PROTECTED_ARTIFACT_ID, "protected object.artifact_id")
    canonical.require_run_id(obj["run_id"], "protected object.run_id")
    canonical.require_bare_digest(obj["plaintext_sha256"], "protected object.plaintext_sha256")
    canonical.require_const(
        obj["encryption_algorithm"], "AES-256-GCM", "protected object.encryption_algorithm"
    )
    canonical.require_const(obj["data_key_bits"], 256, "protected object.data_key_bits")
    nonce = canonical.decode_base64url_segment(
        obj["nonce_base64url"], "protected object.nonce_base64url"
    )
    if len(nonce) != 12:
        raise CanonicalError("protected object.nonce_base64url: expected a unique 96-bit nonce")
    aad = canonical.require_exact_fields(
        obj["authenticated_data"],
        ("artifact_digest", "run_id", "classification"),
        "protected object.authenticated_data",
    )
    canonical.require_const(
        aad["artifact_digest"], obj["plaintext_sha256"], "protected object AAD artifact_digest"
    )
    canonical.require_const(aad["run_id"], obj["run_id"], "protected object AAD run_id")
    canonical.require_const(
        aad["classification"], "IOS_PHYSICAL_IPA", "protected object AAD classification"
    )
    canonical.require_bare_digest(
        obj["wrapped_data_key_sha256"], "protected object.wrapped_data_key_sha256"
    )
    canonical.require_bare_digest(obj["ciphertext_sha256"], "protected object.ciphertext_sha256")
    locations = obj["storage_locations"]
    if not isinstance(locations, list) or not locations:
        raise CanonicalError("protected object.storage_locations: expected non-empty list")
    canonical.require_ascending_unique(locations, "protected object.storage_locations")
    if not set(locations).issubset(PROTECTED_STORAGE_LOCATIONS) or "PROTECTED_PRIMARY" not in locations:
        raise CanonicalError("protected object.storage_locations: prohibited copy location")
    created = canonical.require_rfc3339_utc(obj["created_at"], "protected object.created_at")
    delete_after = canonical.require_rfc3339_utc(
        obj["delete_after"], "protected object.delete_after"
    )
    if canonical.instant(delete_after) <= canonical.instant(created):
        raise CanonicalError("protected object.delete_after must follow created_at")
    canonical.require_const(obj["legal_hold"], False, "protected object.legal_hold")
    return obj


def validate_protected_object_inventory(records: Any) -> list[dict[str, Any]]:
    """Require one random DEK/nonce/wrapped-key identity per protected object."""

    if not isinstance(records, list) or not records:
        raise CanonicalError("protected object inventory: expected non-empty list")
    admitted = [validate_protected_object_record(record) for record in records]
    for field in ("nonce_base64url", "wrapped_data_key_sha256", "ciphertext_sha256"):
        values = [row[field] for row in admitted]
        if len(values) != len(set(values)):
            raise CanonicalError(f"protected object inventory: reused {field}")
    return admitted


def validate_protected_mapping(
    record: Any, *, workforce_mapping_bytes: bytes
) -> dict[str, Any]:
    """Validate an unlinkable public approval reference and exact 180-day mapping."""

    obj = canonical.require_exact_fields(record, PROTECTED_MAPPING_FIELDS, "protected mapping")
    canonical.require_const(obj["schema_version"], 1, "protected mapping.schema_version")
    reference = canonical.decode_base64url_segment(
        obj["public_approval_ref"], "protected mapping.public_approval_ref"
    )
    if len(reference) != 32:
        raise CanonicalError("protected mapping.public_approval_ref: expected 256 unlinkable bits")
    canonical.require_bare_digest(
        obj["workforce_mapping_sha256"], "protected mapping.workforce_mapping_sha256"
    )
    _require_workforce_mapping_digest(
        obj["workforce_mapping_sha256"],
        workforce_mapping_bytes,
    )
    created = canonical.require_rfc3339_utc(obj["created_at"], "protected mapping.created_at")
    expires = canonical.require_rfc3339_utc(obj["expires_at"], "protected mapping.expires_at")
    if canonical.instant(expires) - canonical.instant(created) != PROTECTED_MAPPING_RETENTION_SECONDS:
        raise CanonicalError("protected mapping.expires_at must be exactly 180 days after creation")
    canonical.require_const(
        obj["access_scope"], "MOBILE_RELEASE_REVIEWERS_ONLY", "protected mapping.access_scope"
    )
    return obj


def _require_workforce_mapping_digest(value: str, raw: bytes) -> None:
    canonical.require_const(
        value,
        canonical.sha256_hex(raw),
        "protected mapping.workforce_mapping_sha256 from exact referenced bytes",
    )


def validate_protected_retention(
    record: Any, *, planned_teardown: str, referencing_manifest_expires_at: list[str]
) -> dict[str, Any]:
    """Bind deletion to max(teardown+31d, every referencing manifest expiry)."""

    obj = validate_protected_object_record(record)
    teardown = canonical.instant(
        canonical.require_rfc3339_utc(planned_teardown, "planned_teardown")
    )
    if not referencing_manifest_expires_at:
        raise CanonicalError("protected retention: at least one referencing manifest is required")
    expiries = [
        canonical.instant(canonical.require_rfc3339_utc(value, "manifest expires_at"))
        for value in referencing_manifest_expires_at
    ]
    expected = max(teardown + PROTECTED_MINIMUM_DELETE_SECONDS, max(expiries))
    if canonical.instant(obj["delete_after"]) != expected:
        raise CanonicalError("protected retention: delete_after is not the exact bounded deadline")
    return obj


def validate_deletion_evidence(record: Any, *, protected_object: dict[str, Any]) -> dict[str, Any]:
    """Require deletion, wrapped-key crypto-erasure and non-resurrection evidence."""

    stored = validate_protected_object_record(protected_object)
    obj = canonical.require_exact_fields(record, DELETION_EVIDENCE_FIELDS, "deletion evidence")
    canonical.require_const(obj["schema_version"], 1, "deletion evidence.schema_version")
    canonical.require_const(
        obj["artifact_digest"], stored["plaintext_sha256"], "deletion evidence.artifact_digest"
    )
    deleted = canonical.require_rfc3339_utc(obj["deleted_at"], "deletion evidence.deleted_at")
    if canonical.instant(deleted) < canonical.instant(stored["delete_after"]):
        raise CanonicalError("deletion evidence.deleted_at precedes the retention boundary")
    for field in ("ciphertext_absent", "metadata_absent", "wrapped_data_key_destroyed"):
        canonical.require_const(obj[field], True, f"deletion evidence.{field}")
    canonical.require_const(
        obj["restore_probe"], "ABSENT_AFTER_RESTORE", "deletion evidence.restore_probe"
    )
    canonical.require_const(
        obj["locations_checked"], stored["storage_locations"], "deletion evidence.locations_checked"
    )
    canonical.require_const(obj["outcome"], "PASS", "deletion evidence.outcome")
    return obj


def validate_publication_plan(raw: bytes) -> dict[str, Any]:
    """Validate the typed Trivy/MobSF/mobile publication closure."""

    obj = canonical.require_exact_fields(
        canonical.load_canonical(raw, "publication plan"),
        PUBLICATION_PLAN_FIELDS,
        "publication plan",
    )
    canonical.require_const(obj["schema_version"], 1, "publication plan.schema_version")
    canonical.require_const(obj["profile_id"], "onboarding-synthetic-v1", "publication plan.profile_id")
    canonical.require_run_id(obj["run_id"], "publication plan.run_id")
    canonical.require_bare_digest(obj["manifest_digest"], "publication plan.manifest_digest")
    trivy = canonical.require_exact_fields(obj["trivy"], TRIVY_CLOSURE_FIELDS, "publication plan.trivy")
    mobsf = canonical.require_exact_fields(obj["mobsf"], MOBSF_CLOSURE_FIELDS, "publication plan.mobsf")
    expected: dict[str, str] = {}

    def add(digest: Any, role: str) -> None:
        value = canonical.require_bare_digest(digest, f"publication plan {role}")
        if value in expected:
            raise CanonicalError(f"publication plan: digest reused by {role} and {expected[value]}")
        expected[value] = role

    for field in TRIVY_CLOSURE_FIELDS:
        value = trivy[field]
        if field in (
            "image_layer_digests",
            "feed_object_digests",
            "feed_config_digests",
            "feed_layer_digests",
            "time_proof_digests",
        ):
            required = {
                "feed_object_digests": 3,
                "feed_config_digests": 2,
                "feed_layer_digests": 2,
                "time_proof_digests": 4,
            }.get(field)
            if (
                not isinstance(value, list)
                or (required is not None and len(value) != required)
                or (
                    field == "image_layer_digests"
                    and not 1 <= len(value) <= oci.LAYER_DESCRIPTOR_MAXIMUM
                )
            ):
                raise CanonicalError(
                    f"publication plan.trivy.{field}: invalid closure cardinality"
                )
            for index, digest in enumerate(value):
                add(digest, f"TRIVY_{field.upper()}[{index}]")
        else:
            add(value, f"TRIVY_{field.upper()}")
    for field in MOBSF_CLOSURE_FIELDS:
        value = mobsf[field]
        if field in ("image_layer_digests", "static_input_digests"):
            required = {"static_input_digests": 7}.get(field)
            if (
                not isinstance(value, list)
                or (required is not None and len(value) != required)
                or (
                    field == "image_layer_digests"
                    and not 1 <= len(value) <= oci.LAYER_DESCRIPTOR_MAXIMUM
                )
            ):
                raise CanonicalError(
                    f"publication plan.mobsf.{field}: invalid closure cardinality"
                )
            for index, digest in enumerate(value):
                add(digest, f"MOBSF_{field.upper()}[{index}]")
        else:
            add(value, f"MOBSF_{field.upper()}")
    scans = obj["scans"]
    if not isinstance(scans, list) or [row.get("artifact_id") for row in scans] != list(MOBILE_SCAN_ARTIFACTS):
        raise CanonicalError(
            "publication plan.scans: expected the three profile-ordered MobSF artifacts"
        )
    for index, scan in enumerate(scans):
        row = canonical.require_exact_fields(scan, SCAN_CLOSURE_FIELDS, f"publication plan.scans[{index}]")
        artifact_id = row["artifact_id"]
        for field in SCAN_CLOSURE_FIELDS[1:]:
            add(row[field], f"SCAN_{artifact_id}_{field.upper()}")
    role_contract = derive_publication_role_contract(
        MACHINE_PROFILE,
        trivy_image_layer_count=len(trivy["image_layer_digests"]),
        mobsf_image_layer_count=len(mobsf["image_layer_digests"]),
    )
    if set(expected.values()) != set(role_contract):
        raise CanonicalError(
            "publication plan: role set does not equal the profile-derived closure"
        )
    rows = obj["objects"]
    if not isinstance(rows, list):
        raise CanonicalError("publication plan.objects: expected an array")
    actual: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows):
        entry = canonical.require_exact_fields(
            row, PUBLICATION_OBJECT_FIELDS, f"publication plan.objects[{index}]"
        )
        digest = canonical.require_bare_digest(entry["digest"], f"publication plan.objects[{index}].digest")
        canonical.require_const(entry["role"], expected.get(digest), f"publication plan.objects[{index}].role")
        contract = _contract_for_publication_role(entry["role"])
        if contract is None:
            raise CanonicalError(
                f"publication plan.objects[{index}].role: unknown role"
            )
        permitted_media_types = contract.allowed_media_types or (
            contract.media_type,
        )
        if entry["media_type"] not in permitted_media_types:
            raise CanonicalError(
                f"publication plan.objects[{index}].media_type: "
                f"{entry['media_type']!r} is not permitted for {entry['role']}"
            )
        if not isinstance(entry["size"], int) or isinstance(entry["size"], bool) or entry["size"] < 0:
            raise CanonicalError(f"publication plan.objects[{index}].size: expected non-negative integer")
        contract = role_contract[entry["role"]]
        if entry["size"] > contract.maximum_bytes:
            raise CanonicalError(
                f"publication plan.objects[{index}].size exceeds the "
                f"profile-derived {contract.maximum_bytes}-octet bound"
            )
        required_access = (
            "PROTECTED"
            if entry["role"] == f"SCAN_{PROTECTED_ARTIFACT_ID}_ARTIFACT_DIGEST"
            else "PUBLIC"
        )
        canonical.require_const(entry["access"], required_access, f"publication plan.objects[{index}].access")
        if digest in actual:
            raise CanonicalError("publication plan.objects: duplicate digest")
        actual[digest] = entry
    if set(actual) != set(expected):
        raise CanonicalError("publication plan.objects: incomplete or excess typed closure")
    return obj


def reverify_publication_plan(
    raw: bytes,
    *,
    public_objects_by_digest: dict[str, bytes],
    protected_objects_by_digest: dict[str, bytes],
    time_proof_public_key_spki_der: bytes,
    dsse_public_key_spki_der: bytes,
    qualification_locks_by_artifact_id: dict[str, bytes],
    release_source_commit: str,
    release_version: str,
    active_local_profile_manifest_bytes: bytes,
) -> dict[str, Any]:
    """Re-fetch every typed closure member and verify exact bytes before use."""

    # Admit each referenced record by exact bytes and its role-selected
    # semantic validator before evaluating any cross-record closure relation.
    obj = validate_publication_plan(raw)
    rows = obj["objects"]
    if not isinstance(rows, list):
        raise CanonicalError("publication plan semantic pre-admission.objects: expected array")
    role_objects: dict[str, bytes] = {}
    for index, candidate in enumerate(rows):
        row = canonical.require_exact_fields(
            candidate,
            PUBLICATION_OBJECT_FIELDS,
            f"publication plan semantic pre-admission.objects[{index}]",
        )
        digest = canonical.require_bare_digest(
            row["digest"], f"publication semantic object[{index}].digest"
        )
        locations = [
            mapping[digest]
            for mapping in (public_objects_by_digest, protected_objects_by_digest)
            if digest in mapping
        ]
        if len(locations) != 1:
            raise CanonicalError(
                f"publication semantic pre-admission: {row['role']} must exist in exactly one namespace"
            )
        stored = locations[0]
        canonical.require_const(
            len(stored), row["size"], f"publication semantic pre-admission {row['role']} size"
        )
        canonical.require_const(
            canonical.sha256_hex(stored),
            digest,
            f"publication semantic pre-admission {row['role']} digest",
        )
        if row["role"] in role_objects:
            raise CanonicalError(
                f"publication semantic pre-admission: duplicate role {row['role']}"
            )
        role_objects[row["role"]] = stored
    for role, stored in role_objects.items():
        _validate_role_bytes(
            role,
            stored,
            role_objects=role_objects,
            time_proof_public_key_spki_der=time_proof_public_key_spki_der,
            dsse_public_key_spki_der=dsse_public_key_spki_der,
            qualification_locks_by_artifact_id=qualification_locks_by_artifact_id,
        )
    _validate_publication_relations(
        obj,
        role_objects=role_objects,
        qualification_locks_by_artifact_id=qualification_locks_by_artifact_id,
        release_source_commit=release_source_commit,
        release_version=release_version,
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
        time_proof_public_key_spki_der=time_proof_public_key_spki_der,
    )
    for row in obj["objects"]:
        source = (
            protected_objects_by_digest if row["access"] == "PROTECTED" else public_objects_by_digest
        )
        stored = source.get(row["digest"])
        if stored is None:
            raise CanonicalError(f"publication reverification: missing {row['role']}")
        canonical.require_const(len(stored), row["size"], f"publication reverification {row['role']} size")
        canonical.require_const(
            canonical.sha256_hex(stored), row["digest"], f"publication reverification {row['role']} digest"
        )
        other = public_objects_by_digest if row["access"] == "PROTECTED" else protected_objects_by_digest
        if row["digest"] in other:
            raise CanonicalError(f"publication reverification: {row['role']} is in the wrong namespace")
    return obj


def _validate_publication_relations(
    plan: dict[str, Any],
    *,
    role_objects: dict[str, bytes],
    qualification_locks_by_artifact_id: dict[str, bytes],
    release_source_commit: str,
    release_version: str,
    active_local_profile_manifest_bytes: bytes,
    time_proof_public_key_spki_der: bytes,
) -> None:
    """Evaluate descriptor and scan relations only after every node admitted."""

    canonical.require_source_commit(
        release_source_commit, "publication release_source_commit"
    )
    release_identity.require_release_version(
        release_version, "publication release_version"
    )

    trivy_preactivation = canonical.require_object(
        canonical.load_canonical(
            role_objects["TRIVY_PREACTIVATION_DIGEST"], "Trivy preactivation"
        ),
        "Trivy preactivation",
    )
    canonical.require_const(
        trivy_preactivation["image_digest"],
        "sha256:"
        + canonical.sha256_hex(role_objects["TRIVY_IMAGE_MANIFEST_DIGEST"]),
        "Trivy preactivation image_digest from exact manifest bytes",
    )
    canonical.require_const(
        trivy_preactivation["source_commit"],
        release_source_commit,
        "Trivy preactivation source_commit from release identity",
    )
    for field, role in (
        ("rebuild_recipe_digest", "TRIVY_REBUILD_RECIPE_DIGEST"),
        ("source_diff_digest", "TRIVY_SOURCE_DIFF_DIGEST"),
        ("review_evidence_digest", "TRIVY_REVIEW_EVIDENCE_DIGEST"),
        ("vulnerability_feed_bundle_digest", "TRIVY_FEED_BUNDLE_DIGEST"),
    ):
        canonical.require_const(
            trivy_preactivation[field],
            "sha256:" + canonical.sha256_hex(role_objects[role]),
            f"Trivy preactivation {field} from exact {role} bytes",
        )
    _validate_publication_image_closure(
        role_objects,
        "TRIVY",
        artifact_id=trivy_preactivation["tool_id"],
        source_commit=trivy_preactivation["source_commit"],
        release_version=release_version,
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
    )

    tool_row = canonical.require_object(
        canonical.load_canonical(
            role_objects["MOBSF_STATIC_INPUT_DIGESTS[0]"], "MobSF tool row"
        ),
        "MobSF tool row",
    )
    canonical.require_const(
        tool_row["container_manifest_sha256"],
        canonical.sha256_hex(role_objects["MOBSF_IMAGE_MANIFEST_DIGEST"]),
        "MobSF authoritative row container_manifest_sha256",
    )
    _validate_publication_image_closure(
        role_objects,
        "MOBSF",
        artifact_id=tool_row["tool_id"],
        source_commit=release_source_commit,
        release_version=release_version,
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
    )

    feed_ids = ("TRIVY_DB", "TRIVY_JAVA_DB")
    trivy_objects = {
        feed_id: (
            role_objects[f"TRIVY_FEED_OBJECT_DIGESTS[{index + 1}]"],
            role_objects[f"TRIVY_FEED_CONFIG_DIGESTS[{index}]"],
            role_objects[f"TRIVY_FEED_LAYER_DIGESTS[{index}]"],
        )
        for index, feed_id in enumerate(feed_ids)
    }
    feed_closure = supply_chain.validate_feed_bundle_closure(
        role_objects["TRIVY_FEED_BUNDLE_DIGEST"],
        osv_archive_raw=role_objects["TRIVY_FEED_OBJECT_DIGESTS[0]"],
        osv_schema_raw=role_objects["TRIVY_OSV_SCHEMA_DIGEST"],
        trivy_objects=trivy_objects,
    )
    feed_bundle = feed_closure["bundle"]
    _validate_feed_time_proof_bindings(
        feed_bundle,
        [
            role_objects[f"TRIVY_TIME_PROOF_DIGESTS[{index}]"]
            for index in range(len(feed_bundle["feeds"]) + 1)
        ],
        run_id=plan["run_id"],
        time_proof_public_key_spki_der=time_proof_public_key_spki_der,
    )

    if set(qualification_locks_by_artifact_id) != set(MOBILE_SCAN_ARTIFACTS):
        raise CanonicalError(
            "publication scan closure: expected one accepted qualification lock per scanned artifact"
        )
    for scan in plan["scans"]:
        artifact_id = scan["artifact_id"]
        prefix = f"SCAN_{artifact_id}_"
        closure = mobile_assessment.validate_assessment_closure(
            request_raw=role_objects[prefix + "REQUEST_DIGEST"],
            result_raw=role_objects[prefix + "RESULT_DIGEST"],
            redaction_raw=role_objects[prefix + "REDACTION_DIGEST"],
            artifact_raw=role_objects[prefix + "ARTIFACT_DIGEST"],
            trusted_time_proof_raw=role_objects[prefix + "TIME_PROOF_DIGEST"],
            accepted_qualification_lock_bytes=qualification_locks_by_artifact_id[
                artifact_id
            ],
            expected_artifact_id=artifact_id,
            trusted_time_proof_payload=_validate_time_proof(
                role_objects[prefix + "TIME_PROOF_DIGEST"],
                public_key_spki_der=time_proof_public_key_spki_der,
            ),
        )
        canonical.require_const(
            closure["request"]["run_id"],
            plan["run_id"],
            f"publication scan {artifact_id} run_id",
        )


def _validate_feed_time_proof_bindings(
    feed_bundle: dict[str, Any],
    proof_raws: list[bytes],
    *,
    run_id: str,
    time_proof_public_key_spki_der: bytes,
) -> None:
    """Bind every feed timestamp to independently supplied proof bytes."""

    canonical.require_const(
        len(proof_raws),
        len(feed_bundle["feeds"]) + 1,
        "feed bundle trusted-time proof cardinality",
    )
    proof_bindings = [
        (
            row["fetched_at_time_proof_jws_sha256"],
            row["fetched_at"],
            proof_raws[index],
            row["feed_id"],
        )
        for index, row in enumerate(feed_bundle["feeds"])
    ]
    proof_bindings.append(
        (
            feed_bundle["generated_at_time_proof_jws_sha256"],
            feed_bundle["generated_at"],
            proof_raws[len(feed_bundle["feeds"])],
            "GENERATED_AT",
        )
    )
    for expected_digest, expected_time, proof_raw, label in proof_bindings:
        canonical.require_const(
            canonical.sha256_hex(proof_raw),
            expected_digest,
            f"feed bundle {label} trusted-time proof digest from exact bytes",
        )
        proof = _validate_time_proof(
            proof_raw, public_key_spki_der=time_proof_public_key_spki_der
        )
        canonical.require_const(
            proof["run_id"],
            run_id,
            f"feed bundle {label} trusted-time proof run_id",
        )
        canonical.require_const(
            proof["server_time"],
            expected_time,
            f"feed bundle {label} trusted-time proof server_time",
        )


def _validate_publication_image_closure(
    role_objects: dict[str, bytes],
    prefix: str,
    *,
    artifact_id: str,
    source_commit: str,
    release_version: str,
    active_local_profile_manifest_bytes: bytes,
) -> None:
    """Dispatch the complete descriptor relation, never three standalone checks."""

    manifest_raw = role_objects[f"{prefix}_IMAGE_MANIFEST_DIGEST"]
    config_raw = role_objects[f"{prefix}_IMAGE_CONFIG_DIGEST"]
    manifest = oci.validate_image_manifest(manifest_raw)
    layer_roles = [
        f"{prefix}_IMAGE_LAYER_DIGESTS[{index}]"
        for index in range(len(manifest["layers"]))
    ]
    supplied_layer_roles = {
        role
        for role in role_objects
        if role.startswith(f"{prefix}_IMAGE_LAYER_DIGESTS[")
    }
    if supplied_layer_roles != set(layer_roles):
        raise CanonicalError(
            f"{prefix} image closure: publication layer roles do not equal every manifest layer"
        )
    layers = {
        "sha256:" + canonical.sha256_hex(role_objects[role]): role_objects[role]
        for role in layer_roles
    }
    oci.validate_image_closure(
        manifest_raw,
        config_raw=config_raw,
        layer_blobs_by_digest=layers,
        artifact_id=artifact_id,
        source_commit=source_commit,
        release_version=release_version,
        active_local_profile_manifest_sha256=canonical.sha256_hex(
            active_local_profile_manifest_bytes
        ),
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
    )


def _validate_time_proof(
    raw: bytes, *, public_key_spki_der: bytes
) -> dict[str, Any]:
    """Verify one profile-bound trusted-time refresh proof."""

    _, payload, signature = canonical.validate_compact_jws(
        raw,
        label="publication trusted-time refresh proof",
        expected_typ=(
            "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws"
        ),
        expected_logical_key_id="trusted-time-signer",
        maximum_bytes=PUBLICATION_ROLE_CONTRACT[
            "TRIVY_TIME_PROOF_DIGESTS[0]"
        ].maximum_bytes,
    )
    obj = canonical.require_exact_fields(
        payload,
        (
            "profile_id",
            "run_id",
            "client_challenge",
            "anchor_sequence",
            "anchor_digest",
            "server_time",
            "expires_at",
        ),
        "publication trusted-time refresh proof payload",
    )
    canonical.require_const(
        obj["profile_id"],
        "synthetic-trusted-time-v1",
        "publication trusted-time refresh proof.profile_id",
    )
    canonical.require_run_id(obj["run_id"], "publication trusted-time refresh proof.run_id")
    challenge = canonical.decode_base64url_segment(
        obj["client_challenge"],
        "publication trusted-time refresh proof.client_challenge",
    )
    if len(challenge) != 32:
        raise CanonicalError(
            "publication trusted-time refresh proof.client_challenge: "
            "expected exactly 32 octets"
        )
    if (
        not isinstance(obj["anchor_sequence"], int)
        or isinstance(obj["anchor_sequence"], bool)
        or obj["anchor_sequence"] < 0
    ):
        raise CanonicalError(
            "publication trusted-time refresh proof.anchor_sequence: "
            "expected a non-negative integer"
        )
    canonical.require_bare_digest(
        obj["anchor_digest"],
        "publication trusted-time refresh proof.anchor_digest",
    )
    server_time = canonical.require_rfc3339_utc(
        obj["server_time"], "publication trusted-time refresh proof.server_time"
    )
    expires_at = canonical.require_rfc3339_utc(
        obj["expires_at"], "publication trusted-time refresh proof.expires_at"
    )
    if canonical.instant(expires_at) != canonical.instant(server_time) + 60:
        raise CanonicalError(
            "publication trusted-time refresh proof.expires_at: "
            "expected server_time plus exactly 60 seconds"
        )
    segments = raw.decode("ascii").split(".")
    crypto.verify_p256_p1363(
        (segments[0] + "." + segments[1]).encode("ascii"),
        signature,
        public_key_spki_der,
        label="publication trusted-time refresh proof.signature",
    )
    return obj


def _validate_trivy_signature_statement(
    payload: bytes, *, role_objects: dict[str, bytes]
) -> None:
    """Bind the signed Trivy statement to the exact publication closure bytes."""

    statement = canonical.require_exact_fields(
        canonical.load_canonical(payload, "Trivy signature statement"),
        ("_type", "subject", "predicateType", "predicate"),
        "Trivy signature statement",
    )
    canonical.require_const(
        statement["_type"],
        "https://in-toto.io/Statement/v1",
        "Trivy signature statement._type",
    )
    subjects = statement["subject"]
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise CanonicalError("Trivy signature statement.subject: expected exactly one row")
    subject = canonical.require_exact_fields(
        subjects[0], ("name", "digest"), "Trivy signature statement.subject[0]"
    )
    canonical.require_const(
        subject["name"],
        "TRIVY_INTERNAL_OCI_IMAGE",
        "Trivy signature statement.subject[0].name",
    )
    digest = canonical.require_exact_fields(
        subject["digest"], ("sha256",), "Trivy signature statement.subject[0].digest"
    )
    image = role_objects.get("TRIVY_IMAGE_MANIFEST_DIGEST")
    if image is None:
        raise CanonicalError("Trivy signature statement: image manifest role is missing")
    canonical.require_const(
        digest["sha256"],
        canonical.sha256_hex(image),
        "Trivy signature statement.subject[0].digest.sha256",
    )
    canonical.require_const(
        statement["predicateType"],
        "urn:bg-open-wallet:supply-chain-tool-trust:v1",
        "Trivy signature statement.predicateType",
    )
    predicate = canonical.require_exact_fields(
        statement["predicate"],
        (
            "schema_version",
            "profile_id",
            "execution_overlay",
            "run_id",
            "release_run_context_lock_sha256",
            "tool_id",
            "source_commit",
            "image_digest",
            "preactivation_digest",
            "rebuild_recipe_digest",
            "source_diff_digest",
            "review_evidence_digest",
            "vulnerability_feed_bundle_digest",
            "vulnerability_feed_snapshot_at",
            "activated_at",
        ),
        "Trivy signature statement.predicate",
    )
    for field, expected in (
        ("schema_version", "bg-open-wallet.supply-chain-tool-trust/v1"),
        ("profile_id", "onboarding-synthetic-v1"),
        ("execution_overlay", "SYNTHETIC_E2E_V1"),
        ("tool_id", "TRIVY"),
    ):
        canonical.require_const(
            predicate[field], expected, f"Trivy signature statement.predicate.{field}"
        )
    canonical.require_run_id(predicate["run_id"], "Trivy signature statement.predicate.run_id")
    canonical.require_bare_digest(
        predicate["release_run_context_lock_sha256"],
        "Trivy signature statement.predicate.release_run_context_lock_sha256",
    )
    canonical.require_source_commit(
        predicate["source_commit"], "Trivy signature statement.predicate.source_commit"
    )
    canonical.require_rfc3339_utc(
        predicate["activated_at"], "Trivy signature statement.predicate.activated_at"
    )
    expected_roles = {
        "image_digest": "TRIVY_IMAGE_MANIFEST_DIGEST",
        "preactivation_digest": "TRIVY_PREACTIVATION_DIGEST",
        "rebuild_recipe_digest": "TRIVY_REBUILD_RECIPE_DIGEST",
        "source_diff_digest": "TRIVY_SOURCE_DIFF_DIGEST",
        "review_evidence_digest": "TRIVY_REVIEW_EVIDENCE_DIGEST",
        "vulnerability_feed_bundle_digest": "TRIVY_FEED_BUNDLE_DIGEST",
    }
    for field, role in expected_roles.items():
        stored = role_objects.get(role)
        if stored is None:
            raise CanonicalError(f"Trivy signature statement: closure role {role} is missing")
        canonical.require_const(
            predicate[field],
            "sha256:" + canonical.sha256_hex(stored),
            f"Trivy signature statement.predicate.{field}",
        )
    preactivation = canonical.require_object(
        canonical.load_canonical(
            role_objects["TRIVY_PREACTIVATION_DIGEST"], "Trivy preactivation"
        ),
        "Trivy preactivation",
    )
    canonical.require_const(
        predicate["source_commit"],
        preactivation["source_commit"],
        "Trivy signature statement.predicate.source_commit",
    )
    feed = canonical.require_object(
        canonical.load_canonical(
            role_objects["TRIVY_FEED_BUNDLE_DIGEST"], "Trivy feed bundle"
        ),
        "Trivy feed bundle",
    )
    canonical.require_const(
        predicate["vulnerability_feed_snapshot_at"],
        feed["generated_at"],
        "Trivy signature statement.predicate.vulnerability_feed_snapshot_at",
    )


def _validate_role_bytes(
    role: str,
    raw: bytes,
    *,
    role_objects: dict[str, bytes],
    time_proof_public_key_spki_der: bytes,
    dsse_public_key_spki_der: bytes,
    qualification_locks_by_artifact_id: dict[str, bytes] | None = None,
) -> None:
    """Select the exhaustive profile-derived semantic admission for one role."""

    contract = _contract_for_publication_role(role)
    if contract is None:
        raise CanonicalError(f"publication semantic admission: unknown role {role!r}")
    if len(raw) > contract.maximum_bytes:
        raise CanonicalError(
            f"{role}: object exceeds its {contract.maximum_bytes}-octet bound"
        )
    validator = contract.validator
    if validator == "OCI_MANIFEST":
        oci.validate_image_manifest(raw)
    elif validator == "OCI_CONFIG":
        oci.validate_image_config_semantics(raw)
    elif validator == "OCI_LAYER":
        manifest_role = role.split("_IMAGE_LAYER_DIGESTS[", 1)[0] + (
            "_IMAGE_MANIFEST_DIGEST"
        )
        manifest_raw = role_objects.get(manifest_role)
        if manifest_raw is None:
            raise CanonicalError(
                f"{role}: independently supplied image manifest role is missing"
            )
        manifest = oci.validate_image_manifest(manifest_raw)
        try:
            index = int(role.rsplit("[", 1)[1][:-1])
            descriptor = manifest["layers"][index]
        except (IndexError, ValueError) as error:
            raise CanonicalError(
                f"{role}: no matching manifest layer descriptor"
            ) from error
        media_type = descriptor["mediaType"]
        if media_type not in (contract.allowed_media_types or (contract.media_type,)):
            raise CanonicalError(
                f"{role}: descriptor media type is not permitted by the profile"
            )
        oci.validate_layer_archive(raw, media_type=media_type)
    elif validator == "TRIVY_PREACTIVATION":
        supply_chain.validate_trivy_preactivation_shape(raw)
    elif validator == "TRIVY_REBUILD":
        preactivation_raw = role_objects.get("TRIVY_PREACTIVATION_DIGEST")
        if preactivation_raw is None:
            raise CanonicalError(
                f"{role}: independently supplied Trivy preactivation is missing"
            )
        preactivation = supply_chain.validate_trivy_preactivation_shape(
            preactivation_raw
        )
        supply_chain.validate_trivy_rebuild_recipe(
            raw,
            source_commit=preactivation["source_commit"],
        )
    elif validator == "TRIVY_SOURCE_DIFF":
        preactivation_raw = role_objects.get("TRIVY_PREACTIVATION_DIGEST")
        if preactivation_raw is None:
            raise CanonicalError(
                f"{role}: independently supplied Trivy preactivation is missing"
            )
        preactivation = supply_chain.validate_trivy_preactivation_shape(
            preactivation_raw
        )
        supply_chain.validate_trivy_source_diff(
            raw,
            source_commit=preactivation["source_commit"],
            known_safe_source_commit=None,
        )
    elif validator == "TRIVY_REVIEW":
        source_diff_raw = role_objects.get("TRIVY_SOURCE_DIFF_DIGEST")
        image_raw = role_objects.get("TRIVY_IMAGE_MANIFEST_DIGEST")
        if source_diff_raw is None or image_raw is None:
            raise CanonicalError(
                f"{role}: independently supplied source diff and image are required"
            )
        supply_chain.validate_trivy_review_evidence(
            raw,
            source_diff_digest=canonical.sha256_hex(source_diff_raw),
            image_digest="sha256:" + canonical.sha256_hex(image_raw),
        )
    elif validator == "FEED_BUNDLE":
        supply_chain.validate_feed_bundle(raw)
    elif validator == "OSV_SCHEMA":
        supply_chain.validate_osv_schema_pin(raw)
    elif validator == "FEED_OBJECT_OSV":
        schema_raw = role_objects.get("TRIVY_OSV_SCHEMA_DIGEST")
        if schema_raw is None:
            raise CanonicalError(f"{role}: pinned OSV schema role is missing")
        supply_chain.validate_osv_archive(raw, schema_raw=schema_raw)
    elif validator in {"FEED_OBJECT_TRIVY_DB", "FEED_OBJECT_TRIVY_JAVA_DB"}:
        supply_chain.validate_feed_oci_manifest(
            raw, feed_id=validator.removeprefix("FEED_OBJECT_")
        )
    elif validator.startswith("FEED_CONFIG_"):
        canonical.require_const(raw, b"{}", f"{role} exact empty OCI config bytes")
    elif validator.startswith("FEED_LAYER_"):
        supply_chain.validate_trivy_feed_layer(
            raw, feed_id=validator.removeprefix("FEED_LAYER_")
        )
    elif validator == "TIME_PROOF":
        _validate_time_proof(raw, public_key_spki_der=time_proof_public_key_spki_der)
    elif validator == "DSSE":
        value = canonical.require_object(canonical.parse_strict(raw, role), role)
        encoded = value.get("payload")
        if not isinstance(encoded, str):
            raise CanonicalError(f"{role}.payload: expected standard base64")
        try:
            payload = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as error:
            raise CanonicalError(f"{role}.payload: invalid standard base64") from error
        canonical.require_object(
            canonical.load_canonical(payload, f"{role}.payload"), f"{role}.payload"
        )
        release_identity.validate_dsse_envelope(
            raw,
            expected_payload=payload,
            public_key_spki_der=dsse_public_key_spki_der,
            logical_key_id="supply-chain-tool-signer",
        )
        _validate_trivy_signature_statement(payload, role_objects=role_objects)
    elif validator == "MOBSF_STATIC_INPUT_AUTHORITATIVE_TOOL_ROW":
        lock = canonical.require_object(
            canonical.load_canonical(
                (REPOSITORY_ROOT / mobile_assessment.TOOLCHAINS_LOCK_PATH).read_bytes(),
                "toolchains lock",
            ),
            "toolchains lock",
        )
        canonical.require_const(
            raw,
            canonical.canonicalize(lock["mobile_static_assessment"]),
            f"{role} exact authoritative MobSF tool row bytes",
        )
    elif validator.startswith("MOBSF_STATIC_INPUT_"):
        path_field = validator.removeprefix("MOBSF_STATIC_INPUT_")
        path = MACHINE_PROFILE["distribution"]["mobile_static_assessment"][
            "fixed_paths"
        ][path_field.lower()]
        canonical.require_const(
            raw, (REPOSITORY_ROOT / path).read_bytes(), f"{role} committed input bytes"
        )
    elif validator.startswith("SCAN_ARTIFACT_"):
        artifact_id = validator.removeprefix("SCAN_ARTIFACT_")
        if artifact_id in {"android-verifier-apk", "android-wallet-apk"}:
            archives.validate_apk_archive(raw)
        elif artifact_id == "ios-wallet-physical-ipa":
            archives.validate_ipa_archive(raw)
        elif artifact_id == "ios-wallet-simulator-app-tar":
            archives.validate_simulator_tar_archive(raw)
        else:
            raise CanonicalError(f"{role}: no artifact parser for {artifact_id!r}")
    elif validator == "SCAN_REQUEST":
        artifact_id = role.removeprefix("SCAN_").removesuffix("_REQUEST_DIGEST")
        mobile_assessment.validate_assessment_request(
            raw, expected_artifact_id=artifact_id
        )
    elif validator == "SCAN_RESULT":
        artifact_id = role.removeprefix("SCAN_").removesuffix("_RESULT_DIGEST")
        if (
            qualification_locks_by_artifact_id is None
            or artifact_id not in qualification_locks_by_artifact_id
        ):
            raise CanonicalError(
                f"{role}: accepted platform qualification lock bytes are required"
            )
        result = mobile_assessment.validate_normalized_result(
            raw,
            accepted_qualification_lock_bytes=qualification_locks_by_artifact_id[
                artifact_id
            ],
        )
        canonical.require_const(
            result["artifact_id"], artifact_id, f"{role}.artifact_id selected by role"
        )
    elif validator == "SCAN_REDACTION":
        evidence.validate_redaction_evidence(raw)
    else:
        raise CanonicalError(
            f"{role}: registered validator {validator!r} has no implementation"
        )


def validate_response_bound(kind: str, octets: int) -> int:
    limit = MAXIMUM_RESPONSE_BYTES_BY_KIND.get(kind)
    if limit is None:
        raise CanonicalError(f"unknown release object kind: {kind!r}")
    if octets > limit:
        raise CanonicalError(f"{kind}: response of {octets} octets exceeds its {limit}-octet bound")
    return octets
