"""Independent authority and admission rules for the BGOW-001.04 security exit.

The JSON record is a claim, not the source of the cases it must cover.  This
module owns the applicable set and requires each mapping to name a discovered
test that explicitly declares coverage of that same abuse case.  The test gate
separately recomputes each ``negative_case_id`` from exact fixture bytes and its
expected rejection while executing that test.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from . import canonical
from .canonical import CanonicalError

APPLICABLE_ABUSE_CASES = frozenset(
    {
        "ANDROID_APK_TRAVERSAL",
        "ARCHIVE_SYMLINK_CYCLE",
        "ARCHIVE_PATH_ESCAPE",
        "ARCHIVE_USTAR_CONFUSION",
        "ARTIFACT_SET_DRIFT",
        "CUT_RECORD_FILENAME_EXEMPTION",
        "DEPENDENCY_LICENCE_OR_NOTICE_OMISSION",
        "EVIDENCE_BINDING_CYCLE",
        "FEED_TIME_PROOF_SUBSTITUTION",
        "FEED_OBJECT_DIGEST_SUBSTITUTION",
        "GENERATED_SCHEMA_DISCOVERY_BYPASS",
        "MOBSF_MALFORMED_FINDING",
        "MOBSF_COORDINATED_LOCK_DRIFT",
        "MOBSF_NONPASS_PUBLICATION",
        "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE_SUBSTITUTION",
        "OCI_CONFIG_VALUE_DRIFT",
        "OCI_COSIGN_SUBJECT_MANIFEST_SUBSTITUTION",
        "OCI_DESCRIPTOR_OR_LAYER_SUBSTITUTION",
        "OCI_EMBEDDED_PROFILE_DIGEST_SUBSTITUTION",
        "OCI_EMBEDDED_PROFILE_SUBSTITUTION",
        "OCI_ENTRYPOINT_SYMLINK",
        "OCI_LAYER_MEDIA_TYPE_NARROWING",
        "OCI_MANIFEST_MEDIA_TYPE_SUBSTITUTION",
        "OCI_MANIFEST_SCHEMA_VERSION_SUBSTITUTION",
        "OCI_PATH_TYPE_CONFLICT",
        "OCI_PRIVILEGED_MODE",
        "OCI_ROOTFS_TYPE_SUBSTITUTION",
        "OCI_SPECIAL_FILE_TYPE",
        "OCI_TAR_TRAILING_NONZERO",
        "OSV_SCHEMA_OR_ENTRY_SUBSTITUTION",
        "OSV_SYMLINK_ENTRY",
        "PROJECT_OR_EXTERNAL_SIGNATURE_FORGERY",
        "PROTECTED_FETCH_PARTIAL_AUTHORIZATION",
        "PROTECTED_IPA_PUBLIC_DISCLOSURE",
        "PROTECTED_MAPPING_BYTE_SUBSTITUTION",
        "PROTECTED_ROUTE_IDENTITY_SUBSTITUTION",
        "REMOTE_OBJECT_BYTE_SUBSTITUTION",
        "RETRIEVAL_ARTIFACT_ID_SUBSTITUTION",
        "RUN_ID_NONCANONICAL_ENCODING",
        "SECURITY_EXIT_MAPPING_OR_GATE_BYPASS",
        "SOURCE_COMMIT_FABRICATION",
        "TOE_CERTIFICATION_OVERCLAIM",
        "TRANSPARENCY_PAYLOAD_OR_PROOF_SUBSTITUTION",
        "TRIVY_CANDIDATE_POLICY_BYPASS",
        "TRIVY_PUBLICATION_SELF_ORIGIN",
        "TRUST_HISTORY_GAP_OR_FORK",
        "TRUST_KEY_HISTORY_SUBSTITUTION",
        "TRUST_LEAF_CONTRACT_SUBSTITUTION",
        "TRUST_FINAL_TEARDOWN_SUBSTITUTION",
        "TRUST_PAYLOAD_CONTRACT_SUBSTITUTION",
        "TRUST_SUCCESSOR_SIGNER_SUBSTITUTION",
        "TYPED_CLOSURE_ROLE_SUBSTITUTION",
        "WITNESS_KEY_BODY_OR_TIME_SUBSTITUTION",
        "ZIP_HEADER_IDENTITY_SUBSTITUTION",
    }
)
_TEST_REFERENCE = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_]*\.test_[A-Za-z0-9_]+\Z"
)
_CRITERION = re.compile(r"\AAC#[1-8]\Z")


def validate_security_exit_record(
    value: Any,
    *,
    declared_test_coverage: Mapping[str, frozenset[str]],
) -> dict[str, Any]:
    """Admit an exact, complete record against independently discovered tests."""

    obj = canonical.require_exact_fields(
        value,
        (
            "schema_version",
            "task_id",
            "reviewer_role",
            "required_gate",
            "abuse_case_mappings",
            "unresolved_findings",
        ),
        "security exit record",
    )
    canonical.require_const(obj["schema_version"], 1, "security exit record.schema_version")
    canonical.require_const(obj["task_id"], "BGOW-001.04", "security exit record.task_id")
    canonical.require_const(
        obj["reviewer_role"],
        "bgow_security_reviewer",
        "security exit record.reviewer_role",
    )
    canonical.require_const(
        obj["required_gate"],
        "INDEPENDENT_POST_CANDIDATE_SECURITY_REVIEW",
        "security exit record.required_gate",
    )
    rows = obj["abuse_case_mappings"]
    if not isinstance(rows, list):
        raise CanonicalError("security exit record.abuse_case_mappings: expected array")
    identifiers: list[str] = []
    negative_case_identifiers: list[str] = []
    criteria: set[str] = set()
    for index, candidate in enumerate(rows):
        row = canonical.require_exact_fields(
            candidate,
            ("abuse_case_id", "criterion", "negative_case_id", "test"),
            f"security exit record.abuse_case_mappings[{index}]",
        )
        abuse_case = row["abuse_case_id"]
        criterion = row["criterion"]
        test = row["test"]
        negative_case_id = row["negative_case_id"]
        if abuse_case not in APPLICABLE_ABUSE_CASES:
            raise CanonicalError(
                f"security exit record: unknown abuse case {abuse_case!r}"
            )
        if not isinstance(criterion, str) or _CRITERION.fullmatch(criterion) is None:
            raise CanonicalError(
                f"security exit record: invalid criterion {criterion!r}"
            )
        if not isinstance(test, str) or _TEST_REFERENCE.fullmatch(test) is None:
            raise CanonicalError(
                f"security exit record: invalid discovered-test reference {test!r}"
            )
        if abuse_case not in declared_test_coverage.get(test, frozenset()):
            raise CanonicalError(
                f"security exit record: {test} does not declare coverage of "
                f"{abuse_case}"
            )
        if (
            not isinstance(negative_case_id, str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", negative_case_id) is None
        ):
            raise CanonicalError(
                f"security exit record: {abuse_case} does not name a "
                "fixture-and-rejection-bound negative case"
            )
        identifiers.append(abuse_case)
        negative_case_identifiers.append(negative_case_id)
        criteria.add(criterion)
    if len(identifiers) != len(set(identifiers)):
        raise CanonicalError("security exit record: duplicate abuse-case mapping")
    if len(negative_case_identifiers) != len(set(negative_case_identifiers)):
        raise CanonicalError("security exit record: duplicate negative-case identity")
    _require_complete_abuse_case_mapping(identifiers, criteria)

    findings = obj["unresolved_findings"]
    if not isinstance(findings, list):
        raise CanonicalError("security exit record.unresolved_findings: expected array")
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise CanonicalError(
                f"security exit record.unresolved_findings[{index}]: expected object"
            )
        severity = finding.get("severity")
        if not isinstance(severity, str):
            raise CanonicalError(
                f"security exit record.unresolved_findings[{index}].severity: "
                "expected string"
            )
        if severity.upper() in {"CRITICAL", "HIGH"}:
            raise CanonicalError(
                "security exit record: unresolved Critical/High finding is prohibited"
            )
    return obj


def _require_complete_abuse_case_mapping(
    identifiers: list[str], criteria: set[str]
) -> None:
    if set(identifiers) != APPLICABLE_ABUSE_CASES:
        raise CanonicalError(
            "security exit record: mappings do not equal the independent "
            "applicable abuse-case authority"
        )
    if criteria != {f"AC#{number}" for number in range(1, 9)}:
        raise CanonicalError(
            "security exit record: mappings do not cover AC#1 through AC#8"
        )
