"""Static-assessment tool byte identity and the PASS gate.

Acceptance criterion 6 names the comparison itself as the mechanism, so this
is a guard and not an eliminated hazard: ``normalized_result.static_assessment_tool``
must be the byte-identical authoritative row from BOTH the accepted platform
qualification lock AND the accepted toolchains lock, and
``normalized_result.outcome`` must equal ``PASS``. Either failure rejects
before DSSE qualification or native evidence publication.

"Byte-identical" is taken literally: the three objects are compared as exact
RFC 8785 JCS octets, not as parsed values. Two objects can be equal as values
and differ as bytes, and it is the bytes the criterion binds.

The accepted qualification-lock bytes are an input because BGOW-001.48 and
BGOW-001.49 have not produced repository instances yet.  The authoritative
toolchains lock is not an input: it is read from its fixed repository path,
its accepted status and digest are checked, and the result and qualification
lock must bind those exact bytes.  Coordinated caller drift therefore cannot
create its own authority.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import canonical
from .artifact_set import EXECUTION_OVERLAY, PROFILE_ID
from .canonical import CanonicalError

AUTHORITATIVE_TOOL_ID = "MOBSF"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOOLCHAINS_LOCK_PATH = "scripts/build/toolchains.lock.json"
QUALIFICATION_LOCK_FIELD = "static_assessment_tool"
TOOLCHAINS_ROW_POINTER = "/mobile_static_assessment"
REQUIRED_OUTCOME = "PASS"

TOOL_ROW_EXACT_FIELDS = (
    "tool_id",
    "version",
    "container_manifest_sha256",
    "policy_path",
    "policy_sha256",
    "config_path",
    "config_sha256",
    "command_path",
    "command_sha256",
    "rule_data_path",
    "rule_data_sha256",
    "assessment_request_schema_path",
    "assessment_request_schema_sha256",
    "normalized_result_schema_path",
    "normalized_result_schema_sha256",
)

RESULT_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "execution_overlay",
    "run_id",
    "platform",
    "artifact_id",
    "artifact_sha256",
    "assessment_request_sha256",
    "qualification_lock_sha256",
    "toolchains_lock_sha256",
    "static_assessment_tool",
    "assessed_at",
    "trusted_time_proof_jws_sha256",
    "redaction_evidence_sha256",
    "findings",
    "counts",
    "allowlist_matches",
    "outcome",
)

RESULT_MAXIMUM_BYTES = 4194304
PLATFORM_ARTIFACT_ALLOWLIST = {
    "ANDROID": ("android-verifier-apk", "android-wallet-apk"),
    "IOS": ("ios-wallet-physical-ipa",),
}
ARTIFACT_PLATFORM = {
    artifact_id: platform
    for platform, artifact_ids in PLATFORM_ARTIFACT_ALLOWLIST.items()
    for artifact_id in artifact_ids
}
ARTIFACT_FILENAME_SUFFIX = {"ANDROID": ".apk", "IOS": ".ipa"}
COUNT_FIELDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN", "ALLOWLISTED")
ZERO_TOLERANCE_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "UNKNOWN")


def validate_assessment_request(
    raw: bytes, *, expected_artifact_id: str | None = None
) -> dict[str, Any]:
    """Apply the profile's platform/artifact/filename semantics after schema admission."""

    from . import evidence

    obj = evidence.validate_generated_evidence(
        "MOBILE_STATIC_ASSESSMENT_REQUEST", raw
    )
    artifact_id = obj["artifact_id"]
    platform = ARTIFACT_PLATFORM.get(artifact_id)
    if platform is None:
        raise CanonicalError(
            f"assessment request.artifact_id: {artifact_id!r} is not in the MobSF scan set"
        )
    if expected_artifact_id is not None:
        canonical.require_const(
            artifact_id,
            expected_artifact_id,
            "assessment request.artifact_id selected by publication role",
        )
    canonical.require_const(
        obj["platform"], platform, "assessment request.platform for artifact_id"
    )
    canonical.require_const(
        obj["artifact_filename"],
        artifact_id + ARTIFACT_FILENAME_SUFFIX[platform],
        "assessment request.artifact_filename for artifact_id",
    )
    return obj


def validate_assessment_closure(
    *,
    request_raw: bytes,
    result_raw: bytes,
    redaction_raw: bytes,
    artifact_raw: bytes,
    trusted_time_proof_raw: bytes,
    accepted_qualification_lock_bytes: bytes,
    expected_artifact_id: str,
    trusted_time_proof_payload: dict[str, Any],
) -> dict[str, Any]:
    """Compose request, result, redaction, artifact, lock and time-proof bytes."""

    from . import evidence

    request = validate_assessment_request(
        request_raw, expected_artifact_id=expected_artifact_id
    )
    result = validate_normalized_result(
        result_raw,
        accepted_qualification_lock_bytes=accepted_qualification_lock_bytes,
    )
    redaction = evidence.validate_redaction_evidence(redaction_raw)
    for field in (
        "run_id",
        "platform",
        "artifact_id",
        "artifact_sha256",
        "qualification_lock_sha256",
        "toolchains_lock_sha256",
        "assessed_at",
        "trusted_time_proof_jws_sha256",
    ):
        canonical.require_const(
            result[field], request[field], f"assessment closure result.{field}"
        )
    canonical.require_const(
        request["artifact_sha256"],
        canonical.sha256_hex(artifact_raw),
        "assessment closure request.artifact_sha256 from exact artifact bytes",
    )
    canonical.require_const(
        request["qualification_lock_sha256"],
        canonical.sha256_hex(accepted_qualification_lock_bytes),
        "assessment closure request.qualification_lock_sha256 from exact lock bytes",
    )
    canonical.require_const(
        request["trusted_time_proof_jws_sha256"],
        canonical.sha256_hex(trusted_time_proof_raw),
        "assessment closure request.trusted_time_proof_jws_sha256 from exact proof bytes",
    )
    canonical.require_const(
        trusted_time_proof_payload["run_id"],
        request["run_id"],
        "assessment closure trusted-time proof run_id",
    )
    canonical.require_const(
        trusted_time_proof_payload["server_time"],
        request["assessed_at"],
        "assessment closure trusted-time proof server_time",
    )
    canonical.require_const(
        result["assessment_request_sha256"],
        canonical.sha256_hex(request_raw),
        "assessment closure result.assessment_request_sha256 from exact request bytes",
    )
    canonical.require_const(
        result["redaction_evidence_sha256"],
        canonical.sha256_hex(redaction_raw),
        "assessment closure result.redaction_evidence_sha256 from exact redaction bytes",
    )
    for field in ("run_id", "artifact_sha256"):
        canonical.require_const(
            redaction[field],
            result[field],
            f"assessment closure redaction.{field}",
        )
    return {"request": request, "result": result, "redaction": redaction}


def validate_tool_row(value: Any, label: str) -> dict[str, Any]:
    obj = canonical.require_exact_fields(value, TOOL_ROW_EXACT_FIELDS, label)
    canonical.require_const(obj["tool_id"], AUTHORITATIVE_TOOL_ID, f"{label}.tool_id")
    for name in TOOL_ROW_EXACT_FIELDS:
        if name.endswith("_sha256"):
            canonical.require_bare_digest(obj[name], f"{label}.{name}")
    return obj


def validate_normalized_result(
    raw: bytes,
    *,
    accepted_qualification_lock_bytes: bytes,
) -> dict[str, Any]:
    """Validate a normalized static-assessment result against both accepted locks."""

    if len(raw) > RESULT_MAXIMUM_BYTES:
        raise CanonicalError(f"assessment result exceeds {RESULT_MAXIMUM_BYTES} stored octets")
    # The generated schema is the authority for every nested finding member,
    # location, digest, enum and bound.  Recomputing counts from ``severity``
    # alone would otherwise admit arbitrary finding objects whose only
    # recognized member happened to be a valid severity.
    from . import evidence

    value = evidence.validate_generated_evidence(
        "MOBILE_STATIC_ASSESSMENT_RESULT", raw
    )
    obj = canonical.require_exact_fields(value, RESULT_EXACT_FIELDS, "assessment result")
    canonical.require_const(obj["schema_version"], 1, "assessment result.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "assessment result.profile_id")
    canonical.require_const(
        obj["execution_overlay"], EXECUTION_OVERLAY, "assessment result.execution_overlay"
    )
    canonical.require_run_id(obj["run_id"], "assessment result.run_id")
    canonical.require_rfc3339_utc(obj["assessed_at"], "assessment result.assessed_at")
    for name in (
        "artifact_sha256",
        "assessment_request_sha256",
        "qualification_lock_sha256",
        "toolchains_lock_sha256",
        "trusted_time_proof_jws_sha256",
        "redaction_evidence_sha256",
    ):
        canonical.require_bare_digest(obj[name], f"assessment result.{name}")

    platform = obj["platform"]
    allowed = PLATFORM_ARTIFACT_ALLOWLIST.get(platform)
    if allowed is None:
        raise CanonicalError(f"assessment result.platform: {platform!r} is not an assessed platform")
    if obj["artifact_id"] not in allowed:
        raise CanonicalError(
            f"assessment result.artifact_id: {obj['artifact_id']!r} is not assessed for {platform}"
        )

    qualification_lock = canonical.load_canonical(
        accepted_qualification_lock_bytes, "accepted qualification lock"
    )
    qualification = canonical.require_object(
        qualification_lock, "accepted qualification lock"
    )
    toolchains_raw = (REPOSITORY_ROOT / TOOLCHAINS_LOCK_PATH).read_bytes()
    toolchains = canonical.require_object(
        canonical.load_canonical(toolchains_raw, "accepted toolchains lock"),
        "accepted toolchains lock",
    )
    _validate_lock_bindings(
        obj,
        qualification=qualification,
        qualification_raw=accepted_qualification_lock_bytes,
        toolchains=toolchains,
        toolchains_raw=toolchains_raw,
    )
    require_byte_identical_tool_row(
        obj["static_assessment_tool"],
        accepted_qualification_lock=qualification,
        accepted_toolchains_lock=toolchains,
    )
    _require_pass_outcome(obj["outcome"])

    _validate_counts(obj)
    if obj["allowlist_matches"] != []:
        raise CanonicalError("assessment result.allowlist_matches: must be the exact empty array")
    return obj


def _require_pass_outcome(outcome: Any) -> None:
    """Keep a non-PASS result out of signed and native publication inputs."""

    if outcome != REQUIRED_OUTCOME:
        raise CanonicalError(
            f"assessment result.outcome: expected {REQUIRED_OUTCOME}, got {outcome!r}; "
            "a non-PASS result rejects before DSSE qualification or native evidence publication"
        )


def _validate_lock_bindings(
    result: dict[str, Any],
    *,
    qualification: dict[str, Any],
    qualification_raw: bytes,
    toolchains: dict[str, Any],
    toolchains_raw: bytes,
) -> None:
    platform = result["platform"]
    owner = {"ANDROID": "BGOW-001.48", "IOS": "BGOW-001.49"}[platform]
    for name, expected in (
        ("schema_version", 1),
        ("profile_id", PROFILE_ID),
        ("execution_overlay", EXECUTION_OVERLAY),
        ("owner_task", owner),
        ("status", "ACCEPTED_QUALIFICATION_INPUT"),
        ("run_id", result["run_id"]),
    ):
        canonical.require_const(
            qualification.get(name), expected, f"accepted qualification lock.{name}"
        )
    for name, expected in (
        ("schema_version", 1),
        ("profile_id", PROFILE_ID),
        ("execution_overlay", EXECUTION_OVERLAY),
        ("owner_task", "BGOW-001.02"),
        ("status", "ACCEPTED_FOUNDATION_INPUT"),
    ):
        canonical.require_const(toolchains.get(name), expected, f"accepted toolchains lock.{name}")

    toolchains_digest = canonical.sha256_hex(toolchains_raw)
    canonical.require_const(
        result["toolchains_lock_sha256"],
        toolchains_digest,
        "assessment result.toolchains_lock_sha256",
    )
    canonical.require_const(
        qualification.get("toolchains_lock_sha256"),
        toolchains_digest,
        "accepted qualification lock.toolchains_lock_sha256",
    )
    canonical.require_const(
        result["qualification_lock_sha256"],
        canonical.sha256_hex(qualification_raw),
        "assessment result.qualification_lock_sha256",
    )


def require_byte_identical_tool_row(
    row: Any,
    *,
    accepted_qualification_lock: dict[str, Any],
    accepted_toolchains_lock: dict[str, Any],
) -> bytes:
    """Require the tool row to be byte-identical in BOTH accepted locks."""

    validate_tool_row(row, "static_assessment_tool")
    result_bytes = canonical.canonicalize(row)

    if QUALIFICATION_LOCK_FIELD not in accepted_qualification_lock:
        raise CanonicalError(
            f"the accepted qualification lock carries no {QUALIFICATION_LOCK_FIELD} row"
        )
    qualification_bytes = canonical.canonicalize(
        accepted_qualification_lock[QUALIFICATION_LOCK_FIELD]
    )
    pointer_key = TOOLCHAINS_ROW_POINTER.lstrip("/")
    if pointer_key not in accepted_toolchains_lock:
        raise CanonicalError(
            f"the accepted toolchains lock carries no {TOOLCHAINS_ROW_POINTER} row"
        )
    toolchains_bytes = canonical.canonicalize(accepted_toolchains_lock[pointer_key])

    if result_bytes != qualification_bytes:
        raise CanonicalError(
            "static_assessment_tool is not byte-identical to the accepted platform qualification lock row"
        )
    if result_bytes != toolchains_bytes:
        raise CanonicalError(
            "static_assessment_tool is not byte-identical to the accepted toolchains lock row"
        )
    return result_bytes


def _validate_counts(obj: dict[str, Any]) -> None:
    counts = canonical.require_exact_fields(obj["counts"], COUNT_FIELDS, "assessment result.counts")
    findings = obj["findings"]
    if not isinstance(findings, list):
        raise CanonicalError("assessment result.findings: expected an array")
    for name, value in counts.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise CanonicalError(f"assessment result.counts.{name}: expected a non-negative integer")
    severities = [row.get("severity") for row in findings if isinstance(row, dict)]
    for name in COUNT_FIELDS:
        if name == "ALLOWLISTED":
            continue
        if counts[name] != severities.count(name):
            raise CanonicalError(f"assessment result.counts.{name} does not recompute from findings")
    if counts["ALLOWLISTED"] != 0:
        raise CanonicalError("assessment result.counts.ALLOWLISTED must be zero")
    total = sum(counts[name] for name in COUNT_FIELDS if name != "ALLOWLISTED")
    if total != len(findings):
        raise CanonicalError("assessment result.counts do not sum to the finding count")
    for name in ZERO_TOLERANCE_SEVERITIES:
        if counts[name] != 0:
            raise CanonicalError(f"assessment result.counts.{name} must be zero for a PASS")
