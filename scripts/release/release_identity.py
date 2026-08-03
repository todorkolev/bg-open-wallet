"""Release manifest identity, successor policy, DSSE provenance and transparency.

Three things live here because they are one rule seen from three sides.

* The **six-field artifact identity tuple** decides what a successor manifest
  is allowed to be. The profile spells the rule as XOR: a policy-only
  successor keeps all six byte-identical, an artifact-changing successor
  changes the artifact-set digest and strictly raises both version and build
  while binding exact source, index and cut record. Every partial change is a
  rejection, which is why ``classify_successor`` returns a kind or raises and
  never returns a "mostly fine" verdict.
* The **two ordered resolved dependencies** in SLSA provenance are the same
  identity seen from the build side: source commit first, then the one whole
  implementation-lock index. Each descriptor carries exactly ``uri`` and
  ``digest`` -- ``name``, ``content``, ``downloadLocation``, ``mediaType`` and
  ``annotations`` are prohibited, so no implementation-defined "relevant rows"
  subset can be expressed.
* The **transparency bundle** binds a sequence to its checkpoint and witness
  quorum. Only the structure, ordering, cardinality and authenticated time
  order are checked here. Signature verification needs the run's keys and the
  external log, which do not exist at this gate;
  ``NOT-EXECUTABLE-AT-THIS-GATE.md`` records that with its producing task.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from . import canonical, crypto
from .artifact_set import (
    EXECUTION_OVERLAY,
    PROFILE_ID,
    RELEASE_PROFILE_ID,
    require_ascending_unique_versions,
    require_build_id,
    require_release_version,
)
from .canonical import CanonicalError

MANIFEST_TYP = "application/vnd.bg-open-wallet.release-manifest.v1+jws"
MANIFEST_KEY_ID = "release-manifest-signer"
MANIFEST_MAXIMUM_BYTES = 262144
MANIFEST_VALIDITY_SECONDS = 86400
GENESIS_PREVIOUS_DIGEST = "0" * 64
QUORUM_DEADLINE_SECONDS = 15 * 60

# There is deliberately no heartbeat-interval constant here. The 720-minute
# release republication rule lives in ACC-007, which this task does not carry,
# and its enforceable half -- "becomes current only after a new Rekor
# checkpoint binding and new two-of-three witness bindings" -- is a publication
# ordering over a live log, witness quorum and head CAS that no validator in
# this package can observe. A constant naming the interval without enforcing it
# would imply coverage this gate does not have.

MANIFEST_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "release_profile_id",
    "execution_overlay",
    "active_local_profile_manifest_digest",
    "trust_bootstrap_digest",
    "initial_trust_projection_digest",
    "release_verification_trust_capsule_digest",
    "implementation_lock_index_digest",
    "candidate_cut_record_digest",
    "device_signing_lane",
    "build_id",
    "version",
    "sequence",
    "issued_at",
    "expires_at",
    "previous_digest",
    "source_commit",
    "artifact_set_digest",
    "minimum_supported_version",
    "blocked_versions",
    "compatible_rollback_versions",
)

ARTIFACT_IDENTITY_FIELDS = (
    "version",
    "build_id",
    "source_commit",
    "artifact_set_digest",
    "implementation_lock_index_digest",
    "candidate_cut_record_digest",
)

DEVICE_SIGNING_LANES = ("PHYSICAL_DEVICE", "SYNTHETIC_ADAPTER")

MANIFEST_DIGEST_FIELDS = (
    "active_local_profile_manifest_digest",
    "trust_bootstrap_digest",
    "initial_trust_projection_digest",
    "release_verification_trust_capsule_digest",
    "implementation_lock_index_digest",
    "candidate_cut_record_digest",
    "artifact_set_digest",
)

POLICY_ONLY = "POLICY_ONLY"
ARTIFACT_CHANGING = "ARTIFACT_CHANGING"

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
BUILDER_ID = "https://build.bg-open-wallet.test/synthetic/v1"
BUILD_TYPE = "https://build.bg-open-wallet.test/build-types/synthetic-release/v1"
PROVENANCE_SIGNER_KEY_ID = "release-provenance-signer"
SOURCE_COMMIT_URI_TEMPLATE = "git+https://github.com/todorkolev/bg-open-wallet.git@{source_commit}"
LOCK_INDEX_URI_TEMPLATE = "https://updates.bg-open-wallet.test/objects/sha256/{digest}"
EXTERNAL_PARAMETERS_EXACT_FIELDS = (
    "artifact_id",
    "profile_id",
    "release_profile_id",
    "execution_overlay",
)
RESOLVED_DEPENDENCY_EXACT_FIELDS = ("uri", "digest")
RESOLVED_DEPENDENCY_CARDINALITY = 2
RESOLVED_DEPENDENCY_ORDER = ("SOURCE_COMMIT", "IMPLEMENTATION_LOCK_INDEX")
PROHIBITED_DESCRIPTOR_FIELDS = (
    "annotations",
    "content",
    "downloadLocation",
    "mediaType",
    "name",
)
RUN_DETAILS_METADATA_FIELDS = ("invocationId", "startedOn", "finishedOn")

TRANSPARENCY_BUNDLE_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "release_manifest_digest",
    "release_verification_trust_capsule_digest",
    "checkpoint_binding_jws",
    "checkpoint_note_base64url",
    "inclusion_proof_jcs_base64url",
    "witnesses",
)
TRANSPARENCY_BUNDLE_MAXIMUM_BYTES = 4194304
WITNESS_ROW_EXACT_FIELDS = (
    "witness_domain",
    "witness_binding_jws",
    "external_cosignature_base64url",
)
WITNESS_DOMAIN_ALLOWLIST = ("audit", "independent-review", "release-operator")
WITNESS_ROW_MINIMUM = 2
WITNESS_ROW_MAXIMUM = 3
CHECKPOINT_TYP = (
    "application/vnd.bg-open-wallet.release-transparency-checkpoint-binding.v1+jws"
)
CHECKPOINT_KEY_ID = "transparency-log-signer"
WITNESS_TYP = "application/vnd.bg-open-wallet.release-witness-binding.v1+jws"
CHECKPOINT_PAYLOAD_FIELDS = (
    "profile_id",
    "run_id",
    "release_manifest_digest",
    "log_origin",
    "tree_size",
    "root_hash",
    "checkpoint_note_digest",
    "inclusion_proof_digest",
    "integrated_at",
)
WITNESS_PAYLOAD_FIELDS = (
    "profile_id",
    "run_id",
    "witness_domain",
    "checkpoint_binding_digest",
    "checkpoint_note_digest",
    "external_cosignature_digest",
    "witnessed_at",
)
INCLUSION_PROOF_FIELDS = ("hashes", "logIndex", "rootHash", "treeSize")
EXTERNAL_P256_KEY_FIELDS = (
    "logical_key_id",
    "key_name",
    "key_id",
    "public_key_spki_der",
    "valid_from",
    "valid_until",
)
EXTERNAL_ED25519_KEY_FIELDS = (
    "logical_key_id",
    "key_name",
    "key_id",
    "public_key",
    "valid_from",
    "valid_until",
)


def _validate_manifest_jws_structure(
    raw: bytes,
) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Parse the exact compact-JWS shape without admitting its signature."""

    if len(raw) > MANIFEST_MAXIMUM_BYTES:
        raise CanonicalError(
            f"release manifest response of {len(raw)} octets exceeds its "
            f"{MANIFEST_MAXIMUM_BYTES}-octet bound"
        )
    return canonical.validate_compact_jws(
        raw,
        label="release manifest",
        expected_typ=MANIFEST_TYP,
        expected_logical_key_id=MANIFEST_KEY_ID,
        maximum_bytes=MANIFEST_MAXIMUM_BYTES,
    )


def validate_manifest_jws(
    raw: bytes, *, public_key_spki_der: bytes
) -> dict[str, Any]:
    """Validate one signed manifest without claiming history admission."""

    _header, payload, signature = _validate_manifest_jws_structure(raw)
    first, second, _third = raw.decode("ascii").split(".")
    crypto.verify_p256_p1363(
        f"{first}.{second}".encode("ascii"),
        signature,
        public_key_spki_der,
        label="release manifest.signature",
    )
    return validate_manifest_payload(payload)


def admit_manifest_jws(
    raw: bytes,
    *,
    accepted_history: list[bytes],
    public_key_spki_der: bytes,
) -> dict[str, Any]:
    """Admit a signed manifest against the complete accepted history.

    Policy versions resolve against the accepted chain under the exact profile
    invariants.  The sole unresolved value permitted is a canonical future
    minimum on a policy-only successor, which is the fail-closed kill policy.
    """

    history = _validate_accepted_history(
        accepted_history, public_key_spki_der=public_key_spki_der
    )
    candidate = validate_manifest_jws(raw, public_key_spki_der=public_key_spki_der)
    successor_kind: str | None = None
    if candidate["sequence"] == 0:
        if accepted_history:
            raise CanonicalError("manifest admission: genesis requires empty accepted history")
    else:
        if not accepted_history:
            raise CanonicalError("manifest admission: successor requires accepted history")
        prior_raw, prior = accepted_history[-1], history[-1]
        canonical.require_const(
            candidate["previous_digest"],
            canonical.sha256_hex(prior_raw),
            "manifest admission previous_digest from accepted history head",
        )
        successor_kind = _classify_successor_payload(prior, candidate)
    if candidate["sequence"] != len(accepted_history):
        raise CanonicalError(
            "manifest admission: candidate sequence does not immediately follow accepted history"
        )
    _require_policy_version_invariants(
        candidate,
        [*history, candidate],
        successor_kind=successor_kind,
    )
    return candidate


def _validate_accepted_history(
    history: list[bytes], *, public_key_spki_der: bytes
) -> list[dict[str, Any]]:
    if not isinstance(history, list):
        raise CanonicalError("manifest admission: accepted history must be an array")
    payloads: list[dict[str, Any]] = []
    for index, raw in enumerate(history):
        payload = validate_manifest_jws(raw, public_key_spki_der=public_key_spki_der)
        if payload["sequence"] != index:
            raise CanonicalError(
                "manifest admission: accepted history has a gap, duplicate or reordering"
            )
        successor_kind: str | None = None
        if index:
            canonical.require_const(
                payload["previous_digest"],
                canonical.sha256_hex(history[index - 1]),
                "manifest admission accepted-history previous_digest",
            )
            successor_kind = _classify_successor_payload(payloads[-1], payload)
        _require_policy_version_invariants(
            payload,
            [*payloads, payload],
            successor_kind=successor_kind,
        )
        payloads.append(payload)
    return payloads


def _require_policy_version_invariants(
    payload: dict[str, Any],
    history: list[dict[str, Any]],
    *,
    successor_kind: str | None,
) -> None:
    """Enforce the profile's exact minimum, block and rollback relations.

    Accepted history is already semantically admitted, successor
    classification rejects a run change, and each accepted artifact-set digest
    binds its platform signer identities.  Consequently resolving a version
    from this chain selects the same run-derived application identity and its
    already bound signer rather than trusting a caller-supplied identity table.
    """

    head = require_release_version(payload["version"], "manifest.version")
    minimum = require_release_version(
        payload["minimum_supported_version"],
        "manifest.minimum_supported_version",
    )
    blocked = require_ascending_unique_versions(
        payload["blocked_versions"], "manifest.blocked_versions"
    )
    compatible = require_ascending_unique_versions(
        payload["compatible_rollback_versions"],
        "manifest.compatible_rollback_versions",
    )
    resolved = {
        require_release_version(row["version"], "accepted history version")
        for row in history
    }
    historical = {
        require_release_version(row["version"], "accepted historical version")
        for row in history[:-1]
    }
    identities_by_version: dict[tuple[int, int, int], set[tuple[Any, ...]]] = {}
    for row in history:
        version = require_release_version(row["version"], "accepted history version")
        identities_by_version.setdefault(version, set()).add(artifact_identity(row))
    ambiguous = sorted(
        version
        for version, identities in identities_by_version.items()
        if len(identities) != 1
    )
    if ambiguous:
        raise CanonicalError(
            "manifest admission: a version resolves to more than one accepted "
            f"artifact identity: {ambiguous}"
        )

    future_minimum_kill = minimum > head
    if future_minimum_kill:
        if successor_kind != POLICY_ONLY:
            raise CanonicalError(
                "manifest admission: a future minimum_supported_version is "
                "allowed only on a policy-only kill successor"
            )
    elif minimum not in resolved:
        raise CanonicalError(
            "manifest admission: minimum_supported_version references versions "
            f"absent from accepted history: {[payload['minimum_supported_version']]}"
        )

    unresolved_blocked = sorted(set(blocked) - resolved)
    if unresolved_blocked:
        raise CanonicalError(
            "manifest admission: blocked_versions references versions absent "
            f"from accepted history: {[payload['blocked_versions'][blocked.index(v)] for v in unresolved_blocked]}"
        )
    if any(version > head for version in blocked):
        raise CanonicalError(
            "manifest admission: blocked_versions entries must not exceed the head"
        )
    unresolved_compatible = sorted(set(compatible) - historical)
    if unresolved_compatible:
        rendered = [
            payload["compatible_rollback_versions"][compatible.index(version)]
            for version in unresolved_compatible
        ]
        raise CanonicalError(
            "manifest admission: compatible_rollback_versions references versions "
            f"absent from accepted historical versions: {rendered}"
        )


def validate_manifest_payload(payload: Any) -> dict[str, Any]:
    """Validate one release-manifest JWS payload object."""

    obj = canonical.require_exact_fields(payload, MANIFEST_EXACT_FIELDS, "manifest")
    canonical.require_const(obj["schema_version"], 1, "manifest.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "manifest.profile_id")
    canonical.require_const(obj["release_profile_id"], RELEASE_PROFILE_ID, "manifest.release_profile_id")
    canonical.require_const(obj["execution_overlay"], EXECUTION_OVERLAY, "manifest.execution_overlay")
    canonical.require_run_id(obj["run_id"], "manifest.run_id")
    canonical.require_source_commit(obj["source_commit"], "manifest.source_commit")
    for field in MANIFEST_DIGEST_FIELDS:
        canonical.require_bare_digest(obj[field], f"manifest.{field}")

    lane = obj["device_signing_lane"]
    if lane not in DEVICE_SIGNING_LANES:
        raise CanonicalError(f"manifest.device_signing_lane: {lane!r} is not an allowed lane")

    sequence = obj["sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise CanonicalError("manifest.sequence: expected a non-negative integer")

    previous = obj["previous_digest"]
    canonical.require_bare_digest(previous, "manifest.previous_digest")
    if sequence == 0 and previous != GENESIS_PREVIOUS_DIGEST:
        raise CanonicalError("manifest.previous_digest: genesis must carry 64 zeroes")
    if sequence != 0 and previous == GENESIS_PREVIOUS_DIGEST:
        raise CanonicalError("manifest.previous_digest: only genesis may carry 64 zeroes")

    issued_at = canonical.require_rfc3339_utc(obj["issued_at"], "manifest.issued_at")
    expires_at = canonical.require_rfc3339_utc(obj["expires_at"], "manifest.expires_at")
    if canonical.instant(expires_at) - canonical.instant(issued_at) != MANIFEST_VALIDITY_SECONDS:
        raise CanonicalError("manifest.expires_at must be exactly issued_at plus 24 hours")

    head_version = require_release_version(obj["version"], "manifest.version")
    require_build_id(obj["build_id"], "manifest.build_id")
    minimum = require_release_version(obj["minimum_supported_version"], "manifest.minimum_supported_version")
    blocked = require_ascending_unique_versions(obj["blocked_versions"], "manifest.blocked_versions")
    compatible = require_ascending_unique_versions(
        obj["compatible_rollback_versions"], "manifest.compatible_rollback_versions"
    )

    if set(blocked) & set(compatible):
        raise CanonicalError("manifest: blocked and compatible rollback lists must be disjoint")
    if head_version in compatible:
        raise CanonicalError("manifest: the head artifact version may never be a rollback target")
    for version in compatible:
        if version >= head_version:
            raise CanonicalError("manifest.compatible_rollback_versions: entries must be below the head")
        if version < minimum:
            raise CanonicalError("manifest.compatible_rollback_versions: entries must be at or above the minimum")
    if sequence == 0:
        if minimum != head_version or blocked or compatible:
            raise CanonicalError(
                "manifest: sequence zero requires minimum equal to current and both lists empty"
            )
    return obj


def artifact_identity(payload: dict[str, Any]) -> tuple[Any, ...]:
    """Return the exact six-field artifact identity tuple."""

    return tuple(payload[field] for field in ARTIFACT_IDENTITY_FIELDS)


def is_admissible(payload: dict[str, Any]) -> bool:
    """Return whether the head artifact version may be installed or run.

    Policy-head acceptance is deliberately independent of this: a valid
    policy-only successor may block its own artifact, which is the kill switch.
    """

    version = require_release_version(payload["version"], "manifest.version")
    minimum = require_release_version(payload["minimum_supported_version"], "manifest.minimum_supported_version")
    blocked = require_ascending_unique_versions(payload["blocked_versions"], "manifest.blocked_versions")
    return version >= minimum and version not in blocked


def classify_successor(
    prior_manifest_jws: bytes,
    candidate_manifest_jws: bytes,
    *,
    accepted_history: list[bytes],
    public_key_spki_der: bytes,
) -> str:
    """Return ``POLICY_ONLY`` or ``ARTIFACT_CHANGING``, or raise.

    XOR is the whole rule: either all six identity fields are byte-identical or
    the artifact-set digest changes together with strictly increasing version
    and build. There is no third outcome, so a source-only, index-only or
    cut-record-only edit cannot be represented as an accepted successor. The
    candidate's previous digest is computed from the exact admitted preceding
    compact JWS; a caller cannot supply a digest string in its place.
    """

    if not accepted_history or accepted_history[-1] != prior_manifest_jws:
        raise CanonicalError(
            "successor: prior manifest must be the exact accepted-history head"
        )
    prior = validate_manifest_jws(prior_manifest_jws, public_key_spki_der=public_key_spki_der)
    candidate = admit_manifest_jws(
        candidate_manifest_jws,
        accepted_history=accepted_history,
        public_key_spki_der=public_key_spki_der,
    )
    return _classify_successor_payload(prior, candidate)


def _classify_successor_payload(
    prior: dict[str, Any], candidate: dict[str, Any]
) -> str:
    """Classify two already admitted, digest-linked manifest payloads."""

    if candidate["run_id"] != prior["run_id"]:
        raise CanonicalError("successor: cross-run manifest chaining is prohibited")
    if candidate["sequence"] != prior["sequence"] + 1:
        raise CanonicalError("successor: sequence must increase by exactly one")
    if canonical.instant(candidate["issued_at"]) < canonical.instant(prior["issued_at"]):
        raise CanonicalError("successor: issued_at must not move backward")

    prior_identity = artifact_identity(prior)
    candidate_identity = artifact_identity(candidate)
    if prior_identity == candidate_identity:
        return POLICY_ONLY

    if candidate["artifact_set_digest"] == prior["artifact_set_digest"]:
        raise CanonicalError(
            "successor: a partial identity change without a new artifact set is rejected"
        )
    prior_version = require_release_version(prior["version"], "prior.version")
    candidate_version = require_release_version(candidate["version"], "candidate.version")
    prior_build = require_build_id(prior["build_id"], "prior.build_id")
    candidate_build = require_build_id(candidate["build_id"], "candidate.build_id")
    if not (candidate_version > prior_version and candidate_build > prior_build):
        raise CanonicalError(
            "successor: an artifact change requires both version and build to strictly increase"
        )
    if not is_admissible(candidate):
        raise CanonicalError("successor: a new artifact head must itself be admissible")
    return ARTIFACT_CHANGING


def resolve_rollback(
    history: list[bytes], version: str, *, public_key_spki_der: bytes
) -> dict[str, Any]:
    """Return the earliest accepted origin manifest for a rollback version.

    The origin is sequence zero or an artifact-changing successor with the
    exact complete identity tuple. A later policy-only heartbeat repeating the
    same tuple is chain evidence only and can never be selected, which is what
    keeps a rollback bound to its original transparency bundle.
    """

    if not history:
        raise CanonicalError("rollback: accepted history is empty")
    payloads = _validate_accepted_history(
        history, public_key_spki_der=public_key_spki_der
    )
    admitted = list(zip(history, payloads))
    ordered = sorted(admitted, key=lambda item: item[1]["sequence"])
    if [payload["sequence"] for _raw, payload in ordered] != list(
        range(len(ordered))
    ):
        raise CanonicalError("rollback: accepted history has a gap or duplicate sequence")

    origins: list[dict[str, Any]] = []
    for index, (raw, payload) in enumerate(ordered):
        if index == 0:
            origins.append(payload)
            continue
        prior_raw, prior_payload = ordered[index - 1]
        canonical.require_const(
            payload["previous_digest"],
            canonical.sha256_hex(prior_raw),
            "rollback history previous_digest from exact preceding manifest JWS bytes",
        )
        if (
            _classify_successor_payload(prior_payload, payload)
            == ARTIFACT_CHANGING
        ):
            origins.append(payload)

    head = ordered[-1][1]
    target = require_release_version(version, "rollback.version")
    allowed = require_ascending_unique_versions(
        head["compatible_rollback_versions"], "head.compatible_rollback_versions"
    )
    if target not in allowed:
        raise CanonicalError("rollback: the version is not listed as compatible by the current head")
    matches = [
        payload
        for payload in origins
        if require_release_version(payload["version"], "origin.version") == target
    ]
    if len(matches) != 1:
        raise CanonicalError(
            f"rollback: version must resolve to exactly one accepted origin, got {len(matches)}"
        )
    return matches[0]


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Return the DSSE v1 pre-authentication encoding."""

    if not isinstance(payload, (bytes, bytearray)):
        raise CanonicalError("dsse: payload must be exact octets")
    type_octets = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (
        len(type_octets),
        type_octets,
        len(payload),
        bytes(payload),
    )


def validate_provenance_statement(
    statement: Any,
    *,
    artifact_id: str,
    artifact_digest: str,
    source_commit: str,
    implementation_lock_index_digest: str,
) -> dict[str, Any]:
    """Validate one in-toto Statement v1 / SLSA Provenance v1 payload."""

    obj = canonical.require_object(statement, "provenance")
    expected = {"_type", "subject", "predicateType", "predicate"}
    if set(obj) != expected:
        raise CanonicalError(f"provenance: exact statement members must be {sorted(expected)}")
    canonical.require_const(obj["_type"], IN_TOTO_STATEMENT_TYPE, "provenance._type")
    canonical.require_const(obj["predicateType"], SLSA_PREDICATE_TYPE, "provenance.predicateType")

    subject = obj["subject"]
    if not isinstance(subject, list) or len(subject) != 1:
        raise CanonicalError("provenance.subject: expected exactly one subject")
    row = canonical.require_exact_fields(subject[0], ("name", "digest"), "provenance.subject[0]")
    canonical.require_const(row["name"], artifact_id, "provenance.subject[0].name")
    digest = canonical.require_exact_fields(
        row["digest"], ("sha256",), "provenance.subject[0].digest"
    )
    _require_provenance_subject_digest(digest["sha256"], artifact_digest)

    predicate = canonical.require_exact_fields(
        obj["predicate"], ("buildDefinition", "runDetails"), "provenance.predicate"
    )
    definition = canonical.require_object(
        predicate["buildDefinition"], "provenance.predicate.buildDefinition"
    )
    allowed = {"buildType", "externalParameters", "internalParameters", "resolvedDependencies"}
    if not set(definition).issubset(allowed) or not {
        "buildType",
        "externalParameters",
        "resolvedDependencies",
    }.issubset(definition):
        raise CanonicalError("provenance.predicate.buildDefinition: unexpected or missing member")
    canonical.require_const(
        definition["buildType"], BUILD_TYPE, "provenance.predicate.buildDefinition.buildType"
    )
    external = canonical.require_exact_fields(
        definition["externalParameters"],
        EXTERNAL_PARAMETERS_EXACT_FIELDS,
        "provenance.predicate.buildDefinition.externalParameters",
    )
    canonical.require_const(external["artifact_id"], artifact_id, "externalParameters.artifact_id")
    canonical.require_const(external["profile_id"], PROFILE_ID, "externalParameters.profile_id")
    canonical.require_const(
        external["release_profile_id"], RELEASE_PROFILE_ID, "externalParameters.release_profile_id"
    )
    canonical.require_const(
        external["execution_overlay"], EXECUTION_OVERLAY, "externalParameters.execution_overlay"
    )
    if "internalParameters" in definition and definition["internalParameters"] != {}:
        raise CanonicalError(
            "provenance.predicate.buildDefinition.internalParameters: no undeclared build input is allowed"
        )
    _validate_resolved_dependencies(
        definition["resolvedDependencies"],
        source_commit=source_commit,
        implementation_lock_index_digest=implementation_lock_index_digest,
    )

    run_details = canonical.require_exact_fields(
        predicate["runDetails"], ("builder", "metadata"), "provenance.predicate.runDetails"
    )
    builder = canonical.require_exact_fields(
        run_details["builder"], ("id",), "provenance.predicate.runDetails.builder"
    )
    canonical.require_const(builder["id"], BUILDER_ID, "provenance.predicate.runDetails.builder.id")
    metadata = canonical.require_exact_fields(
        run_details["metadata"], RUN_DETAILS_METADATA_FIELDS, "provenance.predicate.runDetails.metadata"
    )
    started = canonical.require_rfc3339_utc(metadata["startedOn"], "runDetails.metadata.startedOn")
    finished = canonical.require_rfc3339_utc(metadata["finishedOn"], "runDetails.metadata.finishedOn")
    if canonical.instant(finished) < canonical.instant(started):
        raise CanonicalError("runDetails.metadata.finishedOn must not precede startedOn")
    if not isinstance(metadata["invocationId"], str) or not metadata["invocationId"]:
        raise CanonicalError("runDetails.metadata.invocationId: expected a non-empty string")
    return obj


def _require_provenance_subject_digest(value: Any, expected: str) -> None:
    canonical.require_const(
        value, expected, "provenance.subject[0].digest.sha256"
    )


def _validate_resolved_dependencies(
    value: Any, *, source_commit: str, implementation_lock_index_digest: str
) -> None:
    if not isinstance(value, list) or len(value) != RESOLVED_DEPENDENCY_CARDINALITY:
        raise CanonicalError(
            f"provenance.resolvedDependencies: expected exactly {RESOLVED_DEPENDENCY_CARDINALITY} ordered descriptors"
        )
    canonical.require_source_commit(source_commit, "resolvedDependencies.source_commit")
    canonical.require_bare_digest(
        implementation_lock_index_digest, "resolvedDependencies.implementation_lock_index_digest"
    )
    expected = (
        (
            SOURCE_COMMIT_URI_TEMPLATE.format(source_commit=source_commit),
            ("gitCommit",),
            source_commit,
        ),
        (
            LOCK_INDEX_URI_TEMPLATE.format(digest=implementation_lock_index_digest),
            ("sha256",),
            implementation_lock_index_digest,
        ),
    )
    for index, (uri, digest_fields, digest_value) in enumerate(expected):
        label = f"provenance.resolvedDependencies[{index}] ({RESOLVED_DEPENDENCY_ORDER[index]})"
        row = canonical.require_exact_fields(
            value[index], RESOLVED_DEPENDENCY_EXACT_FIELDS, label
        )
        for prohibited in PROHIBITED_DESCRIPTOR_FIELDS:
            if prohibited in row:
                raise CanonicalError(f"{label}: member {prohibited!r} is prohibited")
        canonical.require_const(row["uri"], uri, f"{label}.uri")
        digest = canonical.require_exact_fields(row["digest"], digest_fields, f"{label}.digest")
        canonical.require_const(
            digest[digest_fields[0]], digest_value, f"{label}.digest.{digest_fields[0]}"
        )


def validate_dsse_envelope(
    raw: bytes,
    *,
    expected_payload: bytes,
    public_key_spki_der: bytes,
    logical_key_id: str = PROVENANCE_SIGNER_KEY_ID,
) -> dict[str, Any]:
    """Cryptographically admit a DSSE envelope and its exact payload octets."""

    import base64

    value = canonical.parse_strict(raw, "dsse envelope")
    obj = canonical.require_exact_fields(
        value, ("payload", "payloadType", "signatures"), "dsse envelope"
    )
    canonical.require_const(obj["payloadType"], DSSE_PAYLOAD_TYPE, "dsse envelope.payloadType")
    encoded = obj["payload"]
    if not isinstance(encoded, str):
        raise CanonicalError("dsse envelope.payload: expected a base64 string")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as error:
        raise CanonicalError(f"dsse envelope.payload: invalid standard base64: {error}") from error
    if decoded != expected_payload:
        raise CanonicalError("dsse envelope.payload: decoded octets are not the expected payload")
    signatures = obj["signatures"]
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise CanonicalError("dsse envelope.signatures: expected exactly one signature row")
    row = canonical.require_exact_fields(signatures[0], ("keyid", "sig"), "dsse envelope.signatures[0]")
    if not isinstance(row["keyid"], str) or not row["keyid"].startswith(logical_key_id + "."):
        raise CanonicalError(
            f"dsse envelope.signatures[0].keyid: expected a {logical_key_id} key version"
        )
    canonical.decode_base64url_segment(
        row["keyid"][len(logical_key_id) + 1 :],
        "dsse envelope.signatures[0].keyid version",
    )
    if not isinstance(row["sig"], str):
        raise CanonicalError("dsse envelope.signatures[0].sig: expected standard base64")
    try:
        signature = base64.b64decode(row["sig"], validate=True)
    except (ValueError, TypeError) as error:
        raise CanonicalError(
            f"dsse envelope.signatures[0].sig: invalid standard base64: {error}"
        ) from error
    if base64.b64encode(signature).decode("ascii") != row["sig"] or len(signature) != 64:
        raise CanonicalError(
            "dsse envelope.signatures[0].sig: expected canonical base64 of a "
            "64-octet ES256 P1363 signature"
        )
    crypto.verify_p256_p1363(
        dsse_pae(DSSE_PAYLOAD_TYPE, expected_payload),
        signature,
        public_key_spki_der,
        label="dsse envelope.signatures[0].sig",
    )
    return obj


def _validate_transparency_bundle_structure(
    raw: bytes, *, manifest_jws: bytes
) -> dict[str, Any]:
    """Validate one bundle against a fully admitted compact manifest JWS.

    The run and capsule bindings are derived from the validated manifest
    payload.  A caller cannot provide a mutually consistent digest and run for
    malformed or oversized manifest bytes.
    """

    if len(raw) > TRANSPARENCY_BUNDLE_MAXIMUM_BYTES:
        raise CanonicalError(
            f"transparency bundle exceeds {TRANSPARENCY_BUNDLE_MAXIMUM_BYTES} stored octets"
        )
    value = canonical.load_canonical(raw, "transparency bundle")
    obj = canonical.require_exact_fields(
        value, TRANSPARENCY_BUNDLE_EXACT_FIELDS, "transparency bundle"
    )
    _manifest_header, manifest_value, _manifest_signature = (
        _validate_manifest_jws_structure(manifest_jws)
    )
    manifest = validate_manifest_payload(manifest_value)
    canonical.require_const(obj["schema_version"], 1, "transparency bundle.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "transparency bundle.profile_id")
    canonical.require_const(obj["run_id"], manifest["run_id"], "transparency bundle.run_id")
    canonical.require_const(
        obj["release_manifest_digest"],
        canonical.sha256_hex(manifest_jws),
        "transparency bundle.release_manifest_digest",
    )
    canonical.require_const(
        obj["release_verification_trust_capsule_digest"],
        manifest["release_verification_trust_capsule_digest"],
        "transparency bundle.release_verification_trust_capsule_digest",
    )
    canonical.validate_compact_jws(
        obj["checkpoint_binding_jws"],
        label="transparency bundle.checkpoint_binding_jws",
        expected_typ=CHECKPOINT_TYP,
        expected_logical_key_id=CHECKPOINT_KEY_ID,
        maximum_bytes=MANIFEST_MAXIMUM_BYTES,
    )
    note = canonical.decode_base64url_segment(
        obj["checkpoint_note_base64url"],
        "transparency bundle.checkpoint_note_base64url",
    )
    if len(note) > 1048576:
        raise CanonicalError("transparency bundle checkpoint note exceeds 1048576 octets")
    try:
        note.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CanonicalError(f"transparency bundle checkpoint note is not UTF-8: {error}") from error
    proof = canonical.decode_base64url_segment(
        obj["inclusion_proof_jcs_base64url"],
        "transparency bundle.inclusion_proof_jcs_base64url",
    )
    if len(proof) > 1048576:
        raise CanonicalError("transparency bundle inclusion proof exceeds 1048576 octets")
    canonical.load_canonical(proof, "transparency bundle inclusion proof")
    witnesses = obj["witnesses"]
    if not isinstance(witnesses, list) or not WITNESS_ROW_MINIMUM <= len(witnesses) <= WITNESS_ROW_MAXIMUM:
        raise CanonicalError(
            f"transparency bundle.witnesses: expected {WITNESS_ROW_MINIMUM}..{WITNESS_ROW_MAXIMUM} rows"
        )
    domains = []
    for index, witness in enumerate(witnesses):
        label = f"transparency bundle.witnesses[{index}]"
        row = canonical.require_exact_fields(witness, WITNESS_ROW_EXACT_FIELDS, label)
        domain = row["witness_domain"]
        if domain not in WITNESS_DOMAIN_ALLOWLIST:
            raise CanonicalError(f"{label}.witness_domain: {domain!r} is not an allowed domain")
        canonical.validate_compact_jws(
            row["witness_binding_jws"],
            label=f"{label}.witness_binding_jws",
            expected_typ=WITNESS_TYP,
            expected_logical_key_id=f"witness-{domain}",
            maximum_bytes=MANIFEST_MAXIMUM_BYTES,
        )
        cosignature = canonical.decode_base64url_segment(
            row["external_cosignature_base64url"],
            f"{label}.external_cosignature_base64url",
        )
        if len(cosignature) > 65536:
            raise CanonicalError(f"{label}.external_cosignature exceeds 65536 octets")
        try:
            cosignature.decode("utf-8")
        except UnicodeDecodeError as error:
            raise CanonicalError(f"{label}.external_cosignature is not UTF-8: {error}") from error
        domains.append(domain)
    canonical.require_ascending_unique(domains, "transparency bundle.witnesses")
    return obj


def _external_key_interval(
    record: dict[str, Any],
    *,
    signed_at: str,
    run_start: str,
    run_expires: str,
    label: str,
) -> None:
    start = canonical.instant(canonical.require_rfc3339_utc(run_start, f"{label} run_start"))
    end = canonical.instant(
        canonical.require_rfc3339_utc(run_expires, f"{label} run_expires")
    )
    valid_from = canonical.instant(
        canonical.require_rfc3339_utc(record["valid_from"], f"{label}.valid_from")
    )
    valid_until = canonical.instant(
        canonical.require_rfc3339_utc(record["valid_until"], f"{label}.valid_until")
    )
    instant = canonical.instant(
        canonical.require_rfc3339_utc(signed_at, f"{label} signed_at")
    )
    if not start <= valid_from < valid_until <= end:
        raise CanonicalError(f"{label}: key interval is outside the run horizon")
    if not start <= instant < end or not valid_from <= instant < valid_until:
        raise CanonicalError(f"{label}: signature time is outside its key interval or run horizon")


def _decode_standard_base64(value: bytes, label: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise CanonicalError(f"{label}: invalid standard base64: {error}") from error
    if base64.b64encode(decoded) != value:
        raise CanonicalError(f"{label}: non-canonical standard base64")
    return decoded


def _checkpoint_note(
    note: bytes,
    *,
    run_id: str,
    checkpoint: dict[str, Any],
    external_key: dict[str, Any],
    run_start: str,
    run_expires: str,
) -> bytes:
    """Parse and verify the exact C2SP checkpoint note, returning its body."""

    if b"\r" in note or note.count(b"\n\n") != 1:
        raise CanonicalError("checkpoint note: expected one LF blank-line separator and no CR")
    text, signature_block = note.split(b"\n\n")
    body = text + b"\n"
    lines = text.split(b"\n")
    if len(lines) < 3:
        raise CanonicalError("checkpoint note: expected origin, tree size and root lines")
    origin = f"bg-open-wallet.test/release-transparency/{run_id}".encode("utf-8")
    canonical.require_const(lines[0], origin, "checkpoint note origin")
    canonical.require_const(
        external_key["key_name"],
        origin.decode("utf-8") + "/checkpoint",
        "checkpoint note external key name",
    )
    try:
        tree_text = lines[1].decode("ascii")
    except UnicodeDecodeError as error:
        raise CanonicalError("checkpoint note tree size is not ASCII") from error
    if tree_text != str(checkpoint["tree_size"]):
        raise CanonicalError("checkpoint note tree size does not equal the project binding")
    root = _decode_standard_base64(lines[2], "checkpoint note root")
    if root.hex() != checkpoint["root_hash"]:
        raise CanonicalError("checkpoint note root does not equal the project binding")
    if not signature_block.endswith(b"\n") or signature_block.count(b"\n") != 1:
        raise CanonicalError("checkpoint note: expected exactly one complete signature line")
    prefix = f"\u2014 {external_key['key_name']} ".encode("utf-8")
    if not signature_block.startswith(prefix):
        raise CanonicalError("checkpoint note: signature key name mismatch")
    encoded = signature_block[len(prefix) : -1]
    signed_note_signature = _decode_standard_base64(encoded, "checkpoint note signature")
    if len(signed_note_signature) < 5:
        raise CanonicalError("checkpoint note signature is truncated")
    canonical.require_const(
        signed_note_signature[:4], external_key["key_id"], "checkpoint note key identifier"
    )
    spki = external_key["public_key_spki_der"]
    if not isinstance(spki, bytes):
        raise CanonicalError("checkpoint note key public_key_spki_der: expected bytes")
    canonical.require_const(
        external_key["key_id"],
        hashlib.sha256(spki).digest()[:4],
        "checkpoint note derived key identifier",
    )
    _external_key_interval(
        external_key,
        signed_at=checkpoint["integrated_at"],
        run_start=run_start,
        run_expires=run_expires,
        label="checkpoint note key",
    )
    crypto.verify_p256_der(
        body,
        signed_note_signature[4:],
        spki,
        label="checkpoint note signature",
    )
    return body


def _inclusion_root(
    leaf: bytes, *, index: int, tree_size: int, hashes: list[bytes]
) -> bytes:
    if tree_size <= 0 or index < 0 or index >= tree_size:
        raise CanonicalError("inclusion proof: logIndex/treeSize is invalid")
    result = hashlib.sha256(b"\x00" + leaf).digest()
    node_index = index
    last_node = tree_size - 1
    cursor = 0
    while last_node:
        if cursor >= len(hashes):
            raise CanonicalError("inclusion proof: too few path hashes")
        sibling = hashes[cursor]
        cursor += 1
        if node_index & 1 or node_index == last_node:
            result = hashlib.sha256(b"\x01" + sibling + result).digest()
            while node_index and not (node_index & 1):
                node_index >>= 1
                last_node >>= 1
        else:
            result = hashlib.sha256(b"\x01" + result + sibling).digest()
        node_index >>= 1
        last_node >>= 1
    if cursor != len(hashes):
        raise CanonicalError("inclusion proof: excess path hashes")
    return result


def _verify_inclusion_proof(
    proof_raw: bytes, *, manifest_jws: bytes, checkpoint: dict[str, Any]
) -> None:
    proof = canonical.require_exact_fields(
        canonical.load_canonical(proof_raw, "inclusion proof"),
        INCLUSION_PROOF_FIELDS,
        "inclusion proof",
    )
    canonical.require_const(proof["treeSize"], checkpoint["tree_size"], "inclusion proof.treeSize")
    canonical.require_const(proof["rootHash"], checkpoint["root_hash"], "inclusion proof.rootHash")
    if not isinstance(proof["logIndex"], int) or isinstance(proof["logIndex"], bool):
        raise CanonicalError("inclusion proof.logIndex: expected integer")
    if not isinstance(proof["hashes"], list):
        raise CanonicalError("inclusion proof.hashes: expected array")
    path = []
    for index, encoded in enumerate(proof["hashes"]):
        if not isinstance(encoded, str):
            raise CanonicalError(f"inclusion proof.hashes[{index}]: expected base64 string")
        digest = _decode_standard_base64(encoded.encode("ascii"), f"inclusion proof.hashes[{index}]")
        if len(digest) != 32:
            raise CanonicalError(f"inclusion proof.hashes[{index}]: expected SHA-256 digest")
        path.append(digest)
    root = _inclusion_root(
        manifest_jws,
        index=proof["logIndex"],
        tree_size=proof["treeSize"],
        hashes=path,
    )
    canonical.require_const(root.hex(), checkpoint["root_hash"], "inclusion proof computed root")


def _external_witness(
    line: bytes,
    *,
    note_body: bytes,
    witness: dict[str, Any],
    external_key: dict[str, Any],
    run_start: str,
    run_expires: str,
) -> None:
    if b"\r" in line or not line.endswith(b"\n") or line.count(b"\n") != 1:
        raise CanonicalError("witness cosignature: expected exactly one LF-terminated line")
    prefix = f"\u2014 {external_key['key_name']} ".encode("utf-8")
    if not line.startswith(prefix):
        raise CanonicalError("witness cosignature: key name mismatch")
    decoded = _decode_standard_base64(line[len(prefix) : -1], "witness cosignature")
    if len(decoded) != 4 + 8 + 64:
        raise CanonicalError("witness cosignature: expected key id, timestamp and Ed25519 signature")
    key_id, timestamp_raw, signature = decoded[:4], decoded[4:12], decoded[12:]
    public_key = external_key["public_key"]
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise CanonicalError("witness cosignature key.public_key: expected 32 bytes")
    derived = hashlib.sha256(
        external_key["key_name"].encode("utf-8") + b"\n\x04" + public_key
    ).digest()[:4]
    _require_external_witness_key_id(external_key["key_id"], derived)
    canonical.require_const(key_id, derived, "witness cosignature key identifier")
    timestamp = int.from_bytes(timestamp_raw, "big")
    witnessed = canonical.instant(
        canonical.require_rfc3339_utc(witness["witnessed_at"], "witness witnessed_at")
    )
    canonical.require_const(timestamp, witnessed, "witness cosignature timestamp")
    _external_key_interval(
        external_key,
        signed_at=witness["witnessed_at"],
        run_start=run_start,
        run_expires=run_expires,
        label="witness cosignature key",
    )
    signed = f"cosignature/v1\ntime {timestamp}\n".encode("ascii") + note_body
    crypto.verify_ed25519(
        signed, signature, public_key, label="witness cosignature signature"
    )


def _require_external_witness_key_id(value: bytes, derived: bytes) -> None:
    canonical.require_const(value, derived, "witness derived key identifier")


def validate_transparency_bundle(
    raw: bytes,
    *,
    manifest_jws: bytes,
    project_key_versions_by_kid: dict[str, dict[str, Any]] | None = None,
    external_key_versions_by_logical_id: dict[str, dict[str, Any]] | None = None,
    run_start: str | None = None,
    run_expires: str | None = None,
    durable_at: str | None = None,
) -> dict[str, Any]:
    """Cryptographically verify the complete fixture transparency closure.

    Structural admission is available privately for malformed-envelope fixture
    tests.  This public completion path is fail closed when any independently
    supplied verification material is absent.
    """

    obj = _validate_transparency_bundle_structure(raw, manifest_jws=manifest_jws)
    if (
        project_key_versions_by_kid is None
        or external_key_versions_by_logical_id is None
        or run_start is None
        or run_expires is None
        or durable_at is None
    ):
        _reject_missing_transparency_verification_material()
        # The return is reachable only in the deletion-resistance proof that
        # neutralises the rejection above.  It makes the exact fail-closed
        # property observable without deleting this composite validator.
        return obj
    project_public_keys = [
        record.get("public_key_spki_der")
        for record in project_key_versions_by_kid.values()
    ]
    external_public_keys = [
        record.get("public_key_spki_der", record.get("public_key"))
        for record in external_key_versions_by_logical_id.values()
    ]
    all_public_keys = project_public_keys + external_public_keys
    if any(not isinstance(key, bytes) for key in all_public_keys):
        raise CanonicalError("transparency bundle: every supplied public key must be exact bytes")
    if len(all_public_keys) != len(set(all_public_keys)):
        raise CanonicalError(
            "transparency bundle: project and external signer key reuse is prohibited"
        )
    _manifest_header, manifest_value, _manifest_signature = (
        _validate_manifest_jws_structure(manifest_jws)
    )
    manifest = validate_manifest_payload(manifest_value)
    _header, verified_manifest = crypto.verify_project_jws(
        manifest_jws,
        label="release manifest",
        expected_typ=MANIFEST_TYP,
        expected_logical_key_id=MANIFEST_KEY_ID,
        maximum_bytes=MANIFEST_MAXIMUM_BYTES,
        key_versions_by_kid=project_key_versions_by_kid,
        signed_at=manifest["issued_at"],
        run_start=run_start,
        run_expires=run_expires,
    )
    validate_manifest_payload(verified_manifest)

    checkpoint_jws = obj["checkpoint_binding_jws"].encode("ascii")
    _header, checkpoint_value, _signature = canonical.validate_compact_jws(
        checkpoint_jws,
        label="transparency checkpoint",
        expected_typ=CHECKPOINT_TYP,
        expected_logical_key_id=CHECKPOINT_KEY_ID,
        maximum_bytes=MANIFEST_MAXIMUM_BYTES,
    )
    checkpoint = canonical.require_exact_fields(
        checkpoint_value, CHECKPOINT_PAYLOAD_FIELDS, "transparency checkpoint payload"
    )
    for field, expected in (
        ("profile_id", PROFILE_ID),
        ("run_id", manifest["run_id"]),
        ("release_manifest_digest", canonical.sha256_hex(manifest_jws)),
        ("log_origin", f"bg-open-wallet.test/release-transparency/{manifest['run_id']}"),
    ):
        canonical.require_const(checkpoint[field], expected, f"transparency checkpoint.{field}")
    if (
        not isinstance(checkpoint["tree_size"], int)
        or isinstance(checkpoint["tree_size"], bool)
        or checkpoint["tree_size"] <= 0
    ):
        raise CanonicalError("transparency checkpoint.tree_size: expected positive integer")
    canonical.require_bare_digest(checkpoint["root_hash"], "transparency checkpoint.root_hash")
    canonical.require_bare_digest(
        checkpoint["checkpoint_note_digest"], "transparency checkpoint.checkpoint_note_digest"
    )
    canonical.require_bare_digest(
        checkpoint["inclusion_proof_digest"], "transparency checkpoint.inclusion_proof_digest"
    )
    integrated_at = canonical.require_rfc3339_utc(
        checkpoint["integrated_at"], "transparency checkpoint.integrated_at"
    )
    crypto.verify_project_jws(
        checkpoint_jws,
        label="transparency checkpoint",
        expected_typ=CHECKPOINT_TYP,
        expected_logical_key_id=CHECKPOINT_KEY_ID,
        maximum_bytes=MANIFEST_MAXIMUM_BYTES,
        key_versions_by_kid=project_key_versions_by_kid,
        signed_at=integrated_at,
        run_start=run_start,
        run_expires=run_expires,
    )
    note = canonical.decode_base64url_segment(
        obj["checkpoint_note_base64url"], "transparency checkpoint note"
    )
    proof_raw = canonical.decode_base64url_segment(
        obj["inclusion_proof_jcs_base64url"], "transparency inclusion proof"
    )
    canonical.require_const(
        checkpoint["checkpoint_note_digest"],
        canonical.sha256_hex(note),
        "transparency checkpoint.checkpoint_note_digest",
    )
    canonical.require_const(
        checkpoint["inclusion_proof_digest"],
        canonical.sha256_hex(proof_raw),
        "transparency checkpoint.inclusion_proof_digest",
    )
    checkpoint_key = canonical.require_exact_fields(
        external_key_versions_by_logical_id.get(
            "transparency-log-c2sp-note-signer", {}
        ),
        EXTERNAL_P256_KEY_FIELDS,
        "checkpoint external key",
    )
    canonical.require_const(
        checkpoint_key["logical_key_id"],
        "transparency-log-c2sp-note-signer",
        "checkpoint external key.logical_key_id",
    )
    note_body = _checkpoint_note(
        note,
        run_id=manifest["run_id"],
        checkpoint=checkpoint,
        external_key=checkpoint_key,
        run_start=run_start,
        run_expires=run_expires,
    )
    _verify_inclusion_proof(
        proof_raw, manifest_jws=manifest_jws, checkpoint=checkpoint
    )

    issued = canonical.instant(manifest["issued_at"])
    integrated = canonical.instant(integrated_at)
    expires = canonical.instant(manifest["expires_at"])
    if not issued <= integrated <= expires:
        raise CanonicalError("transparency bundle: manifest/checkpoint time order is invalid")
    latest = integrated
    checkpoint_digest = canonical.sha256_hex(checkpoint_jws)
    note_digest = canonical.sha256_hex(note)
    for index, row in enumerate(obj["witnesses"]):
        domain = row["witness_domain"]
        label = f"transparency witness {domain}"
        witness_jws = row["witness_binding_jws"].encode("ascii")
        _header, witness_value, _signature = canonical.validate_compact_jws(
            witness_jws,
            label=label,
            expected_typ=WITNESS_TYP,
            expected_logical_key_id=f"witness-{domain}",
            maximum_bytes=MANIFEST_MAXIMUM_BYTES,
        )
        witness = canonical.require_exact_fields(
            witness_value, WITNESS_PAYLOAD_FIELDS, f"{label} payload"
        )
        cosignature = canonical.decode_base64url_segment(
            row["external_cosignature_base64url"], f"{label} external cosignature"
        )
        for field, expected in (
            ("profile_id", PROFILE_ID),
            ("run_id", manifest["run_id"]),
            ("witness_domain", domain),
            ("checkpoint_binding_digest", checkpoint_digest),
            ("checkpoint_note_digest", note_digest),
            ("external_cosignature_digest", canonical.sha256_hex(cosignature)),
        ):
            canonical.require_const(witness[field], expected, f"{label}.{field}")
        witnessed_at = canonical.require_rfc3339_utc(
            witness["witnessed_at"], f"{label}.witnessed_at"
        )
        crypto.verify_project_jws(
            witness_jws,
            label=label,
            expected_typ=WITNESS_TYP,
            expected_logical_key_id=f"witness-{domain}",
            maximum_bytes=MANIFEST_MAXIMUM_BYTES,
            key_versions_by_kid=project_key_versions_by_kid,
            signed_at=witnessed_at,
            run_start=run_start,
            run_expires=run_expires,
        )
        external_logical_id = f"witness-{domain}-c2sp"
        external_key = canonical.require_exact_fields(
            external_key_versions_by_logical_id.get(external_logical_id, {}),
            EXTERNAL_ED25519_KEY_FIELDS,
            f"{label} external key",
        )
        canonical.require_const(
            external_key["logical_key_id"],
            external_logical_id,
            f"{label} external key.logical_key_id",
        )
        canonical.require_const(
            external_key["key_name"],
            (
                f"bg-open-wallet.test/release-transparency/{manifest['run_id']}"
                f"/witness/{domain}"
            ),
            f"{label} external key.key_name",
        )
        _external_witness(
            cosignature,
            note_body=note_body,
            witness=witness,
            external_key=external_key,
            run_start=run_start,
            run_expires=run_expires,
        )
        witnessed = canonical.instant(witnessed_at)
        if not integrated <= witnessed <= expires:
            raise CanonicalError(f"{label}: checkpoint/witness time order is invalid")
        latest = max(latest, witnessed)
    durable = canonical.instant(
        canonical.require_rfc3339_utc(durable_at, "transparency bundle durable_at")
    )
    if durable < latest:
        raise CanonicalError("transparency bundle became durable before its counted witnesses")
    if durable > issued + QUORUM_DEADLINE_SECONDS or durable > expires:
        raise CanonicalError("transparency bundle missed the 15-minute quorum deadline")
    return obj


def _reject_missing_transparency_verification_material() -> None:
    raise CanonicalError(
        "transparency bundle: cryptographic verification material is required"
    )
