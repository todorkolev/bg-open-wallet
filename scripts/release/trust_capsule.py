"""The pre-signature release-verification trust capsule and its projection history.

One immutable content-addressed capsule per manifest sequence, created before
that manifest is signed. It carries only the exact bootstrap JWS, the external
caller-pinned bootstrap-signer SPKI digest, the initial projection, the
required head triple, the nine release key identifiers and ``created_at``.

The long heartbeat history is deliberately not embedded: intervening trust
projections are separate content-addressed compact-JWS objects fetched
backward by ``previous_digest`` and verified forward from sequence zero. A
30-day 15-minute history is therefore bounded individual objects, never one
oversize capsule.

``verify_projection_history`` takes objects the caller already holds. It
verifies linkage, ordering, size and reachability to sequence zero. It does
not verify signatures: the run keys do not exist at this gate, which
``NOT-EXECUTABLE-AT-THIS-GATE.md`` entries NX-15 and NX-16 record.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from . import canonical, crypto
from .artifact_set import PROFILE_ID
from .canonical import CanonicalError

CAPSULE_MEDIA_TYPE = "application/vnd.bg-open-wallet.release-verification-trust-capsule.v1+jcs"
CAPSULE_PROFILE_ID = "synthetic-release-verification-trust-capsule-v1"
CAPSULE_MAXIMUM_BYTES = 1048576
PROJECTION_MAXIMUM_BYTES = 262144
PROJECTION_MEDIA_TYPE = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
PROJECTION_KEY_ID = "trust-projection-signer"
BOOTSTRAP_MEDIA_TYPE = (
    "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"
)
BOOTSTRAP_KEY_ID = "synthetic-run-bootstrap-signer"
GENESIS_PREVIOUS_DIGEST = "0" * 64
PROJECTION_ENVELOPE_FIELDS = (
    "profile_id",
    "run_id",
    "sequence",
    "issued_at",
    "expires_at",
    "previous_digest",
    "payload",
    "payload_digest",
)

CAPSULE_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "bootstrap_compact_jws",
    "bootstrap_signer_spki_sha256",
    "initial_trust_projection_compact_jws",
    "required_trust_head_sequence",
    "required_trust_head_digest",
    "required_trust_head_compact_jws",
    "release_key_ids",
    "created_at",
)

RELEASE_KEY_IDS = (
    "release-manifest-signer",
    "transparency-log-c2sp-note-signer",
    "transparency-log-signer",
    "witness-audit",
    "witness-audit-c2sp",
    "witness-independent-review",
    "witness-independent-review-c2sp",
    "witness-release-operator",
    "witness-release-operator-c2sp",
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
MACHINE_PROFILE = yaml.safe_load(
    (
        REPOSITORY_ROOT
        / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
    ).read_text(encoding="utf-8")
)
_TRUST = MACHINE_PROFILE["trust_and_status"]
_BOOTSTRAP = _TRUST["synthetic_run_bootstrap"]
_PROJECTION = _TRUST["trust_projection_payload"]
BOOTSTRAP_PAYLOAD_FIELDS = tuple(_BOOTSTRAP["payload_exact_fields"])
BOOTSTRAP_TRUST_ROOT_FIELDS = tuple(_BOOTSTRAP["trust_root_row_exact_fields"])
BOOTSTRAP_GENESIS_FIELDS = tuple(
    _BOOTSTRAP["initial_monotonic_chain_genesis_digests_exact_fields"]
)
PROJECTION_PAYLOAD_FIELDS = tuple(_PROJECTION["exact_fields"])
TRUST_DOMAIN_FIELDS = tuple(_PROJECTION["trust_domain_row_exact_fields"])
LEAF_RECORD_FIELDS = tuple(_PROJECTION["leaf_record_exact_fields"])
KEY_HISTORY_FIELDS = tuple(_TRUST["key_history"]["row_exact_fields"])
ACTIVE_TRUST_DOMAIN_TEMPLATES = tuple(_PROJECTION["active_trust_domain_templates"])
ACTIVE_TRUST_DOMAIN_IDS = tuple(
    sorted(row["trust_domain_id"] for row in ACTIVE_TRUST_DOMAIN_TEMPLATES)
)
INITIAL_LEAF_RECORD_CARDINALITY = _PROJECTION[
    "initial_projection_leaf_record_cardinality"
]
KEY_STATES = frozenset(_TRUST["key_history"]["state_values"])
_KEY_MANAGEMENT = MACHINE_PROFILE["key_management"]
_ASYMMETRIC_KEY_CATALOG = {
    row["key_id"]: row
    for row in _KEY_MANAGEMENT["key_catalog"]
    if row["key_class"] not in {"native_ios_distribution", "hmac_sha256"}
}
_ARTIFACT_IDS_BY_KEY = {
    key_id: tuple(
        sorted(
            row["artefact_id"]
            for row in _KEY_MANAGEMENT["artefact_key_bindings"]
            if row["key_id"] == key_id
        )
    )
    for key_id in _ASYMMETRIC_KEY_CATALOG
}
_ALGORITHM_BY_KEY_CLASS = {
    "synthetic_ca_p256": "ES256",
    "online_signer_p256": "ES256",
    "online_c2sp_cosigner_ed25519": "Ed25519",
}
FINAL_STATUS_TYPES = tuple(
    sorted(
        {
            status_type
            for profile in _TRUST["token_status_list"]["bit_profiles"].values()
            for status_type in profile["status_types"]
        }
    )
)


def validate_capsule(
    raw: bytes, *, run_id: str, expected_bootstrap_spki_sha256: str, manifest_issued_at: str
) -> dict[str, Any]:
    """Validate one capsule against a caller-supplied external bootstrap pin.

    The pin is a required argument and never read from the capsule. Capsule
    content alone is not self-authenticating, so a validator that accepted the
    capsule's own SPKI digest as its anchor would authenticate nothing.
    """

    canonical.require_bare_digest(expected_bootstrap_spki_sha256, "caller bootstrap pin")
    if len(raw) > CAPSULE_MAXIMUM_BYTES:
        raise CanonicalError(f"trust capsule exceeds {CAPSULE_MAXIMUM_BYTES} stored octets")
    value = canonical.load_canonical(raw, "trust capsule")
    obj = canonical.require_exact_fields(value, CAPSULE_EXACT_FIELDS, "trust capsule")
    canonical.require_const(obj["schema_version"], 1, "trust capsule.schema_version")
    canonical.require_const(obj["profile_id"], CAPSULE_PROFILE_ID, "trust capsule.profile_id")
    canonical.require_const(obj["run_id"], run_id, "trust capsule.run_id")
    canonical.require_const(
        obj["created_at"], manifest_issued_at, "trust capsule.created_at"
    )
    canonical.require_rfc3339_utc(obj["created_at"], "trust capsule.created_at")
    canonical.require_const(
        obj["bootstrap_signer_spki_sha256"],
        expected_bootstrap_spki_sha256,
        "trust capsule.bootstrap_signer_spki_sha256",
    )

    keys = obj["release_key_ids"]
    if not isinstance(keys, list) or any(not isinstance(item, str) for item in keys):
        raise CanonicalError("trust capsule.release_key_ids: expected an array of strings")
    canonical.require_ascending_unique(keys, "trust capsule.release_key_ids")
    if tuple(keys) != RELEASE_KEY_IDS:
        raise CanonicalError(
            f"trust capsule.release_key_ids: expected exactly the {len(RELEASE_KEY_IDS)} release key identifiers"
        )

    sequence = obj["required_trust_head_sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise CanonicalError("trust capsule.required_trust_head_sequence: expected a non-negative integer")
    head = obj["required_trust_head_compact_jws"]
    bootstrap_header, bootstrap_payload, _signature = canonical.validate_compact_jws(
        obj["bootstrap_compact_jws"],
        label="trust capsule.bootstrap_compact_jws",
        expected_typ=BOOTSTRAP_MEDIA_TYPE,
        expected_logical_key_id=BOOTSTRAP_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
    )
    bootstrap = _validate_bootstrap_payload(
        bootstrap_payload,
        run_id=run_id,
        expected_spki_sha256=expected_bootstrap_spki_sha256,
        bootstrap_kid=bootstrap_header["kid"],
    )
    _header, initial, _signature = canonical.validate_compact_jws(
        obj["initial_trust_projection_compact_jws"],
        label="trust capsule.initial_trust_projection_compact_jws",
        expected_typ=PROJECTION_MEDIA_TYPE,
        expected_logical_key_id=PROJECTION_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
    )
    _header, required_head, _signature = canonical.validate_compact_jws(
        obj["required_trust_head_compact_jws"],
        label="trust capsule.required_trust_head_compact_jws",
        expected_typ=PROJECTION_MEDIA_TYPE,
        expected_logical_key_id=PROJECTION_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
    )
    initial_raw = obj["initial_trust_projection_compact_jws"].encode("ascii")
    head_raw = obj["required_trust_head_compact_jws"].encode("ascii")
    initial = _projection_payload(initial_raw, canonical.sha256_hex(initial_raw))
    required_head = _projection_payload(head_raw, canonical.sha256_hex(head_raw))
    canonical.require_const(initial["sequence"], 0, "trust capsule initial projection.sequence")
    canonical.require_const(initial["run_id"], run_id, "trust capsule initial projection.run_id")
    _validate_projection_bootstrap_binding(
        initial,
        bootstrap_compact_jws=obj["bootstrap_compact_jws"],
        bootstrap=bootstrap,
    )
    canonical.require_const(
        required_head["sequence"], sequence, "trust capsule required head.sequence"
    )
    canonical.require_const(
        required_head["run_id"], run_id, "trust capsule required head.run_id"
    )
    canonical.require_const(
        obj["required_trust_head_digest"],
        canonical.sha256_hex(head.encode("ascii")),
        "trust capsule.required_trust_head_digest",
    )
    if sequence == 0 and head != obj["initial_trust_projection_compact_jws"]:
        raise CanonicalError(
            "trust capsule: at sequence zero the required head must be the initial projection"
        )
    return obj


def verify_projection_history(
    capsule: dict[str, Any], objects_by_digest: dict[str, bytes]
) -> list[str]:
    """Walk backward by ``previous_digest`` then verify forward from zero.

    Returns the digests from sequence zero to the capsule's required head.
    Missing, oversize, mismatched, gapped, forked or cyclic history rejects.
    """

    head_digest = canonical.require_bare_digest(
        capsule["required_trust_head_digest"], "capsule required head digest"
    )
    required_sequence = capsule["required_trust_head_sequence"]
    if not isinstance(required_sequence, int) or isinstance(required_sequence, bool):
        raise CanonicalError("projection history: required head sequence is not an integer")
    initial_digest = canonical.sha256_hex(
        capsule["initial_trust_projection_compact_jws"].encode("ascii")
    )
    if objects_by_digest.get(initial_digest) != capsule[
        "initial_trust_projection_compact_jws"
    ].encode("ascii"):
        raise CanonicalError("projection history: sequence-zero bytes do not equal the capsule")
    if objects_by_digest.get(head_digest) != capsule["required_trust_head_compact_jws"].encode(
        "ascii"
    ):
        raise CanonicalError("projection history: required-head bytes do not equal the capsule")

    projections: dict[str, dict[str, Any]] = {}
    for digest, raw in objects_by_digest.items():
        canonical.require_bare_digest(digest, "projection object map key")
        if len(raw) > PROJECTION_MAXIMUM_BYTES:
            raise CanonicalError(
                f"projection history: object {digest} exceeds {PROJECTION_MAXIMUM_BYTES} octets"
            )
        if canonical.sha256_hex(raw) != digest:
            raise CanonicalError(f"projection history: object {digest} is not content addressed")
        projections[digest] = _projection_payload(raw, digest)

    backward: list[str] = []
    seen: set[str] = set()
    cursor = head_digest
    expected_sequence = required_sequence
    while True:
        if cursor in seen:
            raise CanonicalError(f"projection history: cycle at {cursor}")
        seen.add(cursor)
        projection = projections.get(cursor)
        if projection is None:
            raise CanonicalError(f"projection history: object {cursor} is missing")
        canonical.require_const(
            projection["profile_id"], PROFILE_ID, f"projection {cursor}.profile_id"
        )
        canonical.require_const(
            projection["run_id"], capsule["run_id"], f"projection {cursor}.run_id"
        )
        _require_projection_sequence(
            projection["sequence"], expected_sequence, f"projection {cursor}.sequence"
        )
        backward.append(cursor)
        if cursor == initial_digest:
            break
        previous = projection["previous_digest"]
        if previous == GENESIS_PREVIOUS_DIGEST:
            raise CanonicalError("projection history: chain ended before the initial projection")
        cursor = previous
        expected_sequence -= 1
        if expected_sequence < 0:
            raise CanonicalError("projection history: sequence underflow before genesis")

    forward = list(reversed(backward))
    if expected_sequence != 0:
        raise CanonicalError("projection history: sequence zero was not reached contiguously")
    genesis = projections[forward[0]]
    _require_projection_sequence(
        genesis["sequence"], 0, "projection history sequence-zero object"
    )
    if genesis["previous_digest"] != GENESIS_PREVIOUS_DIGEST:
        raise CanonicalError("projection history: invalid sequence-zero predecessor")
    for index, digest in enumerate(forward[1:], start=1):
        projection = projections[digest]
        prior = projections[forward[index - 1]]
        _require_final_projection_terminal(prior, digest=digest)
        if projection["previous_digest"] != forward[index - 1]:
            raise CanonicalError(
                f"projection history: forward verification broke at {digest}"
            )
        _require_projection_sequence(
            projection["sequence"],
            prior["sequence"] + 1,
            f"projection history successor {digest}",
        )
        if canonical.instant(projection["issued_at"]) <= canonical.instant(prior["issued_at"]):
            raise CanonicalError(
                f"projection history: issued_at does not strictly advance at {digest}"
            )
    if forward[0] != initial_digest:
        raise CanonicalError("projection history: does not reach sequence zero")
    if set(forward) != set(projections):
        extras = sorted(set(projections) - set(forward))
        raise CanonicalError(
            f"projection history: forked or unrelated objects are present: {extras}"
        )
    return forward


def _require_projection_sequence(value: Any, expected: int, label: str) -> None:
    if value != expected:
        raise CanonicalError(
            f"{label}: sequence gap; expected {expected}, got {value!r}"
        )


def _require_final_projection_terminal(
    prior_projection: dict[str, Any], *, digest: str
) -> None:
    if prior_projection["payload"]["final_teardown_publication"] != "NONE":
        raise CanonicalError(
            f"projection history: final teardown projection has successor {digest}"
        )


def verify_projection_history_cryptographic(
    capsule: dict[str, Any],
    objects_by_digest: dict[str, bytes],
    *,
    project_key_versions_by_kid: dict[str, dict[str, Any]],
    run_start: str,
    run_expires: str,
) -> list[str]:
    """Verify the admitted capsule bootstrap and every projection signature."""

    forward = verify_projection_history(capsule, objects_by_digest)
    bootstrap = capsule["bootstrap_compact_jws"].encode("ascii")
    bootstrap_header, _bootstrap_payload, _signature = canonical.validate_compact_jws(
        bootstrap,
        label="trust capsule bootstrap",
        expected_typ=BOOTSTRAP_MEDIA_TYPE,
        expected_logical_key_id=BOOTSTRAP_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
    )
    bootstrap_key = project_key_versions_by_kid.get(bootstrap_header["kid"])
    if bootstrap_key is None:
        raise CanonicalError("trust capsule bootstrap: independently supplied key is absent")
    spki = bootstrap_key.get("public_key_spki_der")
    if not isinstance(spki, bytes):
        raise CanonicalError("trust capsule bootstrap key SPKI: expected bytes")
    canonical.require_const(
        canonical.sha256_hex(spki),
        capsule["bootstrap_signer_spki_sha256"],
        "trust capsule bootstrap caller-pinned SPKI digest",
    )
    crypto.verify_project_jws(
        bootstrap,
        label="trust capsule bootstrap",
        expected_typ=BOOTSTRAP_MEDIA_TYPE,
        expected_logical_key_id=BOOTSTRAP_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
        key_versions_by_kid=project_key_versions_by_kid,
        signed_at=capsule["created_at"],
        run_start=run_start,
        run_expires=run_expires,
    )
    bootstrap_payload = _validate_bootstrap_payload(
        _bootstrap_payload,
        run_id=capsule["run_id"],
        expected_spki_sha256=capsule["bootstrap_signer_spki_sha256"],
        bootstrap_kid=bootstrap_header["kid"],
    )
    for digest in forward:
        _require_authenticated_non_projection_key_bindings(
            _projection_payload(objects_by_digest[digest], digest)["payload"],
            bootstrap_payload,
            label=f"projection history object {digest}",
        )
    initial_kid = bootstrap_payload[
        "initial_trust_projection_signer_key_version_id"
    ]
    initial_key = project_key_versions_by_kid.get(initial_kid)
    if initial_key is None:
        raise CanonicalError(
            "trust capsule initial projection: bootstrap-derived signer is absent"
        )
    bootstrap_history_row = _key_history_row(
        bootstrap_payload["key_history"],
        initial_kid,
        logical_key_id=PROJECTION_KEY_ID,
        required_state="CURRENT",
        label="trust capsule bootstrap initial projection signer",
    )
    initial_spki = initial_key.get("public_key_spki_der")
    if not isinstance(initial_spki, bytes):
        raise CanonicalError(
            "trust capsule initial projection: bootstrap-derived signer SPKI is absent"
        )
    canonical.require_const(
        canonical.sha256_hex(initial_spki),
        bootstrap_history_row["spki_sha256"],
        "trust capsule initial projection bootstrap-derived signer SPKI",
    )
    for index, digest in enumerate(forward):
        raw = objects_by_digest[digest]
        payload = _projection_payload(raw, digest)
        header, _decoded, _signature = canonical.validate_compact_jws(
            raw,
            label=f"projection history object {digest}",
            expected_typ=PROJECTION_MEDIA_TYPE,
            expected_logical_key_id=PROJECTION_KEY_ID,
            maximum_bytes=PROJECTION_MAXIMUM_BYTES,
        )
        if index == 0:
            canonical.require_const(
                header["kid"],
                initial_kid,
                "trust capsule initial projection signer derived from bootstrap",
            )
        _validate_projection_signer_contract(
            forward=forward,
            index=index,
            digest=digest,
            payload=payload,
            header=header,
            objects_by_digest=objects_by_digest,
            project_key_versions_by_kid=project_key_versions_by_kid,
        )
        crypto.verify_project_jws(
            raw,
            label=f"projection history object {digest}",
            expected_typ=PROJECTION_MEDIA_TYPE,
            expected_logical_key_id=PROJECTION_KEY_ID,
            maximum_bytes=PROJECTION_MAXIMUM_BYTES,
            key_versions_by_kid=project_key_versions_by_kid,
            signed_at=payload["issued_at"],
            run_start=run_start,
            run_expires=run_expires,
        )
    final_head = _projection_payload(objects_by_digest[forward[-1]], forward[-1])
    final_publication = final_head["payload"]["final_teardown_publication"]
    if final_publication != "NONE":
        canonical.require_const(
            final_publication["teardown_at"],
            bootstrap_payload["expires_at"],
            "final trust projection teardown_at from authenticated bootstrap horizon",
        )
    return forward


def _require_authenticated_non_projection_key_bindings(
    projection_payload: dict[str, Any],
    bootstrap_payload: dict[str, Any],
    *,
    label: str,
) -> None:
    """Bind non-rotating key material to bootstrap and canonical leaf rows."""

    bootstrap_rows = {
        row["logical_key_id"]: row for row in bootstrap_payload["key_history"]
    }
    projection_rows: dict[str, list[dict[str, Any]]] = {}
    for row in projection_payload["key_history"]:
        projection_rows.setdefault(row["logical_key_id"], []).append(row)
    for logical_key_id, bootstrap_row in bootstrap_rows.items():
        if logical_key_id == PROJECTION_KEY_ID:
            continue
        rows = projection_rows.get(logical_key_id, [])
        if len(rows) != 1:
            raise CanonicalError(
                f"{label}: non-projection key {logical_key_id!r} is not unique"
            )
        projection_row = rows[0]
        fields = list(KEY_HISTORY_FIELDS)
        if logical_key_id == BOOTSTRAP_KEY_ID:
            fields.remove("state")
            fields.remove("signing_not_after")
        for field in fields:
            canonical.require_const(
                projection_row[field],
                bootstrap_row[field],
                f"{label} non-projection key {logical_key_id}.{field} from bootstrap",
            )

    for domain in projection_payload["trust_domains"]:
        for leaf in domain["leaf_records"]:
            current = [
                row
                for row in projection_rows.get(leaf["logical_key_id"], [])
                if row["state"] == "CURRENT"
            ]
            if len(current) != 1:
                raise CanonicalError(
                    f"{label}: canonical leaf {leaf['logical_key_id']!r} has no unique CURRENT key history"
                )
            row = current[0]
            canonical.require_const(
                leaf["key_version_id"],
                row["key_version_id"],
                f"{label} canonical leaf key_version_id from key history",
            )
            canonical.require_const(
                leaf["leaf_spki_sha256"],
                row["spki_sha256"],
                f"{label} canonical leaf SPKI from key history",
            )
            canonical.require_const(
                leaf["leaf_der_sha256"],
                row["certificate_der_sha256"],
                f"{label} canonical leaf certificate from key history",
            )


def _validate_projection_signer_contract(
    *,
    forward: list[str],
    index: int,
    digest: str,
    payload: dict[str, Any],
    header: dict[str, Any],
    objects_by_digest: dict[str, bytes],
    project_key_versions_by_kid: dict[str, dict[str, Any]],
) -> None:
    """Bind every signer to its signed history and accepted predecessor."""

    signer_history_row = _key_history_row(
        payload["payload"]["key_history"],
        header["kid"],
        logical_key_id=PROJECTION_KEY_ID,
        required_state="CURRENT",
        label=f"projection history object {digest} signer",
    )
    signer_key = project_key_versions_by_kid.get(header["kid"])
    if signer_key is None:
        raise CanonicalError(
            f"projection history object {digest}: independently supplied signer is absent"
        )
    signer_spki = signer_key.get("public_key_spki_der")
    if not isinstance(signer_spki, bytes):
        raise CanonicalError(
            f"projection history object {digest}: signer SPKI is absent"
        )
    canonical.require_const(
        canonical.sha256_hex(signer_spki),
        signer_history_row["spki_sha256"],
        f"projection history object {digest} signer SPKI from signed key history",
    )
    if index == 0:
        return
    prior_digest = forward[index - 1]
    prior_payload = _projection_payload(objects_by_digest[prior_digest], prior_digest)
    prior_rows = [
        row
        for row in prior_payload["payload"]["key_history"]
        if row["key_version_id"] == header["kid"]
        and row["logical_key_id"] == PROJECTION_KEY_ID
    ]
    if len(prior_rows) != 1 or prior_rows[0]["state"] not in {"CURRENT", "NEXT"}:
        raise CanonicalError(
            f"projection history object {digest}: signer was not CURRENT or "
            "prepublished NEXT in the accepted predecessor"
        )
    if prior_rows[0]["spki_sha256"] != signer_history_row["spki_sha256"]:
        raise CanonicalError(
            f"projection history object {digest}: signer SPKI changed across cutover"
        )
    if prior_rows[0]["state"] == "NEXT":
        canonical.require_const(
            signer_history_row["activation_sequence"],
            payload["sequence"],
            f"projection history object {digest} signer activation sequence",
        )


def _projection_payload(raw: bytes, digest: str) -> dict[str, Any]:
    _header, decoded, _signature = canonical.validate_compact_jws(
        raw,
        label=f"projection history object {digest}",
        expected_typ=PROJECTION_MEDIA_TYPE,
        expected_logical_key_id=PROJECTION_KEY_ID,
        maximum_bytes=PROJECTION_MAXIMUM_BYTES,
    )
    payload = canonical.require_exact_fields(
        decoded,
        PROJECTION_ENVELOPE_FIELDS,
        f"projection {digest}",
    )
    canonical.require_run_id(payload["run_id"], f"projection {digest}.run_id")
    sequence = payload["sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise CanonicalError(f"projection {digest}.sequence: expected a non-negative integer")
    canonical.require_bare_digest(
        payload["previous_digest"], f"projection {digest}.previous_digest"
    )
    canonical.require_bare_digest(payload["payload_digest"], f"projection {digest}.payload_digest")
    issued_at = canonical.require_rfc3339_utc(
        payload["issued_at"], f"projection {digest}.issued_at"
    )
    expires_at = canonical.require_rfc3339_utc(
        payload["expires_at"], f"projection {digest}.expires_at"
    )
    validity = canonical.instant(expires_at) - canonical.instant(issued_at)
    if validity <= 0:
        raise CanonicalError(f"projection {digest}: validity must be positive")
    canonical.require_const(
        payload["payload_digest"],
        canonical.sha256_hex(canonical.canonicalize(payload["payload"])),
        f"projection {digest}.payload_digest",
    )
    nested = _validate_trust_projection_payload(
        payload["payload"],
        run_id=payload["run_id"],
        sequence=sequence,
        issued_at=issued_at,
        expires_at=expires_at,
        label=f"projection {digest}.payload",
    )
    maximum_validity = 744 * 3600 if nested["final_teardown_publication"] != "NONE" else 86400
    if validity > maximum_validity:
        hours = maximum_validity // 3600
        raise CanonicalError(
            f"projection {digest}: validity exceeds the {hours}-hour bound"
        )
    return payload


def _validate_bootstrap_payload(
    value: Any,
    *,
    run_id: str,
    expected_spki_sha256: str,
    bootstrap_kid: str,
) -> dict[str, Any]:
    obj = canonical.require_exact_fields(
        value, BOOTSTRAP_PAYLOAD_FIELDS, "trust bootstrap payload"
    )
    canonical.require_const(obj["schema_version"], 1, "trust bootstrap.schema_version")
    canonical.require_const(
        obj["profile_id"], _BOOTSTRAP["profile_id"], "trust bootstrap.profile_id"
    )
    canonical.require_const(
        obj["execution_overlay"],
        MACHINE_PROFILE["execution_overlay"],
        "trust bootstrap.execution_overlay",
    )
    canonical.require_const(obj["run_id"], run_id, "trust bootstrap.run_id")
    generated = canonical.instant(
        canonical.require_rfc3339_utc(obj["generated_at"], "trust bootstrap.generated_at")
    )
    run_start = canonical.instant(
        canonical.require_rfc3339_utc(obj["run_start"], "trust bootstrap.run_start")
    )
    expires = canonical.instant(
        canonical.require_rfc3339_utc(obj["expires_at"], "trust bootstrap.expires_at")
    )
    if not generated < run_start < expires:
        raise CanonicalError(
            "trust bootstrap: expected generated_at < run_start < expires_at"
        )
    if run_start - generated > _BOOTSTRAP["pre_run_preparation_max_minutes"] * 60:
        raise CanonicalError("trust bootstrap: generated_at is too early before run_start")
    if expires - run_start > _BOOTSTRAP["maximum_run_duration_days"] * 86400:
        raise CanonicalError("trust bootstrap: run duration exceeds its bound")
    canonical.require_const(
        obj["bootstrap_signer_spki_sha256"],
        expected_spki_sha256,
        "trust bootstrap.bootstrap_signer_spki_sha256",
    )
    roots = _validate_trust_roots(obj["trust_roots"], label="trust bootstrap.trust_roots")
    history = _validate_key_history(
        obj["key_history"], label="trust bootstrap.key_history", bootstrap=True
    )
    bootstrap_row = _key_history_row(
        history,
        bootstrap_kid,
        logical_key_id=BOOTSTRAP_KEY_ID,
        required_state="CURRENT",
        label="trust bootstrap signer",
    )
    canonical.require_const(
        bootstrap_row["spki_sha256"],
        expected_spki_sha256,
        "trust bootstrap signer SPKI digest",
    )
    initial_kid = obj["initial_trust_projection_signer_key_version_id"]
    if not isinstance(initial_kid, str):
        raise CanonicalError(
            "trust bootstrap.initial_trust_projection_signer_key_version_id: expected string"
        )
    _key_history_row(
        history,
        initial_kid,
        logical_key_id=PROJECTION_KEY_ID,
        required_state="CURRENT",
        label="trust bootstrap initial projection signer",
    )
    genesis = canonical.require_exact_fields(
        obj["initial_monotonic_chain_genesis_digests"],
        BOOTSTRAP_GENESIS_FIELDS,
        "trust bootstrap.initial_monotonic_chain_genesis_digests",
    )
    for name, digest in genesis.items():
        canonical.require_bare_digest(
            digest, f"trust bootstrap.initial_monotonic_chain_genesis_digests.{name}"
        )
    obj["trust_roots"] = roots
    obj["key_history"] = history
    return obj


def _validate_trust_roots(value: Any, *, label: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != len(ACTIVE_TRUST_DOMAIN_IDS):
        raise CanonicalError(
            f"{label}: expected exactly {len(ACTIVE_TRUST_DOMAIN_IDS)} rows"
        )
    by_id = {row["trust_domain_id"]: row for row in ACTIVE_TRUST_DOMAIN_TEMPLATES}
    identifiers: list[str] = []
    rows: list[dict[str, Any]] = []
    for index, candidate in enumerate(value):
        row = canonical.require_exact_fields(
            candidate, BOOTSTRAP_TRUST_ROOT_FIELDS, f"{label}[{index}]"
        )
        domain = row["trust_domain_id"]
        template = by_id.get(domain)
        if template is None:
            raise CanonicalError(f"{label}[{index}]: unknown trust domain {domain!r}")
        for field in ("root_artifact_id", "root_logical_key_id", "purposes"):
            canonical.require_const(
                row[field], template[field], f"{label}[{index}].{field}"
            )
        for field in ("root_der_sha256", "root_spki_sha256"):
            canonical.require_bare_digest(row[field], f"{label}[{index}].{field}")
        canonical.require_const(row["status"], "CURRENT", f"{label}[{index}].status")
        _require_interval(row, label=f"{label}[{index}]")
        identifiers.append(domain)
        rows.append(row)
    canonical.require_ascending_unique(identifiers, label)
    canonical.require_const(
        identifiers, list(ACTIVE_TRUST_DOMAIN_IDS), f"{label} canonical domain set"
    )
    return rows


def _validate_key_history(
    value: Any, *, label: str, bootstrap: bool = False
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise CanonicalError(f"{label}: expected a non-empty array")
    order: list[tuple[str, int]] = []
    rows: list[dict[str, Any]] = []
    current: dict[str, int] = {}
    next_rows: dict[str, int] = {}
    for index, candidate in enumerate(value):
        row = canonical.require_exact_fields(
            candidate, KEY_HISTORY_FIELDS, f"{label}[{index}]"
        )
        logical = row["logical_key_id"]
        version = row["key_version_id"]
        template = _ASYMMETRIC_KEY_CATALOG.get(logical)
        if template is None:
            raise CanonicalError(
                f"{label}[{index}].logical_key_id: not an asymmetric static key"
            )
        if not isinstance(version, str) or not version.startswith(logical + "."):
            raise CanonicalError(
                f"{label}[{index}].key_version_id: expected logical-key prefix"
            )
        suffix = version[len(logical) + 1 :]
        version_digest = canonical.decode_base64url_segment(
            suffix, f"{label}[{index}].key_version_id"
        )
        if len(version_digest) != 32:
            raise CanonicalError(
                f"{label}[{index}].key_version_id: expected a 32-octet SPKI digest"
            )
        artifacts = row["artifact_ids"]
        if not isinstance(artifacts, list) or not artifacts:
            raise CanonicalError(f"{label}[{index}].artifact_ids: expected non-empty array")
        canonical.require_ascending_unique(artifacts, f"{label}[{index}].artifact_ids")
        canonical.require_const(
            tuple(artifacts),
            _ARTIFACT_IDS_BY_KEY[logical],
            f"{label}[{index}].artifact_ids",
        )
        canonical.require_const(
            row["purpose"], template["purpose"], f"{label}[{index}].purpose"
        )
        canonical.require_const(
            row["algorithm"],
            _ALGORITHM_BY_KEY_CLASS[template["key_class"]],
            f"{label}[{index}].algorithm",
        )
        _validate_public_jwk(row["public_jwk"], label=f"{label}[{index}].public_jwk")
        canonical.require_bare_digest(row["spki_sha256"], f"{label}[{index}].spki_sha256")
        canonical.require_const(
            _public_jwk_spki_sha256(row["public_jwk"]),
            row["spki_sha256"],
            f"{label}[{index}].public_jwk SPKI binding",
        )
        canonical.require_const(
            version_digest.hex(),
            row["spki_sha256"],
            f"{label}[{index}].key_version_id SPKI digest",
        )
        if row["certificate_der_sha256"] != "NONE":
            canonical.require_bare_digest(
                row["certificate_der_sha256"],
                f"{label}[{index}].certificate_der_sha256",
            )
        _require_interval(row, label=f"{label}[{index}]")
        signing_start = canonical.instant(
            canonical.require_rfc3339_utc(
                row["signing_not_before"], f"{label}[{index}].signing_not_before"
            )
        )
        signing_end = canonical.instant(
            canonical.require_rfc3339_utc(
                row["signing_not_after"], f"{label}[{index}].signing_not_after"
            )
        )
        if not (
            canonical.instant(row["valid_from"])
            <= signing_start
            < signing_end
            <= canonical.instant(row["valid_until"])
        ):
            raise CanonicalError(f"{label}[{index}]: signing interval is invalid")
        state = row["state"]
        if state not in KEY_STATES:
            raise CanonicalError(f"{label}[{index}].state: unknown state")
        activation = row["activation_sequence"]
        if not isinstance(activation, int) or isinstance(activation, bool) or activation < 1:
            raise CanonicalError(
                f"{label}[{index}].activation_sequence: expected positive integer"
            )
        current[logical] = current.get(logical, 0) + (state == "CURRENT")
        next_rows[logical] = next_rows.get(logical, 0) + (state == "NEXT")
        order.append((logical, activation))
        rows.append(row)
    if order != sorted(order) or len(order) != len(set(order)):
        raise CanonicalError(f"{label}: rows are not logical-key/activation ordered unique")
    _require_key_history_coverage(rows, label)
    if bootstrap and (
        any(count != 1 for count in current.values())
        or any(count != 0 for count in next_rows.values())
    ):
        raise CanonicalError(
            f"{label}: bootstrap requires exactly one CURRENT and zero NEXT per logical key"
        )
    if not bootstrap:
        for logical in sorted(set(current) | set(next_rows)):
            current_count = current.get(logical, 0)
            if logical == BOOTSTRAP_KEY_ID:
                terminal_rows = [
                    row for row in rows if row["logical_key_id"] == logical
                ]
                if (
                    current_count != 0
                    or next_rows.get(logical, 0) != 0
                    or len(terminal_rows) != 1
                    or terminal_rows[0]["state"] != "RETIRED_VALIDATION_ONLY"
                ):
                    raise CanonicalError(
                        f"{label}: bootstrap signer must be the one terminal "
                        "RETIRED_VALIDATION_ONLY row"
                    )
            elif current_count != 1:
                raise CanonicalError(
                    f"{label}: {logical!r} requires exactly one CURRENT row"
                )
            if next_rows.get(logical, 0) > 1:
                raise CanonicalError(
                    f"{label}: {logical!r} has more than one NEXT row"
                )
    return rows


def _require_key_history_coverage(rows: list[dict[str, Any]], label: str) -> None:
    """Require every profile-declared asymmetric static key family."""

    canonical.require_const(
        {row["logical_key_id"] for row in rows},
        set(_ASYMMETRIC_KEY_CATALOG),
        f"{label}: asymmetric static key coverage",
    )


def _validate_public_jwk(value: Any, *, label: str) -> None:
    obj = canonical.require_object(value, label)
    if set(obj) == {"kty", "crv", "x", "y"}:
        canonical.require_const(obj["kty"], "EC", f"{label}.kty")
        canonical.require_const(obj["crv"], "P-256", f"{label}.crv")
        coordinates = ("x", "y")
    elif set(obj) == {"kty", "crv", "x"}:
        canonical.require_const(obj["kty"], "OKP", f"{label}.kty")
        canonical.require_const(obj["crv"], "Ed25519", f"{label}.crv")
        coordinates = ("x",)
    else:
        raise CanonicalError(f"{label}: invalid exact public JWK fields")
    for coordinate in coordinates:
        if len(canonical.decode_base64url_segment(
            obj[coordinate], f"{label}.{coordinate}"
        )) != 32:
            raise CanonicalError(f"{label}.{coordinate}: expected exactly 32 octets")


def _public_jwk_spki_sha256(value: dict[str, Any]) -> str:
    """Derive the exact standard SPKI DER digest from an admitted public JWK."""

    if value["kty"] == "EC":
        spki = (
            crypto.P256_SPKI_PREFIX
            + canonical.decode_base64url_segment(value["x"], "public JWK x")
            + canonical.decode_base64url_segment(value["y"], "public JWK y")
        )
    else:
        spki = bytes.fromhex("302a300506032b6570032100") + canonical.decode_base64url_segment(
            value["x"], "public JWK x"
        )
    return canonical.sha256_hex(spki)


def _key_history_row(
    rows: list[dict[str, Any]],
    kid: str,
    *,
    logical_key_id: str,
    required_state: str,
    label: str,
) -> dict[str, Any]:
    matches = [
        row
        for row in rows
        if row["key_version_id"] == kid
        and row["logical_key_id"] == logical_key_id
        and row["state"] == required_state
    ]
    if len(matches) != 1:
        raise CanonicalError(f"{label}: expected exactly one matching key-history row")
    return matches[0]


def _validate_trust_projection_payload(
    value: Any,
    *,
    run_id: str,
    sequence: int,
    issued_at: str,
    expires_at: str,
    label: str,
) -> dict[str, Any]:
    obj = _require_projection_payload_fields(value, label)
    canonical.require_const(obj["schema_version"], 1, f"{label}.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, f"{label}.profile_id")
    canonical.require_const(obj["run_id"], run_id, f"{label}.run_id")
    canonical.require_bare_digest(obj["bootstrap_digest"], f"{label}.bootstrap_digest")
    domains = obj["trust_domains"]
    if not isinstance(domains, list) or len(domains) != len(ACTIVE_TRUST_DOMAIN_IDS):
        raise CanonicalError(
            f"{label}.trust_domains: expected exactly {len(ACTIVE_TRUST_DOMAIN_IDS)} rows"
        )
    templates = {
        row["trust_domain_id"]: row for row in ACTIVE_TRUST_DOMAIN_TEMPLATES
    }
    identifiers: list[str] = []
    leaf_count = 0
    for index, candidate in enumerate(domains):
        row = canonical.require_exact_fields(
            candidate, TRUST_DOMAIN_FIELDS, f"{label}.trust_domains[{index}]"
        )
        domain = row["trust_domain_id"]
        template = templates.get(domain)
        if template is None:
            raise CanonicalError(f"{label}.trust_domains[{index}]: unknown domain")
        for field in ("root_artifact_id", "root_logical_key_id", "purposes"):
            canonical.require_const(
                row[field], template[field], f"{label}.trust_domains[{index}].{field}"
            )
        for field in ("root_der_sha256", "root_spki_sha256"):
            canonical.require_bare_digest(
                row[field], f"{label}.trust_domains[{index}].{field}"
            )
        if not isinstance(row["root_key_version_id"], str) or not row[
            "root_key_version_id"
        ].startswith(row["root_logical_key_id"] + "."):
            raise CanonicalError(
                f"{label}.trust_domains[{index}].root_key_version_id: "
                "expected root logical-key prefix"
            )
        root_version_digest = canonical.decode_base64url_segment(
            row["root_key_version_id"].split(".", 1)[1],
            f"{label}.trust_domains[{index}].root_key_version_id",
        )
        canonical.require_const(
            root_version_digest.hex(),
            row["root_spki_sha256"],
            f"{label}.trust_domains[{index}].root key-version SPKI binding",
        )
        _require_interval(row, label=f"{label}.trust_domains[{index}]")
        canonical.require_const(
            row["status"],
            "CURRENT",
            f"{label}.trust_domains[{index}].status",
        )
        leaves = row["leaf_records"]
        if not isinstance(leaves, list):
            raise CanonicalError(
                f"{label}.trust_domains[{index}].leaf_records: expected array"
            )
        leaf_order: list[tuple[str, str]] = []
        static_templates = template["static_leaf_templates"]
        if static_templates == "NONE":
            static_templates = []
        expected_leaves = {
            (item["artifact_id"], item["logical_key_id"]): item
            for item in static_templates
        }
        for leaf_index, leaf_value in enumerate(leaves):
            leaf = canonical.require_exact_fields(
                leaf_value,
                LEAF_RECORD_FIELDS,
                f"{label}.trust_domains[{index}].leaf_records[{leaf_index}]",
            )
            for field in (
                "leaf_der_sha256",
                "leaf_spki_sha256",
                "issuer_root_der_sha256",
            ):
                canonical.require_bare_digest(
                    leaf[field],
                    f"{label}.trust_domains[{index}].leaf_records[{leaf_index}].{field}",
                )
            _require_interval(
                leaf,
                label=f"{label}.trust_domains[{index}].leaf_records[{leaf_index}]",
                start_field="not_before",
                end_field="not_after",
            )
            _require_canonical_leaf(
                leaf,
                row,
                expected_leaves,
                f"{label}.trust_domains[{index}].leaf_records[{leaf_index}]",
            )
            leaf_order.append((leaf["artifact_id"], leaf["key_version_id"]))
        if leaf_order != sorted(leaf_order) or len(leaf_order) != len(set(leaf_order)):
            raise CanonicalError(
                f"{label}.trust_domains[{index}].leaf_records: not ordered unique"
            )
        if set(expected_leaves) != {
            (leaf["artifact_id"], leaf["logical_key_id"]) for leaf in leaves
        }:
            raise CanonicalError(
                f"{label}.trust_domains[{index}].leaf_records: canonical static leaf set mismatch"
            )
        leaf_count += len(leaves)
        identifiers.append(domain)
    canonical.require_ascending_unique(identifiers, f"{label}.trust_domains")
    canonical.require_const(
        identifiers,
        list(ACTIVE_TRUST_DOMAIN_IDS),
        f"{label}.trust_domains canonical domain set",
    )
    if leaf_count != INITIAL_LEAF_RECORD_CARDINALITY:
        raise CanonicalError(
            f"{label}: expected exactly {INITIAL_LEAF_RECORD_CARDINALITY} static leaf records"
        )
    obj["key_history"] = _validate_key_history(
        obj["key_history"], label=f"{label}.key_history"
    )
    bootstrap_history = [
        row
        for row in obj["key_history"]
        if row["logical_key_id"] == BOOTSTRAP_KEY_ID
    ][0]
    if canonical.instant(bootstrap_history["signing_not_after"]) > canonical.instant(
        issued_at
    ):
        raise CanonicalError(
            f"{label}.key_history: bootstrap private-use interval was not terminal "
            "before projection issuance"
        )
    if sequence == 0:
        next_projection_signers = [
            row
            for row in obj["key_history"]
            if row["logical_key_id"] == PROJECTION_KEY_ID and row["state"] == "NEXT"
        ]
        if len(next_projection_signers) != 1:
            raise CanonicalError(
                f"{label}.key_history: sequence zero must prepublish exactly one "
                "NEXT trust-projection signer"
            )
    final = obj["final_teardown_publication"]
    if final != "NONE":
        _validate_final_teardown(
            final,
            key_history=obj["key_history"],
            issued_at=issued_at,
            expires_at=expires_at,
            label=f"{label}.final_teardown_publication",
        )
    if sequence == 0 and final != "NONE":
        raise CanonicalError(f"{label}: sequence zero cannot be a final teardown projection")
    return obj


def _require_projection_payload_fields(value: Any, label: str) -> dict[str, Any]:
    return canonical.require_exact_fields(value, PROJECTION_PAYLOAD_FIELDS, label)


def _require_canonical_leaf(
    leaf: dict[str, Any],
    root: dict[str, Any],
    expected_leaves: dict[tuple[str, str], dict[str, Any]],
    label: str,
) -> None:
    leaf_template = expected_leaves.get((leaf["artifact_id"], leaf["logical_key_id"]))
    if leaf_template is None:
        raise CanonicalError(f"{label}: not a canonical static leaf")
    canonical.require_const(leaf["purpose"], leaf_template["purpose"], f"{label}.purpose")
    canonical.require_const(
        leaf["issuer_root_der_sha256"], root["root_der_sha256"], f"{label} issuer root"
    )
    canonical.require_const(leaf["status"], "CURRENT", f"{label}.status")
    if not isinstance(leaf["key_version_id"], str) or not leaf[
        "key_version_id"
    ].startswith(leaf["logical_key_id"] + "."):
        raise CanonicalError(f"{label}: key-version logical-key binding")
    leaf_version_digest = canonical.decode_base64url_segment(
        leaf["key_version_id"].split(".", 1)[1], f"{label}.key_version_id"
    )
    canonical.require_const(
        leaf_version_digest.hex(), leaf["leaf_spki_sha256"], f"{label} key-version SPKI binding"
    )
    if not (
        canonical.instant(root["valid_from"])
        <= canonical.instant(leaf["not_before"])
        < canonical.instant(leaf["not_after"])
        <= canonical.instant(root["valid_until"])
    ):
        raise CanonicalError(f"{label}: leaf validity is outside its root interval")


def _validate_final_teardown(
    final: Any,
    *,
    key_history: list[dict[str, Any]],
    issued_at: str,
    expires_at: str,
    label: str,
) -> None:
    rules = _PROJECTION["final_teardown_publication"]
    obj = canonical.require_exact_fields(
        final, tuple(rules["final_projection_exact_fields"]), label
    )
    canonical.require_const(
        canonical.require_rfc3339_utc(obj["teardown_at"], f"{label}.teardown_at"),
        issued_at,
        f"{label}.teardown_at",
    )
    canonical.require_const(
        canonical.instant(expires_at) - canonical.instant(issued_at),
        744 * 3600,
        f"{label} 31-day validity",
    )
    for field in ("final_pid_status_snapshot_digest", "final_trusted_time_anchor_digest"):
        canonical.require_bare_digest(obj[field], f"{label}.{field}")
    status_rows = obj["final_status_list_digests"]
    if not isinstance(status_rows, list) or not status_rows:
        raise CanonicalError(f"{label}.final_status_list_digests: expected a non-empty array")
    status_order: list[tuple[str, str]] = []
    for index, candidate in enumerate(status_rows):
        status = canonical.require_exact_fields(
            candidate,
            tuple(rules["final_status_list_digest_row_exact_fields"]),
            f"{label}.final_status_list_digests[{index}]",
        )
        if not isinstance(status["status_type"], str) or not status["status_type"]:
            raise CanonicalError(f"{label}.final_status_list_digests[{index}].status_type")
        if not isinstance(status["list_uri"], str) or not status["list_uri"]:
            raise CanonicalError(f"{label}.final_status_list_digests[{index}].list_uri")
        canonical.require_bare_digest(
            status["compact_jwt_sha256"],
            f"{label}.final_status_list_digests[{index}].compact_jwt_sha256",
        )
        status_order.append((status["status_type"], status["list_uri"]))
    if status_order != sorted(status_order) or len(status_order) != len(set(status_order)):
        raise CanonicalError(f"{label}.final_status_list_digests: not ordered unique")
    canonical.require_const(
        {status_type for status_type, _uri in status_order},
        set(FINAL_STATUS_TYPES),
        f"{label} final status-type coverage",
    )
    required_final_signers = {
        "ka-status-signer",
        "pid-status-signer",
        "poa-status-signer",
        "trust-projection-signer",
        "trusted-time-signer",
        "wia-status-signer",
    }
    current_final_signers = {
        row["logical_key_id"] for row in key_history if row["state"] == "CURRENT"
    }
    if not required_final_signers.issubset(current_final_signers):
        raise CanonicalError(
            f"{label}: final status, trust and time signers are not CURRENT through teardown expiry"
        )
    for signer in required_final_signers:
        signer_row = next(
            row
            for row in key_history
            if row["logical_key_id"] == signer and row["state"] == "CURRENT"
        )
        if not (
            canonical.instant(signer_row["valid_from"])
            <= canonical.instant(issued_at)
            < canonical.instant(expires_at)
            <= canonical.instant(signer_row["valid_until"])
        ):
            raise CanonicalError(
                f"{label}: {signer!r} public verification interval does not cover final expiry"
            )


def _validate_projection_bootstrap_binding(
    projection: dict[str, Any],
    *,
    bootstrap_compact_jws: str,
    bootstrap: dict[str, Any],
) -> None:
    nested = projection["payload"]
    canonical.require_const(
        nested["bootstrap_digest"],
        canonical.sha256_hex(bootstrap_compact_jws.encode("ascii")),
        "trust capsule initial projection payload.bootstrap_digest",
    )
    roots = {
        row["trust_domain_id"]: row for row in bootstrap["trust_roots"]
    }
    for domain in nested["trust_domains"]:
        root = roots[domain["trust_domain_id"]]
        for field in BOOTSTRAP_TRUST_ROOT_FIELDS:
            canonical.require_const(
                domain[field],
                root[field],
                f"trust capsule initial projection root projection {field}",
            )


def _require_interval(
    row: dict[str, Any],
    *,
    label: str,
    start_field: str = "valid_from",
    end_field: str = "valid_until",
) -> None:
    start = canonical.instant(
        canonical.require_rfc3339_utc(row[start_field], f"{label}.{start_field}")
    )
    end = canonical.instant(
        canonical.require_rfc3339_utc(row[end_field], f"{label}.{end_field}")
    )
    if end <= start:
        raise CanonicalError(f"{label}: validity interval is empty or reversed")
