"""Bounded one-use bootstrap transition machine from the pinned task table."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
import base64
import hashlib
import json
import re
from typing import Any

from .common import PolicyError, load_profile
from .obligations import BOOTSTRAP_CONDITIONS, BOOTSTRAP_ROWS, ExecutableCondition, row_conditions
from .bootstrap_condition_specs import (
    BootstrapObservation,
    positive_bootstrap_observation,
    register_wire_conditions,
)


class Lifecycle(str, Enum):
    L0_NEW_RUN = "L0_NEW_RUN"
    L1_INITIAL_MATERIAL = "L1_INITIAL_MATERIAL"
    L2_GENESIS_STAGED = "L2_GENESIS_STAGED"
    L3_BOOTSTRAP_SIGNED = "L3_BOOTSTRAP_SIGNED"
    L4_BOOTSTRAP_STORED = "L4_BOOTSTRAP_STORED"
    L5_BOOTSTRAP_TERMINAL = "L5_BOOTSTRAP_TERMINAL"
    L6_SUCCESSOR_STAGED = "L6_SUCCESSOR_STAGED"
    L7_PROJECTION_PREPARED = "L7_PROJECTION_PREPARED"
    L8_PROJECTION_ISSUED = "L8_PROJECTION_ISSUED"
    L9_DIGESTS_EMBEDDED = "L9_DIGESTS_EMBEDDED"
    L10_CLIENTS_BUILT = "L10_CLIENTS_BUILT"
    L11_RELEASE_BOUND = "L11_RELEASE_BOUND"


class Horizon(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    VERIFIED_INPUT_ONLY = "VERIFIED_INPUT_ONLY"
    VERIFIED_ACTIVE = "VERIFIED_ACTIVE"


class Publication(str, Enum):
    NOT_PUBLISHED = "NOT_PUBLISHED"
    INITIAL_EXACT_BYTES_PUBLISHED = "INITIAL_EXACT_BYTES_PUBLISHED"
    FIRST_SUCCESSOR_PUBLISHED = "FIRST_SUCCESSOR_PUBLISHED"


class Disposition(str, Enum):
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    REJECTED_RESEED_REQUIRED = "REJECTED_RESEED_REQUIRED"


class Event(str, Enum):
    GENERATE_INITIAL_CURRENT_MATERIAL = "GENERATE_INITIAL_CURRENT_MATERIAL"
    GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS = "GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS"
    SIGN_BOOTSTRAP = "SIGN_BOOTSTRAP"
    DURABLY_STORE_BOOTSTRAP = "DURABLY_STORE_BOOTSTRAP"
    DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW = "DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW"
    GENERATE_AND_STAGE_TRUST_SUCCESSOR = "GENERATE_AND_STAGE_TRUST_SUCCESSOR"
    PREPARE_INITIAL_PROJECTION = "PREPARE_INITIAL_PROJECTION"
    SIGN_AND_ISSUE_INITIAL_PROJECTION = "SIGN_AND_ISSUE_INITIAL_PROJECTION"
    VERIFY_SIGNED_HORIZON_INPUT = "VERIFY_SIGNED_HORIZON_INPUT"
    ACTIVATE_ACCEPTED_RUN_CONTEXT = "ACTIVATE_ACCEPTED_RUN_CONTEXT"
    EMBED_BUILD_DIGESTS = "EMBED_BUILD_DIGESTS"
    BUILD_CLIENTS_AND_DISTRIBUTABLES = "BUILD_CLIENTS_AND_DISTRIBUTABLES"
    BIND_RELEASE_MANIFEST = "BIND_RELEASE_MANIFEST"
    PUBLISH_INITIAL_GENESIS = "PUBLISH_INITIAL_GENESIS"
    PUBLISH_FIRST_SUCCESSOR = "PUBLISH_FIRST_SUCCESSOR"
    PUBLISH_SUBSEQUENT_CURRENT_HEAD = "PUBLISH_SUBSEQUENT_CURRENT_HEAD"
    ACCEPT_TRAFFIC = "ACCEPT_TRAFFIC"
    ISSUE_CREDENTIAL = "ISSUE_CREDENTIAL"
    CONSUMER_ACCEPT = "CONSUMER_ACCEPT"
    DETECT_MISSED_PRE_RUN_DEADLINE = "DETECT_MISSED_PRE_RUN_DEADLINE"
    RESEED_NEW_RUN = "RESEED_NEW_RUN"
    ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT = "ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT"


ARTIFACTS = (
    "PROJECTION_RP_REGISTRY",
    "STATUS_PID_PAIR_SNAPSHOT",
    "TRUSTED_TIME_SIGNED_ANCHOR",
)
LIFECYCLE_ORDER = {item: index for index, item in enumerate(Lifecycle)}
DEADLINES = frozenset(
    {
        "GENESIS_NOT_STAGED_BEFORE_BOOTSTRAP_SIGNATURE",
        "BOOTSTRAP_NOT_SIGNED_DURING_GENERATED_AT_SECOND",
        "BOOTSTRAP_NOT_STORED_BEFORE_DESTRUCTION",
        "BOOTSTRAP_KEY_NOT_DESTROYED_RETIRED_BEFORE_RUN_START",
        "TRUST_SUCCESSOR_NOT_STAGED_BEFORE_RUN_START",
        "INITIAL_PROJECTION_NOT_PREPARED_BEFORE_RUN_START",
        "INITIAL_PROJECTION_NOT_SIGNED_ISSUED_DURING_RUN_START_SECOND",
    }
)


BOOTSTRAP_EVIDENCE_FIELDS: dict[str, frozenset[str]] = {
    "1": frozenset(("complete_key_history_coverage", "one_current_each", "zero_next_each", "only_current_bound_certificates")),
    "2": frozenset(("three_exact_artifacts", "immutable_compact_jws", "durably_staged", "issued_at_run_start", "expires_run_start_plus_24h", "signers_current_through_run_start")),
    "3": frozenset(("bootstrap_compact_jws", "signature_time")),
    "4": frozenset(("exact_signed_bytes_durably_stored",)),
    "5": frozenset(("strictly_after_generated_at", "strictly_before_run_start", "atomic_transition", "private_key_destroyed", "signing_not_after_equals_destruction", "row_retired_validation_only", "zero_current", "zero_next", "public_row_retained")),
    "5A": frozenset(("attempt_kind",)),
    "6": frozenset(("strictly_before_run_start", "trust_projection_successor", "public_row_staged", "only_next_across_coverage", "cutover_run_start_plus_24h")),
    "7": frozenset(("before_run_start", "carries_bootstrap_digest", "carries_terminal_bootstrap_row", "carries_current_and_next_trust_rows")),
    "8": frozenset(("signature_during_run_start_second", "issued_at_exact_run_start", "expires_run_start_plus_24h")),
    "9A": frozenset(("teardown", "machine_triples", "no_local_rewrite", "initial_projection_signature_present")),
    "9B": frozenset(("accepted_context", "signed_horizon", "bootstrap_compact_jws", "initial_projection_compact_jws", "transport_lock")),
    "10": frozenset(("bootstrap_compact_jws", "bootstrap_signer_spki_sha256", "initial_trust_projection_jws_sha256", "transport_tls_root_der", "formulas_match")),
    "11": frozenset(("exact_inputs_embedded",)),
    "12": frozenset(("trust_bootstrap_digest_exact", "initial_trust_projection_digest_exact", "lowercase_sha256_formulas")),
    "13": frozenset(("time_at_or_after_run_start", "exact_projection_signature", "bytes_equal_prestaged", "prior_public_activity")),
    "14": frozenset(("published_by_run_start_plus_15m",)),
    "15": frozenset(("time_at_or_after_run_start", "exact_initial_projection", "artifact_specific_rules")),
    "16": frozenset(("time_at_or_after_run_start", "exact_initial_projection_signature")),
    "17": frozenset(("time_at_or_after_run_start", "exact_initial_projection_signature")),
    "18": frozenset(("time_at_or_after_run_start", "exact_initial_projection_signature")),
    "19": frozenset(("deadline",)),
    "20": frozenset(("run_id", "generated_at", "run_start", "expires_at", "reseed_observed_at")),
    "21": frozenset(),
}
if tuple(BOOTSTRAP_EVIDENCE_FIELDS) != BOOTSTRAP_ROWS:
    raise RuntimeError("bootstrap evidence row inventory drifted from obligations")

BOOTSTRAP_REMOVED_SUMMARIES: dict[str, frozenset[str]] = {
    "3": frozenset(("profile_contract", "exact_top_level_fields", "trust_roots_contract", "key_history_contract", "genesis_digest_contract", "closed_structures", "signed_during_generated_at_second", "before_client_build", "timestamp_order", "gap_at_most_15m", "canonical_encoding")),
    "5": frozenset(("durable_storage_complete", "destruction_before_run_start")),
    "7": frozenset(("after_bootstrap_terminal", "after_next_staging")),
    "8": frozenset(("payload_exactly_prepared",)),
    "9A": frozenset(("immutable_utc_seconds_triple", "strict_timestamp_order", "gap_at_most_15m", "teardown_equals_expires_at", "duration_gt_24h", "duration_at_most_30d", "all_machine_literals_equal", "triple_encoding", "timestamp_order", "preparation_gap_seconds", "duration_seconds", "duration_ceiling_seconds")),
    "10": frozenset(("bootstrap_exists",)),
    "11": frozenset(("bootstrap_preceded_build",)),
    "13": frozenset(("active_horizon", "no_prior_public_activity")),
    "15": frozenset(("active_horizon",)),
    "16": frozenset(("accepted_active_horizon",)),
    "17": frozenset(("accepted_active_horizon",)),
    "18": frozenset(("accepted_active_horizon",)),
    "19": frozenset(("pre_run_state",)),
    "20": frozenset(("new_signed_triple", "not_reused", "not_backdated", "same_run")),
}

# Optional facts that the Plan expressly leaves outside the named row's guard.
# They are schema-admitted observations, but no predicate may read them.
BOOTSTRAP_IGNORED_OBSERVATIONS: dict[str, frozenset[str]] = {
    "4": frozenset(("storage_and_destruction_same_transaction",)),
    "8": frozenset(("intra_second_order",)),
}


@dataclass(frozen=True)
class State:
    lifecycle: Lifecycle = Lifecycle.L0_NEW_RUN
    horizon: Horizon = Horizon.UNVERIFIED
    publication: dict[str, Publication] = field(
        default_factory=lambda: {name: Publication.NOT_PUBLISHED for name in ARTIFACTS}
    )
    disposition: Disposition = Disposition.ACTIVE
    run_id: str = "run-a"
    generated_at: str = "2026-08-01T23:55:00Z"
    run_start: str = "2026-08-02T00:00:00Z"
    expires_at: str = "2026-09-01T00:00:00Z"


@dataclass(frozen=True)
class Transition:
    state: State
    row: str
    accepted: bool
    reason: str


def _refuse(state: State, row: str, detail: str) -> Transition:
    return Transition(state, row, False, f"BOOTSTRAP-{row}: {detail}")


def _accept(state: State, row: str, **changes: Any) -> Transition:
    return Transition(replace(state, **changes), row, True, f"BOOTSTRAP-{row}: accepted")


def _evidence_schema_refusal(
    state: State, row: str, evidence: dict[str, Any]
) -> Transition | None:
    required = BOOTSTRAP_EVIDENCE_FIELDS[row]
    accepted = required | BOOTSTRAP_IGNORED_OBSERVATIONS.get(row, frozenset())
    unknown = sorted(set(evidence) - accepted)
    if unknown:
        return _refuse(state, row, "unknown evidence field(s): " + ", ".join(unknown))
    return None


def positive_contract_holds(row: str, evidence: dict[str, Any]) -> bool:
    """Return whether the row's required positive evidence is present."""

    return BOOTSTRAP_EVIDENCE_FIELDS[row] <= set(evidence)


def _positive_contract_refusal(
    state: State, row: str, evidence: dict[str, Any]
) -> Transition | None:
    """Own an incomplete positive guard outside the condition registry."""

    if not positive_contract_holds(row, evidence):
        missing = sorted(BOOTSTRAP_EVIDENCE_FIELDS[row] - set(evidence))
        return _refuse(
            state,
            row,
            "row positive contract missing evidence field(s): "
            + ", ".join(missing),
        )
    return None


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _point_add(left: tuple[int, int] | None, right: tuple[int, int] | None) -> tuple[int, int] | None:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P)
    slope %= _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    return x3, (slope * (x1 - x3) - y1) % _P256_P


def _point_mul(scalar: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result = None
    addend: tuple[int, int] | None = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    if not isinstance(value, str) or "=" in value or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("noncanonical base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _fixture_spki_sha256() -> str:
    x, y = _P256_G
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    return hashlib.sha256(prefix + x.to_bytes(32, "big") + y.to_bytes(32, "big")).hexdigest()


def _sign_compact(envelope: dict[str, Any]) -> str:
    header = {"alg": "ES256", "kid": "synthetic-run-bootstrap-signer.fixture"}
    protected = _b64(_canonical(header))
    payload = _b64(_canonical(envelope))
    signing_input = f"{protected}.{payload}".encode("ascii")
    digest = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
    # Fixed k is confined to this explicitly non-deployable policy-oracle fixture.
    k = 2
    point = _point_mul(k, _P256_G)
    assert point is not None
    r = point[0] % _P256_N
    s = (pow(k, -1, _P256_N) * (digest + r)) % _P256_N
    return f"{protected}.{payload}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _decode_and_verify_compact(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, str) or value.count(".") != 2:
        return None
    protected, payload, encoded_signature = value.split(".")
    try:
        header_bytes = _unb64(protected)
        payload_bytes = _unb64(payload)
        signature = _unb64(encoded_signature)
        header = json.loads(header_bytes)
        envelope = json.loads(payload_bytes)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None
    if (
        header != {"alg": "ES256", "kid": "synthetic-run-bootstrap-signer.fixture"}
        or header_bytes != _canonical(header)
        or payload_bytes != _canonical(envelope)
        or len(signature) != 64
    ):
        return None
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        return None
    digest = int.from_bytes(
        hashlib.sha256(f"{protected}.{payload}".encode("ascii")).digest(), "big"
    )
    w = pow(s, -1, _P256_N)
    point = _point_add(_point_mul(digest * w % _P256_N, _P256_G), _point_mul(r * w % _P256_N, _P256_G))
    if point is None or point[0] % _P256_N != r:
        return None
    return envelope if isinstance(envelope, dict) else None


def resign_bootstrap_fixture(compact_jws: str, mutate: Any) -> str:
    """Test helper: mutate concrete payload bytes and produce a valid attack JWS."""

    parts = compact_jws.split(".")
    envelope = json.loads(_unb64(parts[1]))
    mutate(envelope)
    return _sign_compact(envelope)


def _positive_bootstrap(state: State) -> dict[str, Any]:
    profile = load_profile()
    contract = profile["trust_and_status"]["synthetic_run_bootstrap"]
    templates = profile["trust_and_status"]["trust_projection_payload"][
        "active_trust_domain_templates"
    ]
    fixture_spki = _fixture_spki_sha256()
    x = _b64(_P256_G[0].to_bytes(32, "big"))
    y = _b64(_P256_G[1].to_bytes(32, "big"))
    bindings: dict[str, list[str]] = {}
    for binding in profile["key_management"]["artefact_key_bindings"]:
        bindings.setdefault(binding["key_id"], []).append(binding["artefact_id"])
    key_history = []
    for item in profile["key_management"]["key_catalog"]:
        if item["key_class"] in {"native_ios_distribution", "hmac_sha256"}:
            continue
        logical_key_id = item["key_id"]
        if item["key_class"] == "online_c2sp_cosigner_ed25519":
            public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(b"\x01" * 32)}
            algorithm = "EdDSA"
        else:
            public_jwk = {"kty": "EC", "crv": "P-256", "x": x, "y": y}
            algorithm = "ES256"
        key_history.append(
            {
                "logical_key_id": logical_key_id,
                "key_version_id": logical_key_id + ".fixture",
                "artifact_ids": sorted(bindings.get(logical_key_id, [])),
                "purpose": item["purpose"],
                "algorithm": algorithm,
                "public_jwk": public_jwk,
                "spki_sha256": fixture_spki,
                "certificate_der_sha256": "1" * 64 if logical_key_id in {template["root_logical_key_id"] for template in templates} else "NONE",
                "valid_from": state.generated_at,
                "valid_until": state.expires_at,
                "signing_not_before": state.generated_at,
                "signing_not_after": state.expires_at,
                "state": "CURRENT",
                "activation_sequence": 1,
            }
        )
    key_history.sort(key=lambda row: (row["logical_key_id"], row["activation_sequence"]))
    history_by_key = {row["logical_key_id"]: row for row in key_history}
    roots = []
    for template in templates:
        history = history_by_key[template["root_logical_key_id"]]
        roots.append(
            {
                "trust_domain_id": template["trust_domain_id"],
                "root_artifact_id": template["root_artifact_id"],
                "root_logical_key_id": template["root_logical_key_id"],
                "root_key_version_id": history["key_version_id"],
                "root_der_sha256": history["certificate_der_sha256"],
                "root_spki_sha256": history["spki_sha256"],
                "purposes": template["purposes"],
                "status": "CURRENT",
                "valid_from": state.run_start,
                "valid_until": state.expires_at,
            }
        )
    roots.sort(key=lambda row: row["trust_domain_id"])
    payload = {
        "schema_version": profile["schema_version"],
        "profile_id": contract["profile_id"],
        "execution_overlay": profile["execution_overlay"],
        "run_id": state.run_id,
        "generated_at": state.generated_at,
        "run_start": state.run_start,
        "expires_at": state.expires_at,
        "bootstrap_signer_spki_sha256": fixture_spki,
        "initial_trust_projection_signer_key_version_id": "trust-projection-signer.fixture",
        "trust_roots": roots,
        "key_history": key_history,
        "initial_monotonic_chain_genesis_digests": {
            artifact: "4" * 64 for artifact in ARTIFACTS
        },
    }
    return {
        "artifact_id": contract["artifact_id"],
        "signer_logical_key_id": contract["signer_logical_key_id"],
        "signature_algorithm": contract["signature_algorithm"],
        "serialization": contract["serialization"],
        "payload": payload,
    }


register_wire_conditions(
    sign_envelope=_sign_compact,
    positive_envelope=_positive_bootstrap,
    verify_and_decode=_decode_and_verify_compact,
)
BOOTSTRAP_EVIDENCE_FIELDS = {
    row: frozenset(positive_bootstrap_observation(row, State()))
    for row in BOOTSTRAP_ROWS
}


def _failed_condition(
    row: str, state: State, evidence: dict[str, Any], artifact: str | None
) -> ExecutableCondition | None:
    conditions = row_conditions("BOOTSTRAP", row)
    if tuple(item.identifier.rsplit("-", 1)[-1] for item in conditions) != BOOTSTRAP_CONDITIONS[row]:
        raise RuntimeError(f"bootstrap row {row} executable condition order drifted")
    observation = BootstrapObservation(state, evidence, artifact)
    for condition in conditions:
        try:
            holds = condition.predicate(observation)
        except (KeyError, IndexError, TypeError, ValueError, PolicyError):
            holds = False
        if not holds:
            return condition
    return None


def validate_condition_context(
    row: str, context: BootstrapObservation
) -> None:
    failure = _failed_condition(
        row, context.state, context.evidence, context.artifact
    )
    if failure is not None:
        raise PolicyError(failure.identifier, failure.refusal_reason)


def _condition_result(
    state: State,
    condition: ExecutableCondition,
    *,
    reject: bool = False,
    reseed: bool = False,
) -> Transition:
    next_state = state
    if reject:
        disposition = Disposition.REJECTED_RESEED_REQUIRED if reseed else Disposition.REJECTED
        next_state = replace(state, disposition=disposition)
    return Transition(
        next_state,
        condition.identifier,
        False,
        f"{condition.identifier}: {condition.refusal_reason}",
    )


def _guard(
    row: str, state: State, evidence: dict[str, Any], artifact: str | None
) -> Transition | ExecutableCondition | None:
    if refusal := _evidence_schema_refusal(state, row, evidence):
        return refusal
    if refusal := _positive_contract_refusal(state, row, evidence):
        return refusal
    return _failed_condition(row, state, evidence, artifact)


def transition(
    state: State,
    event: Event | str,
    evidence: dict[str, Any] | None = None,
    *,
    artifact: str | None = None,
) -> Transition:
    """Apply one pinned transition; every guard decision comes from its predicates."""

    evidence = evidence or {}
    try:
        event = Event(event)
    except ValueError:
        return _refuse(state, "21-INFERRED-CLOSURE", "event is outside the closed set")

    if event is Event.ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT and LIFECYCLE_ORDER[state.lifecycle] >= LIFECYCLE_ORDER[Lifecycle.L3_BOOTSTRAP_SIGNED]:
        result = _guard("5A", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is None:
            return _refuse(state, "5A", "no prohibited post-signature operation was observed")
        return _condition_result(state, result)

    if state.disposition is not Disposition.ACTIVE:
        if event is Event.RESEED_NEW_RUN and state.disposition is Disposition.REJECTED_RESEED_REQUIRED:
            result = _guard("20", state, evidence, artifact)
            if isinstance(result, Transition):
                return result
            if result is not None:
                return _condition_result(state, result)
            triple = evidence["signed_triple"]
            return _accept(
                State(
                    run_id=evidence["new_run_id"],
                    generated_at=triple[0],
                    run_start=triple[1],
                    expires_at=triple[2],
                ),
                "20",
            )
        return _refuse(state, "21-INFERRED-CLOSURE", "rejected disposition is terminal")

    routes = {
        (Event.GENERATE_INITIAL_CURRENT_MATERIAL, Lifecycle.L0_NEW_RUN): ("1", {"lifecycle": Lifecycle.L1_INITIAL_MATERIAL}),
        (Event.GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS, Lifecycle.L1_INITIAL_MATERIAL): ("2", {"lifecycle": Lifecycle.L2_GENESIS_STAGED}),
        (Event.SIGN_BOOTSTRAP, Lifecycle.L2_GENESIS_STAGED): ("3", {"lifecycle": Lifecycle.L3_BOOTSTRAP_SIGNED}),
        (Event.DURABLY_STORE_BOOTSTRAP, Lifecycle.L3_BOOTSTRAP_SIGNED): ("4", {"lifecycle": Lifecycle.L4_BOOTSTRAP_STORED}),
        (Event.DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW, Lifecycle.L4_BOOTSTRAP_STORED): ("5", {"lifecycle": Lifecycle.L5_BOOTSTRAP_TERMINAL}),
        (Event.GENERATE_AND_STAGE_TRUST_SUCCESSOR, Lifecycle.L5_BOOTSTRAP_TERMINAL): ("6", {"lifecycle": Lifecycle.L6_SUCCESSOR_STAGED}),
        (Event.PREPARE_INITIAL_PROJECTION, Lifecycle.L6_SUCCESSOR_STAGED): ("7", {"lifecycle": Lifecycle.L7_PROJECTION_PREPARED}),
        (Event.SIGN_AND_ISSUE_INITIAL_PROJECTION, Lifecycle.L7_PROJECTION_PREPARED): ("8", {"lifecycle": Lifecycle.L8_PROJECTION_ISSUED, "horizon": Horizon.UNVERIFIED}),
        (Event.EMBED_BUILD_DIGESTS, Lifecycle.L8_PROJECTION_ISSUED): ("10", {"lifecycle": Lifecycle.L9_DIGESTS_EMBEDDED}),
        (Event.BUILD_CLIENTS_AND_DISTRIBUTABLES, Lifecycle.L9_DIGESTS_EMBEDDED): ("11", {"lifecycle": Lifecycle.L10_CLIENTS_BUILT}),
        (Event.BIND_RELEASE_MANIFEST, Lifecycle.L10_CLIENTS_BUILT): ("12", {"lifecycle": Lifecycle.L11_RELEASE_BOUND}),
    }
    route = routes.get((event, state.lifecycle))
    if route is not None:
        row, changes = route
        result = _guard(row, state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            reseed = row in {"8"} or (row == "3" and result.identifier.rsplit("-", 1)[-1] in {"signature_outside_generated_at_second", "timestamp_order_invalid", "preparation_gap_over_15m"})
            return _condition_result(state, result, reject=reseed, reseed=reseed)
        return _accept(state, row, **changes)

    if event is Event.VERIFY_SIGNED_HORIZON_INPUT and LIFECYCLE_ORDER[state.lifecycle] >= LIFECYCLE_ORDER[Lifecycle.L8_PROJECTION_ISSUED] and state.horizon is Horizon.UNVERIFIED:
        result = _guard("9A", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            reseed_names = {"non_rfc3339_utc_seconds_triple", "invalid_timestamp_order", "preparation_gap_over_15m", "duration_not_over_24h", "duration_over_30d"}
            reseed = result.identifier.rsplit("-", 1)[-1] in reseed_names
            return _condition_result(state, result, reject=reseed, reseed=reseed)
        return _accept(state, "9A", horizon=Horizon.VERIFIED_INPUT_ONLY)

    if event is Event.ACTIVATE_ACCEPTED_RUN_CONTEXT and state.horizon is Horizon.VERIFIED_INPUT_ONLY:
        result = _guard("9B", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            return _condition_result(state, result)
        return _refuse(state, "9B-RECORDED", "activation is owned by BGOW-001.50 and not graded here")

    if event is Event.PUBLISH_INITIAL_GENESIS and LIFECYCLE_ORDER[state.lifecycle] >= LIFECYCLE_ORDER[Lifecycle.L8_PROJECTION_ISSUED]:
        result = _guard("13", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            rejecting = {"publication_before_run_start", "mutated_prestaged_bytes", "prior_traffic", "prior_credential_issuance", "prior_current_head_publication", "prior_consumer_acceptance"}
            return _condition_result(state, result, reject=result.identifier.rsplit("-", 1)[-1] in rejecting)
        publication = dict(state.publication)
        publication[artifact] = Publication.INITIAL_EXACT_BYTES_PUBLISHED
        return _accept(state, "13", publication=publication)

    if event is Event.PUBLISH_FIRST_SUCCESSOR and artifact in ARTIFACTS and state.publication.get(artifact) is Publication.INITIAL_EXACT_BYTES_PUBLISHED:
        result = _guard("14", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            return _condition_result(state, result, reject=True)
        publication = dict(state.publication)
        publication[artifact] = Publication.FIRST_SUCCESSOR_PUBLISHED
        return _accept(state, "14", publication=publication)

    if event is Event.PUBLISH_SUBSEQUENT_CURRENT_HEAD and LIFECYCLE_ORDER[state.lifecycle] >= LIFECYCLE_ORDER[Lifecycle.L8_PROJECTION_ISSUED]:
        result = _guard("15", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            return _condition_result(state, result)
        return _accept(state, "15")

    public_events = {Event.ACCEPT_TRAFFIC: "16", Event.ISSUE_CREDENTIAL: "17", Event.CONSUMER_ACCEPT: "18"}
    if event in public_events and LIFECYCLE_ORDER[state.lifecycle] >= LIFECYCLE_ORDER[Lifecycle.L8_PROJECTION_ISSUED]:
        row = public_events[event]
        result = _guard(row, state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is not None:
            return _condition_result(state, result)
        return _accept(state, row)

    if event is Event.DETECT_MISSED_PRE_RUN_DEADLINE:
        result = _guard("19", state, evidence, artifact)
        if isinstance(result, Transition):
            return result
        if result is None:
            return _refuse(state, "19", "no finite pre-run deadline was missed")
        return _condition_result(state, result, reject=True, reseed=True)

    return _refuse(state, "21-INFERRED-CLOSURE", "listed event used in an unlisted state")


def positive_evidence(row: str, state: State | None = None) -> dict[str, Any]:
    """Task-local positive guard facts, intentionally not runtime evidence."""

    state = state or State()
    return positive_bootstrap_observation(row, state)
