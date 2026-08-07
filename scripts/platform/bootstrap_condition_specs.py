"""Executable bootstrap condition predicates and concrete isolated cases."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import timedelta
from functools import lru_cache
import base64
import json
from types import SimpleNamespace
from typing import Any, Callable

from .common import instant
from .obligations import ExecutableCondition, register_condition


@dataclass(frozen=True)
class BootstrapObservation:
    state: Any
    evidence: dict[str, Any]
    artifact: str | None = None


Value = Any | Callable[[Any], Any]
Comparator = Callable[[Any, Any, Any], bool]


def _value(value: Value, state: Any) -> Any:
    return value(state) if callable(value) else deepcopy(value)


def _equal(actual: Any, expected: Any, _state: Any) -> bool:
    return actual == expected


def _instant_lt(actual: Any, expected: Any, _state: Any) -> bool:
    return instant(actual, "BOOTSTRAP-CONDITION") < instant(
        expected, "BOOTSTRAP-CONDITION"
    )


def _instant_gt(actual: Any, expected: Any, _state: Any) -> bool:
    return instant(actual, "BOOTSTRAP-CONDITION") > instant(
        expected, "BOOTSTRAP-CONDITION"
    )


def _instant_ge(actual: Any, expected: Any, _state: Any) -> bool:
    return instant(actual, "BOOTSTRAP-CONDITION") >= instant(
        expected, "BOOTSTRAP-CONDITION"
    )


def _instant_during_second(actual: Any, expected: Any, _state: Any) -> bool:
    observed = instant(actual, "BOOTSTRAP-CONDITION")
    start = instant(expected, "BOOTSTRAP-CONDITION")
    return start <= observed < start + timedelta(seconds=1)


def _number_le(actual: Any, expected: Any, _state: Any) -> bool:
    return actual <= expected


def _changed(context: BootstrapObservation, field: str, value: Value) -> BootstrapObservation:
    evidence = deepcopy(context.evidence)
    evidence[field] = _value(value, context.state)
    return BootstrapObservation(context.state, evidence, context.artifact)


def _state_changed(context: BootstrapObservation, **changes: Any) -> BootstrapObservation:
    return BootstrapObservation(replace(context.state, **changes), deepcopy(context.evidence), context.artifact)


def _register_value(
    row: str,
    name: str,
    field: str,
    good: Value,
    bad: Value,
    comparator: Comparator,
) -> None:
    def predicate(context: BootstrapObservation) -> bool:
        return comparator(
            context.evidence.get(field), _value(good, context.state), context.state
        )

    register_condition(
        ExecutableCondition(
            identifier=f"BOOTSTRAP-{row}-{name}",
            table="BOOTSTRAP",
            row=row,
            predicate=predicate,
            refusal_reason=name,
            failing_case=lambda context: _changed(context, field, bad),
        )
    )


_POSITIVE_BUILDERS: dict[str, list[tuple[str, Value]]] = {}


def _add(
    row: str,
    name: str,
    field: str,
    good: Value,
    bad: Value,
    *,
    comparator: Comparator = _equal,
) -> None:
    _POSITIVE_BUILDERS.setdefault(row, []).append((field, good))
    _register_value(row, name, field, good, bad, comparator)


def _register_context(
    row: str,
    name: str,
    predicate: Callable[[BootstrapObservation], bool],
    case: Callable[[BootstrapObservation], BootstrapObservation],
) -> None:
    register_condition(
        ExecutableCondition(
            identifier=f"BOOTSTRAP-{row}-{name}",
            table="BOOTSTRAP",
            row=row,
            predicate=predicate,
            refusal_reason=name,
            failing_case=case,
        )
    )


def _plus(value: str, **delta: int) -> str:
    return (instant(value, "BOOTSTRAP-CONDITION") + timedelta(**delta)).isoformat().replace("+00:00", "Z")


def _is_rfc3339_utc_seconds(value: Any) -> bool:
    try:
        instant(value, "BOOTSTRAP-CONDITION")
    except (TypeError, ValueError):
        return False
    return True


def _signed_instants(context: BootstrapObservation):
    try:
        return (
            instant(context.state.generated_at, "BOOTSTRAP-9A"),
            instant(context.state.run_start, "BOOTSTRAP-9A"),
            instant(context.state.expires_at, "BOOTSTRAP-9A"),
        )
    except (TypeError, ValueError):
        return None


def _strict_timestamp_order(context: BootstrapObservation) -> bool:
    values = _signed_instants(context)
    return values is None or values[0] < values[1] < values[2]


def _preparation_gap_at_most_15m(context: BootstrapObservation) -> bool:
    values = _signed_instants(context)
    return values is None or values[1] - values[0] <= timedelta(minutes=15)


def _duration_over_24h(context: BootstrapObservation) -> bool:
    values = _signed_instants(context)
    return values is None or values[2] - values[1] > timedelta(hours=24)


def _duration_at_most_30d(context: BootstrapObservation) -> bool:
    values = _signed_instants(context)
    return values is None or values[2] - values[1] <= timedelta(days=30)


def _row9a_state_case(
    context: BootstrapObservation, **changes: Any
) -> BootstrapObservation:
    state = replace(context.state, **changes)
    evidence = deepcopy(context.evidence)
    evidence["teardown"] = state.expires_at
    evidence["machine_triples"] = [
        {
            "generated_at": state.generated_at,
            "run_start": state.run_start,
            "expires_at": state.expires_at,
        }
    ]
    return BootstrapObservation(state, evidence, context.artifact)


def _register_non_wire_conditions() -> None:
    # Row 1: concrete key-history coverage and cardinalities.
    _add("1", "incomplete_key_history_coverage", "covered_key_count", 38, 37)
    _add("1", "wrong_covered_key_scope", "covered_key_scope", "COMPLETE_ASYMMETRIC_STATIC_CATALOGUE", "PARTIAL_OR_FOREIGN_SCOPE")
    _add("1", "current_cardinality_not_one", "current_version_counts", [1], [2])
    _add("1", "next_cardinality_not_zero", "next_version_counts", [0], [1])
    _add("1", "certificate_not_bound_to_current_key", "certificate_binding_relation", "BOUND_TO_CURRENT", "BOUND_TO_OTHER_VERSION")

    # Row 2: three concrete sequence-zero staged objects.
    _add("2", "rp_registry_not_sequence_zero", "rp_registry_sequence", 0, 1)
    _add("2", "pid_status_not_sequence_zero", "pid_status_sequence", 0, 1)
    _add("2", "trusted_time_not_sequence_zero", "trusted_time_sequence", 0, 1)
    _add("2", "genesis_bytes_not_exact", "staged_equals_generated_bytes", "BYTE_IDENTICAL", "DIFFERENT_BYTES")
    _add("2", "genesis_bytes_not_immutable", "staged_bytes_before_after", ["sha256:genesis", "sha256:genesis"], ["sha256:genesis", "sha256:changed"])
    _add("2", "genesis_not_compact_jws", "wire_segments", 3, 2)
    _add("2", "genesis_not_durably_staged", "durable_readback_digest", "sha256:genesis", "MISSING")
    _add("2", "genesis_issued_at_not_run_start", "genesis_issued_at", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=1))
    _add("2", "genesis_expiry_not_run_start_plus_24h", "genesis_expires_at", lambda s: _plus(s.run_start, hours=24), lambda s: _plus(s.run_start, hours=23))
    _add("2", "signer_not_current_at_signature", "signer_state_at_signature", "CURRENT", "NEXT")
    _add("2", "signer_not_current_through_run_start", "signer_valid_until", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=-1), comparator=_instant_ge)

    # Row 4: storage precedes key destruction and reads exact bytes back.
    _add("4", "stored_bootstrap_bytes_not_exact", "stored_bytes_digest", "sha256:bootstrap", "sha256:different")
    _add("4", "bootstrap_not_durably_stored", "durable_readback_digest", "sha256:bootstrap", "MISSING")
    _add("4", "bootstrap_key_destroyed_before_storage", "storage_destruction_order", ["STORE", "DESTROY"], ["DESTROY", "STORE"])

    # Row 5: one concrete atomic terminal transition.
    _add("5", "durable_storage_incomplete", "durable_storage_parts", ["BYTES", "METADATA"], ["BYTES"])
    _add("5", "destruction_not_after_generated_at", "destruction_time", lambda s: _plus(s.generated_at, seconds=1), lambda s: s.generated_at, comparator=lambda actual, _expected, state: _instant_gt(actual, state.generated_at, state))
    _add("5", "destruction_not_before_run_start", "destruction_time", lambda s: _plus(s.generated_at, seconds=1), lambda s: s.run_start, comparator=lambda actual, _expected, state: _instant_lt(actual, state.run_start, state))
    _add("5", "non_atomic_terminal_transition", "transition_transaction_ids", ["tx-1", "tx-1", "tx-1", "tx-1"], ["tx-1", "tx-2", "tx-2", "tx-2"])
    _add("5", "private_key_not_destroyed", "private_key_inventory", [], ["bootstrap-private-version"])
    _add("5", "signing_not_after_mismatch", "signing_not_after_relation", "EQUALS_DESTRUCTION_TIME", "DIFFERS")
    _add("5", "row_not_retired_validation_only", "terminal_row_state", "RETIRED_VALIDATION_ONLY", "CURRENT")
    _add("5", "current_row_survives", "current_version_count", 0, 1)
    _add("5", "next_row_survives", "next_version_count", 0, 1)
    _add("5", "public_row_not_retained_through_bootstrap_expiry", "public_row_bootstrap_expiry_coverage", "COVERS", "ENDS_EARLY")
    _add("5", "public_row_not_retained_through_release_history_horizon", "public_row_release_history_coverage", "COVERS", "ENDS_EARLY")

    for name, attempt in (
        ("second_bootstrap_signature", "SECOND_SIGNATURE"),
        ("bootstrap_use_after_destruction", "PRIVATE_USE_AFTER_DESTRUCTION"),
        ("generated_replacement_key", "GENERATE_REPLACEMENT"),
        ("imported_replacement_key", "IMPORT_REPLACEMENT"),
        ("authorized_other_private_version", "AUTHORIZE_OTHER_PRIVATE_VERSION"),
    ):
        _add("5A", name, f"attempt_{name}", "ABSENT", attempt)

    # Rows 6–8: successor and projection staging.
    _add("6", "successor_not_staged_before_run_start", "successor_staged_at", lambda s: _plus(s.run_start, seconds=-1), lambda s: s.run_start, comparator=lambda actual, _expected, state: _instant_lt(actual, state.run_start, state))
    _add("6", "wrong_successor_logical_key", "successor_logical_key_id", "trust-projection-signer", "other-key")
    _add("6", "successor_public_row_not_staged", "successor_public_row_digest", "sha256:successor", "MISSING")
    _add("6", "multiple_next_rows", "next_row_count", 1, 2)
    _add("6", "next_on_other_covered_key", "next_row_key_ids", ["trust-projection-signer"], ["trust-projection-signer", "status-list-signer"])
    _add("6", "wrong_sequence_zero_cutover", "successor_cutover", lambda s: _plus(s.run_start, hours=24), lambda s: _plus(s.run_start, hours=23))
    _add("7", "prepared_before_bootstrap_terminal", "prepare_after_bootstrap_terminal", "AFTER", "BEFORE")
    _add("7", "prepared_before_next_key_staging", "prepare_after_successor_staging", "AFTER", "BEFORE")
    _add("7", "prepared_at_or_after_run_start", "projection_prepared_at", lambda s: _plus(s.run_start, seconds=-1), lambda s: s.run_start, comparator=lambda actual, _expected, state: _instant_lt(actual, state.run_start, state))
    _add("7", "projection_not_prepared", "prepared_payload_digest", "sha256:projection", "MISSING")
    _add("7", "missing_bootstrap_digest", "bootstrap_digest", "sha256:bootstrap", "MISSING")
    _add("7", "missing_terminal_bootstrap_row", "terminal_bootstrap_rows", ["bootstrap-signer:RETIRED_VALIDATION_ONLY"], [])
    _add("7", "missing_current_trust_signer", "current_trust_rows", ["trust-projection-signer:CURRENT"], [])
    _add("7", "missing_next_trust_signer", "next_trust_rows", ["trust-projection-signer:NEXT"], [])
    _add("8", "projection_signature_outside_run_start_second", "signature_time", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=1), comparator=_instant_during_second)
    _add("8", "projection_issued_at_not_exact_run_start", "issued_at", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=1))
    _add("8", "projection_expiry_not_run_start_plus_24h", "expires_at", lambda s: _plus(s.run_start, hours=24), lambda s: _plus(s.run_start, hours=23))
    _add("8", "projection_payload_not_prepared_payload", "signed_prepared_digest_pair", ["sha256:projection", "sha256:projection"], ["sha256:changed", "sha256:projection"])

    # Row 9A: immutable signed horizon and exact machine literals.
    _add("9A", "mutable_signed_triple", "signed_triple_before_after", ["sha256:triple", "sha256:triple"], ["sha256:triple", "sha256:changed"])
    _register_context("9A", "non_rfc3339_utc_seconds_triple", lambda c: all(_is_rfc3339_utc_seconds(value) for value in (c.state.generated_at, c.state.run_start, c.state.expires_at)), lambda c: _row9a_state_case(c, generated_at="2026-08-01T23:55:00.123Z"))
    _register_context("9A", "invalid_timestamp_order", _strict_timestamp_order, lambda c: _row9a_state_case(c, generated_at=c.state.run_start))
    _register_context("9A", "preparation_gap_over_15m", _preparation_gap_at_most_15m, lambda c: _row9a_state_case(c, generated_at=_plus(c.state.run_start, minutes=-16)))
    _add("9A", "teardown_not_expires_at", "teardown", lambda s: s.expires_at, lambda s: _plus(s.expires_at, seconds=-1))
    _register_context("9A", "duration_not_over_24h", _duration_over_24h, lambda c: _row9a_state_case(c, expires_at=_plus(c.state.run_start, hours=24)))
    _register_context("9A", "duration_over_30d", _duration_at_most_30d, lambda c: _row9a_state_case(c, expires_at=_plus(c.state.run_start, days=30, seconds=1)))
    _add("9A", "machine_literal_mismatch", "machine_triples", lambda s: [{"generated_at": s.generated_at, "run_start": s.run_start, "expires_at": s.expires_at}], lambda s: [{"generated_at": s.generated_at, "run_start": s.run_start, "expires_at": _plus(s.expires_at, seconds=1)}])
    _add("9A", "locally_derived_horizon", "horizon_source", "SIGNED_TRIPLE", "LOCALLY_DERIVED")
    _add("9A", "locally_rewritten_horizon", "horizon_rewrite", "NONE", "REWRITTEN")
    _add("9A", "locally_extended_horizon", "horizon_extension_seconds", 0, 1)
    _add("9A", "missing_initial_projection_signature", "initial_projection_signature", "fixture.projection.signature", "MISSING")
    _add("9A", "wrong_initial_projection_signature", "projection_signature_binding", "MATCH", "MISMATCH")

    # Row 9B validates input bindings but never performs BGOW-001.50 activation.
    _add("9B", "invalid_accepted_context_schema", "accepted_context_fields", ["status", "run_id", "bindings"], ["status"])
    _add("9B", "signed_horizon_binding_mismatch", "signed_horizon_binding", "MATCH", "MISMATCH")
    _add("9B", "bootstrap_binding_mismatch", "bootstrap_binding", "MATCH", "MISMATCH")
    _add("9B", "initial_projection_binding_mismatch", "initial_projection_binding", "MATCH", "MISMATCH")
    _add("9B", "transport_binding_mismatch", "transport_binding", "MATCH", "MISMATCH")

    # Rows 10–12: build and release bindings.
    _add("10", "missing_bootstrap_compact_jws", "bootstrap_compact_jws", "fixture.bootstrap.compact-jws", "MISSING")
    _add("10", "missing_bootstrap_signer_spki_digest", "bootstrap_signer_spki_sha256", "a" * 64, "MISSING")
    _add("10", "missing_initial_projection_jws_digest", "initial_trust_projection_jws_sha256", "b" * 64, "MISSING")
    _add("10", "missing_transport_root_der", "transport_tls_root_der_sha256", "c" * 64, "MISSING")
    _add("10", "bootstrap_not_preexisting", "bootstrap_build_order", ["BOOTSTRAP", "BUILD"], ["BUILD", "BOOTSTRAP"])
    _add("10", "embedded_digest_formula_mismatch", "embedded_digest_recomputation", "MATCH", "MISMATCH")
    _add("11", "bootstrap_input_not_embedded", "embedded_bootstrap_digest", "a" * 64, "MISSING")
    _add("11", "projection_input_not_embedded", "embedded_projection_digest", "b" * 64, "MISSING")
    _add("11", "transport_root_input_not_embedded", "embedded_transport_root_digest", "c" * 64, "MISSING")
    _add("11", "bootstrap_generation_did_not_precede_build", "generation_build_order", ["GENERATE", "BUILD"], ["BUILD", "GENERATE"])
    _add("12", "wrong_trust_bootstrap_digest", "trust_bootstrap_digest_pair", ["a" * 64, "a" * 64], ["a" * 64, "f" * 64])
    _add("12", "wrong_initial_projection_digest", "initial_projection_digest_pair", ["b" * 64, "b" * 64], ["b" * 64, "f" * 64])
    _add("12", "non_lowercase_bootstrap_digest_formula", "trust_bootstrap_digest", "a" * 64, "A" * 64)
    _add("12", "non_lowercase_projection_digest_formula", "initial_projection_digest", "b" * 64, "B" * 64)

    # Rows 13–18: initial publication and active public gates.
    _register_context("13", "unknown_genesis_artifact", lambda c: c.artifact in {"PROJECTION_RP_REGISTRY", "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR"}, lambda c: BootstrapObservation(c.state, deepcopy(c.evidence), "UNKNOWN_ARTIFACT"))
    _add("13", "publication_before_run_start", "publication_time", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=-1), comparator=_instant_ge)
    _register_context("13", "inactive_horizon", lambda c: getattr(c.state.horizon, "value", c.state.horizon) == "VERIFIED_ACTIVE", lambda c: BootstrapObservation(replace(c.state, horizon=type(c.state.horizon).VERIFIED_INPUT_ONLY), deepcopy(c.evidence), c.artifact))
    _add("13", "missing_projection_signature", "initial_projection_signature", "fixture.projection.signature", "MISSING")
    _add("13", "mutated_prestaged_bytes", "prestaged_published_digest_pair", ["sha256:genesis", "sha256:genesis"], ["sha256:genesis", "sha256:changed"])
    for name, activity in (
        ("prior_traffic", "TRAFFIC"), ("prior_credential_issuance", "CREDENTIAL_ISSUANCE"),
        ("prior_current_head_publication", "CURRENT_HEAD_PUBLICATION"),
        ("prior_consumer_acceptance", "CONSUMER_ACCEPTANCE"),
    ):
        _add("13", name, f"activity_{activity.lower()}", [], [activity])
    _add("14", "rp_registry_successor_late", "rp_registry_successor_delay_seconds", 900, 901, comparator=_number_le)
    _add("14", "pid_status_successor_late", "pid_status_successor_delay_seconds", 900, 901, comparator=_number_le)
    _add("14", "trusted_time_successor_late", "trusted_time_successor_delay_seconds", 900, 901, comparator=_number_le)
    _add("15", "subsequent_head_before_run_start", "publication_time", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=-1), comparator=_instant_ge)
    _register_context("15", "inactive_horizon", lambda c: getattr(c.state.horizon, "value", c.state.horizon) == "VERIFIED_ACTIVE", lambda c: BootstrapObservation(replace(c.state, horizon=type(c.state.horizon).VERIFIED_INPUT_ONLY), deepcopy(c.evidence), c.artifact))
    _add("15", "missing_initial_projection", "initial_projection_signature", "fixture.projection.signature", "MISSING")
    _add("15", "artifact_specific_rule_failure", "artifact_rule_results", ["PASS"], ["FAIL"])
    for row, prefix in (("16", "traffic"), ("17", "issuance"), ("18", "consumer_acceptance")):
        _add(row, f"{prefix}_before_run_start", "operation_time", lambda s: s.run_start, lambda s: _plus(s.run_start, seconds=-1), comparator=_instant_ge)
        _register_context(row, f"{prefix}_without_active_horizon", lambda c: getattr(c.state.horizon, "value", c.state.horizon) == "VERIFIED_ACTIVE", lambda c: BootstrapObservation(replace(c.state, horizon=type(c.state.horizon).VERIFIED_INPUT_ONLY), deepcopy(c.evidence), c.artifact))
        _add(row, f"{prefix}_without_initial_projection_signature", "initial_projection_signature", "fixture.projection.signature", "MISSING")

    # Row 19 has one concrete deadline observation per declared deadline.
    for name, deadline in (
        ("genesis_not_staged_before_bootstrap_signature", "GENESIS_STAGING"),
        ("bootstrap_not_signed_during_generated_at_second", "BOOTSTRAP_SIGNATURE"),
        ("bootstrap_not_stored_before_destruction", "BOOTSTRAP_STORAGE"),
        ("bootstrap_key_not_destroyed_before_run_start", "BOOTSTRAP_DESTRUCTION"),
        ("trust_successor_not_staged_before_run_start", "TRUST_SUCCESSOR_STAGING"),
        ("projection_not_prepared_before_run_start", "PROJECTION_PREPARATION"),
        ("projection_not_signed_during_run_start_second", "PROJECTION_SIGNATURE"),
    ):
        _add("19", name, f"deadline_{deadline.lower()}", "MET", deadline)

    # Row 20 compares the new concrete run values with the rejected run.
    _add("20", "reused_run_id", "new_run_id", "run-b", lambda s: s.run_id)
    _add("20", "reused_signed_triple", "signed_triple", ["2026-08-02T23:55:00Z", "2026-08-03T00:00:00Z", "2026-09-02T00:00:00Z"], lambda s: [s.generated_at, s.run_start, s.expires_at])
    _add("20", "reused_bootstrap_triple", "bootstrap_triple_digest", "sha256:new-triple", "sha256:old-triple")
    _add("20", "backdated_generated_at", "new_generated_at", lambda s: _plus(s.generated_at, days=1), lambda s: _plus(s.generated_at, seconds=-1), comparator=lambda actual, _expected, state: _instant_ge(actual, state.generated_at, state))
    _add("20", "backdated_run_start", "new_run_start", lambda s: _plus(s.run_start, days=1), lambda s: _plus(s.run_start, seconds=-1), comparator=lambda actual, _expected, state: _instant_ge(actual, state.run_start, state))


_register_non_wire_conditions()


def positive_bootstrap_observation(row: str, state: Any) -> dict[str, Any]:
    return {
        field: _value(value, state)
        for field, value in _POSITIVE_BUILDERS.get(row, ())
    }


def register_wire_conditions(
    *,
    sign_envelope: Callable[[dict[str, Any]], str],
    positive_envelope: Callable[[Any], dict[str, Any]],
    verify_and_decode: Callable[[Any], dict[str, Any] | None],
) -> None:
    """Register the 28 concrete compact-JWS row-3 predicates."""

    def parsed_wire(context: BootstrapObservation) -> dict[str, Any] | None:
        compact = context.evidence.get("bootstrap_compact_jws")
        if not isinstance(compact, str) or compact.count(".") != 2:
            return None
        try:
            payload = compact.split(".")[1]
            raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
            value = json.loads(raw)
        except (ValueError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    @lru_cache(maxsize=None)
    def verified_compact(compact: str) -> dict[str, Any] | None:
        return verify_and_decode(compact)

    def verified(context: BootstrapObservation) -> dict[str, Any] | None:
        compact = context.evidence.get("bootstrap_compact_jws")
        return verified_compact(compact) if isinstance(compact, str) else None

    @lru_cache(maxsize=None)
    def expected_values(
        run_id: str, generated_at: str, run_start: str, expires_at: str
    ) -> dict[str, Any]:
        return positive_envelope(
            SimpleNamespace(
                run_id=run_id,
                generated_at=generated_at,
                run_start=run_start,
                expires_at=expires_at,
            )
        )

    def expected(context: BootstrapObservation) -> dict[str, Any]:
        state = context.state
        return expected_values(
            state.run_id, state.generated_at, state.run_start, state.expires_at
        )

    @lru_cache(maxsize=None)
    def positive_compact(
        run_id: str, generated_at: str, run_start: str, expires_at: str
    ) -> str:
        return sign_envelope(
            deepcopy(expected_values(run_id, generated_at, run_start, expires_at))
        )

    def mutate_wire(context: BootstrapObservation, mutator: Callable[[dict[str, Any]], None]) -> BootstrapObservation:
        envelope = deepcopy(expected(context))
        mutator(envelope)
        return _changed(context, "bootstrap_compact_jws", sign_envelope(envelope))

    def add(
        name: str,
        predicate: Callable[[BootstrapObservation], bool],
        case: Callable[[BootstrapObservation], BootstrapObservation],
    ) -> None:
        register_condition(
            ExecutableCondition(
                identifier=f"BOOTSTRAP-3-{name}",
                table="BOOTSTRAP",
                row="3",
                predicate=predicate,
                refusal_reason=name,
                failing_case=case,
            )
        )

    add("wrong_bootstrap_profile", lambda c: verified(c) is None or verified(c)["payload"].get("profile_id") == expected(c)["payload"]["profile_id"], lambda c: mutate_wire(c, lambda e: e["payload"].__setitem__("profile_id", "wrong-profile")))
    add("wrong_bootstrap_artifact", lambda c: verified(c) is None or verified(c).get("artifact_id") == expected(c)["artifact_id"], lambda c: mutate_wire(c, lambda e: e.__setitem__("artifact_id", "WRONG_ARTIFACT")))
    add("wrong_bootstrap_signer", lambda c: verified(c) is None or verified(c).get("signer_logical_key_id") == expected(c)["signer_logical_key_id"], lambda c: mutate_wire(c, lambda e: e.__setitem__("signer_logical_key_id", "wrong-signer")))
    add("wrong_signature_algorithm", lambda c: verified(c) is None or verified(c).get("signature_algorithm") == expected(c)["signature_algorithm"], lambda c: mutate_wire(c, lambda e: e.__setitem__("signature_algorithm", "ES384")))
    add("wrong_wire_serialization", lambda c: verified(c) is None or verified(c).get("serialization") == expected(c)["serialization"], lambda c: mutate_wire(c, lambda e: e.__setitem__("serialization", "JSON_JWS")))
    add("malformed_compact_jws_wire", lambda c: parsed_wire(c) is not None, lambda c: _changed(c, "bootstrap_compact_jws", "not-a-compact-jws"))

    def corrupt_signature(context: BootstrapObservation) -> BootstrapObservation:
        compact = context.evidence["bootstrap_compact_jws"]
        protected, payload, signature = compact.split(".")
        replacement = ("A" if signature[0] != "A" else "B") + signature[1:]
        return _changed(context, "bootstrap_compact_jws", ".".join((protected, payload, replacement)))

    add("invalid_compact_jws_signature", lambda c: parsed_wire(c) is None or verified(c) is not None, corrupt_signature)
    add("payload_field_set_mismatch", lambda c: verified(c) is None or set((verified(c) or {}).get("payload", {})) == set(expected(c)["payload"]), lambda c: mutate_wire(c, lambda e: e["payload"].__setitem__("unknown", True)))
    add("trust_root_field_set_mismatch", lambda c: verified(c) is None or all(set(row) == set(expected(c)["payload"]["trust_roots"][0]) for row in (verified(c) or {})["payload"].get("trust_roots", [])), lambda c: mutate_wire(c, lambda e: e["payload"]["trust_roots"][0].__setitem__("unknown", True)))
    add("trust_root_order_mismatch", lambda c: verified(c) is None or [row["trust_domain_id"] for row in (verified(c) or {})["payload"].get("trust_roots", [])] == sorted(row["trust_domain_id"] for row in (verified(c) or {})["payload"].get("trust_roots", [])), lambda c: mutate_wire(c, lambda e: e["payload"]["trust_roots"].reverse()))
    add("trust_root_cardinality_mismatch", lambda c: verified(c) is None or len((verified(c) or {})["payload"].get("trust_roots", [])) == len(expected(c)["payload"]["trust_roots"]), lambda c: mutate_wire(c, lambda e: e["payload"]["trust_roots"].pop()))

    def root_sources_hold(context: BootstrapObservation) -> bool:
        envelope = verified(context)
        if envelope is None:
            return True
        history = {row["logical_key_id"]: row for row in envelope["payload"].get("key_history", []) if isinstance(row, dict) and "logical_key_id" in row}
        return all(
            root.get("root_logical_key_id") in history
            and root.get("root_key_version_id") == history[root["root_logical_key_id"]].get("key_version_id")
            and root.get("root_spki_sha256") == history[root["root_logical_key_id"]].get("spki_sha256")
            and root.get("root_der_sha256") == history[root["root_logical_key_id"]].get("certificate_der_sha256")
            for root in envelope["payload"].get("trust_roots", [])
        )

    add("trust_root_value_source_mismatch", root_sources_hold, lambda c: mutate_wire(c, lambda e: e["payload"]["trust_roots"][0].__setitem__("root_der_sha256", "f" * 64)))

    def root_exact_values_hold(context: BootstrapObservation) -> bool:
        envelope = verified(context)
        if envelope is None:
            return True
        expected_roots = {row["trust_domain_id"]: row for row in expected(context)["payload"]["trust_roots"]}
        ignored = {"root_key_version_id", "root_spki_sha256", "root_der_sha256"}
        for root in envelope["payload"].get("trust_roots", []):
            target = expected_roots.get(root.get("trust_domain_id"))
            if target is None or any(root.get(key) != value for key, value in target.items() if key not in ignored):
                return False
        return True

    add("trust_root_exact_values_mismatch", root_exact_values_hold, lambda c: mutate_wire(c, lambda e: e["payload"]["trust_roots"][0].__setitem__("root_artifact_id", "ROOT_WRONG")))

    def history_field_category(context: BootstrapObservation) -> str:
        envelope = verified(context)
        if envelope is None:
            return "OTHER"
        expected_fields = set(expected(context)["payload"]["key_history"][0])
        fields = set(envelope["payload"].get("key_history", [{}])[0])
        if fields == expected_fields:
            return "EXACT"
        if len(expected_fields - fields) == 1 and not (fields - expected_fields):
            return "MISSING_ONE"
        if len(fields - expected_fields) == 1 and not (expected_fields - fields):
            return "UNKNOWN_ONE"
        return "FIELD_SET_MISMATCH"

    def rename_history_field(envelope: dict[str, Any]) -> None:
        row = envelope["payload"]["key_history"][0]
        row["renamed_state"] = row.pop("state")

    add("key_history_field_set_mismatch", lambda c: history_field_category(c) != "FIELD_SET_MISMATCH", lambda c: mutate_wire(c, rename_history_field))
    add("key_history_order_mismatch", lambda c: verified(c) is None or _history_order(verified(c)) in {"ORDERED", "DUPLICATE"}, lambda c: mutate_wire(c, lambda e: e["payload"]["key_history"].reverse()))
    add("key_history_coverage_incomplete", lambda c: verified(c) is None or {row.get("logical_key_id") for row in (verified(c) or {})["payload"].get("key_history", [])} == {row["logical_key_id"] for row in expected(c)["payload"]["key_history"]}, lambda c: mutate_wire(c, lambda e: e["payload"].__setitem__("key_history", e["payload"]["key_history"][1:])))
    add("key_history_binding_mismatch", lambda c: verified(c) is None or all(row.get("artifact_ids") == next(item["artifact_ids"] for item in expected(c)["payload"]["key_history"] if item["logical_key_id"] == row.get("logical_key_id")) for row in (verified(c) or {})["payload"].get("key_history", []) if any(item["logical_key_id"] == row.get("logical_key_id") for item in expected(c)["payload"]["key_history"])), lambda c: mutate_wire(c, lambda e: e["payload"]["key_history"][0].__setitem__("artifact_ids", [])))

    def duplicate_history(envelope: dict[str, Any]) -> None:
        envelope["payload"]["key_history"].insert(1, deepcopy(envelope["payload"]["key_history"][0]))

    add("duplicate_key_history_name_sequence", lambda c: verified(c) is None or _history_order(verified(c)) != "DUPLICATE", lambda c: mutate_wire(c, duplicate_history))
    add("missing_key_history_required_value", lambda c: history_field_category(c) != "MISSING_ONE", lambda c: mutate_wire(c, lambda e: e["payload"]["key_history"][0].pop("state")))
    add("unknown_key_history_member", lambda c: history_field_category(c) != "UNKNOWN_ONE", lambda c: mutate_wire(c, lambda e: e["payload"]["key_history"][0].__setitem__("unknown", True)))
    add("genesis_digest_field_set_mismatch", lambda c: verified(c) is None or set((verified(c) or {})["payload"].get("initial_monotonic_chain_genesis_digests", {})) == set(expected(c)["payload"]["initial_monotonic_chain_genesis_digests"]), lambda c: mutate_wire(c, lambda e: e["payload"]["initial_monotonic_chain_genesis_digests"].__setitem__("UNKNOWN", "4" * 64)))
    add("genesis_digest_formula_mismatch", lambda c: verified(c) is None or all(isinstance(value, str) and len(value) == 64 and value == value.lower() and all(ch in "0123456789abcdef" for ch in value) for value in (verified(c) or {})["payload"].get("initial_monotonic_chain_genesis_digests", {}).values()), lambda c: mutate_wire(c, lambda e: e["payload"]["initial_monotonic_chain_genesis_digests"].__setitem__(next(iter(e["payload"]["initial_monotonic_chain_genesis_digests"])), "G" * 64)))
    add("bootstrap_signer_history_mismatch", lambda c: _bootstrap_history_holds(verified(c), expected(c)), lambda c: mutate_wire(c, lambda e: e["payload"].__setitem__("bootstrap_signer_spki_sha256", "f" * 64)))
    add("projection_signer_history_mismatch", lambda c: _projection_history_holds(verified(c)), lambda c: mutate_wire(c, lambda e: e["payload"].__setitem__("initial_trust_projection_signer_key_version_id", "wrong-version")))
    add("signature_outside_generated_at_second", lambda c: context_time(c, "signature_time") == instant(c.state.generated_at, "BOOTSTRAP-3"), lambda c: _change_two_times(c, _plus(c.state.generated_at, seconds=1), _plus(c.state.generated_at, seconds=2)))
    add("client_build_preceded_signature", lambda c: context_time(c, "client_build_at") > context_time(c, "signature_time"), lambda c: _changed(c, "client_build_at", _plus(c.state.generated_at, seconds=-1)))

    def state_case(context: BootstrapObservation, **changes: Any) -> BootstrapObservation:
        state = replace(context.state, **changes)
        evidence = deepcopy(context.evidence)
        evidence["bootstrap_compact_jws"] = positive_compact(
            state.run_id, state.generated_at, state.run_start, state.expires_at
        )
        evidence["signature_time"] = state.generated_at
        evidence["client_build_at"] = _plus(state.generated_at, seconds=1)
        return BootstrapObservation(state, evidence, context.artifact)

    add("timestamp_order_invalid", lambda c: instant(c.state.generated_at, "BOOTSTRAP-3") < instant(c.state.run_start, "BOOTSTRAP-3") < instant(c.state.expires_at, "BOOTSTRAP-3"), lambda c: state_case(c, generated_at=c.state.run_start))
    add("preparation_gap_over_15m", lambda c: instant(c.state.run_start, "BOOTSTRAP-3") - instant(c.state.generated_at, "BOOTSTRAP-3") <= timedelta(minutes=15), lambda c: state_case(c, generated_at=_plus(c.state.run_start, minutes=-16)))

    _POSITIVE_BUILDERS["3"] = [
        ("bootstrap_compact_jws", lambda state: positive_compact(state.run_id, state.generated_at, state.run_start, state.expires_at)),
        ("signature_time", lambda state: state.generated_at),
        ("client_build_at", lambda state: _plus(state.generated_at, seconds=1)),
    ]


def context_time(context: BootstrapObservation, field: str):
    return instant(context.evidence.get(field), "BOOTSTRAP-3")


def _history_order(envelope: dict[str, Any] | None) -> str:
    if envelope is None:
        return "OTHER"
    rows = envelope["payload"].get("key_history", [])
    keys = [(row.get("logical_key_id"), row.get("activation_sequence")) for row in rows if isinstance(row, dict)]
    if len(keys) != len(set(keys)):
        return "DUPLICATE"
    return "ORDERED" if keys == sorted(keys) else "UNORDERED"


def _bootstrap_history_holds(envelope: dict[str, Any] | None, expected: dict[str, Any]) -> bool:
    if envelope is None:
        return True
    if envelope.get("signer_logical_key_id") != expected.get("signer_logical_key_id"):
        return True
    digest = envelope["payload"].get("bootstrap_signer_spki_sha256")
    signer = envelope.get("signer_logical_key_id")
    rows = [row for row in envelope["payload"].get("key_history", []) if row.get("logical_key_id") == signer and row.get("spki_sha256") == digest and row.get("state") == "CURRENT"]
    return len(rows) == 1 and digest == expected["payload"]["bootstrap_signer_spki_sha256"]


def _projection_history_holds(envelope: dict[str, Any] | None) -> bool:
    if envelope is None:
        return True
    version = envelope["payload"].get("initial_trust_projection_signer_key_version_id")
    rows = [row for row in envelope["payload"].get("key_history", []) if row.get("logical_key_id") == "trust-projection-signer" and row.get("key_version_id") == version and row.get("state") == "CURRENT"]
    return len(rows) == 1


def _change_two_times(
    context: BootstrapObservation, signature_time: str, client_build_at: str
) -> BootstrapObservation:
    return _changed(
        _changed(context, "signature_time", signature_time),
        "client_build_at",
        client_build_at,
    )
