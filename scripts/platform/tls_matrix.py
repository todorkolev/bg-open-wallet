"""Executable validator for the decidable BGOW-001.05 TLS proof rows.

The observations consumed here are validation-contract facts emitted by the
task-local non-deployable fixture.  They are not certificates, keys, runtime
success evidence, or an active-admission substitute.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any, Callable

from .common import ROOT, PolicyError, load_profile, nested, set_nested
from .obligations import TLS_CONDITIONS, TLS_ROWS, row_conditions
from .tls_condition_specs import TLSObservation
from .transport_lock import PINNED_IMAGES, validate_accepted_owner_locks


UNRESOLVED_ROWS = frozenset({"44", "45"})
RECORDED_ROWS = frozenset({"68"})
PARTLY_UNRESOLVED_ROWS = frozenset({"3", "56"})
IMPLEMENTED_ROWS = tuple(
    row
    for row in TLS_ROWS
    if row not in UNRESOLVED_ROWS | RECORDED_ROWS
)

TLS_REMOVED_SUMMARIES: dict[str, frozenset[str]] = {
    "1": frozenset(("complete_profile_count",)),
    "8A": frozenset(("maximum_days",)),
    "9": frozenset(("leaf_count", "intermediates")),
    "9B": frozenset(("serial", "positive", "bit_width", "fixed", "deterministic", "source")),
    "10": frozenset(("maximum_days",)),
    "13": frozenset(("wildcard",)),
    "15": frozenset(("second_edge_leaf",)),
    "25": frozenset(("cross_run_reuse",)),
    "38": frozenset(("answers_changed",)),
    "43": frozenset(("broad_token_visibility",)),
    "61": frozenset(("mixed_set_observed",)),
}

# Optional facts that the Plan expressly says the named row does not grade.
# They are admitted by the evidence schema but never enter a condition predicate.
TLS_IGNORED_OBSERVATIONS: dict[str, frozenset[str]] = {
    "3": frozenset(
        ("advertisement_order", "server_preference", "missing_alpn_outcome")
    ),
    "9A": frozenset(("unused_additional_chain_source",)),
    "9B": frozenset(("serial_reused",)),
    "10": frozenset(("final_transport_cutoff",)),
    "11": frozenset(("real_key_custody_state",)),
    "15": frozenset(("sealing_mechanism",)),
    "18": frozenset(("sidecar_bytes_read_before_bootstrap",)),
    "21": frozenset(("current_time_validation",)),
    "31A": frozenset(("unrelated_authoritative_zone_present",)),
    "39C": frozenset(("in_scope_reuse",)),
    "47": frozenset(("forwarded_copy_carried", "forwarded_claim_non_identity_use")),
    "48": frozenset(
        ("edge_startup_root_self_validation", "edge_startup_provenance_validation")
    ),
    "56": frozenset(
        (
            "connection_leg",
            "http_boundary",
            "upstream_http_forwarded",
            "fallback_not_caused_by_identity_failure",
        )
    ),
    "73": frozenset(("unrelated_resolver_stopped",)),
    "77": frozenset(("unrelated_key_domains_affected",)),
}
def _expectations(profile: dict[str, Any]) -> dict[str, dict[str, Any]]:
    transport = profile["synthetic_transport"]
    authorities = transport["exact_https_dns_authorities"]
    teardown = "2026-09-01T00:00:00Z"
    horizon = "2026-10-02T00:00:00Z"
    run_start = "2026-08-02T00:00:00Z"
    return {
        "1": {
            "authority_source": "synthetic_transport.exact_https_dns_authorities",
            "authorities": authorities,
            "profiles_by_authority": {
                authority: "synthetic-run-transport-v1" for authority in authorities
            },
            "trust_inputs": ["TASK_LOCAL_SYNTHETIC_TRANSPORT_ROOT"],
        },
        "2": {"minimum_version": "TLS_1_3", "maximum_version": "TLS_1_3", "cipher_suites": transport["tls"]["cipher_suites"], "selected_cipher": transport["tls"]["cipher_suites"][0]},
        "3": {"advertised_alpn": transport["tls"]["alpn"], "negotiated_alpn": "h2"},
        "4": {"poa_cover_alpn": "h2"},
        "5": {"early_data_accepted": False},
        "6": {"session_resumed": False, "resumption_mechanism": "NONE"},
        "7": {"new_connection": True, "fresh_certificate_verify_present": True, "fresh_certificate_verify_count": 1},
        "8": {"domain": "TRANSPORT_TLS", "root_count": 1, "artifact_id": transport["trust"]["root_artifact_id"], "logical_key_id": transport["trust"]["root_logical_key_id"], "self_signed": True, "curve": "P-256", "signature_hash": "SHA-256", "ca": True, "path_len": 0, "key_usage": ["cRLSign", "keyCertSign"]},
        "8A": {"not_before": run_start, "not_after": horizon, "run_start": run_start, "teardown": teardown},
        "9": {"artifact_id": transport["trust"]["edge_artifact_id"], "logical_key_id": transport["trust"]["edge_logical_key_id"], "curve": "P-256", "signature_hash": "SHA-256", "ca": False, "key_usage": ["digitalSignature"], "eku": ["serverAuth"], "aki_matches_root_ski": True, "ski_present": True, "chain": ["leaf", "root"]},
        "9A": {"mounted_chain_digest": "a" * 64, "served_chain_digest": "a" * 64, "mount_read_only": True, "mutable_copy_used": False},
        "9B": {
            "serial_batches": [
                ["80" + "11" * 15, "90" + "22" * 15, "a0" + "33" * 15],
                ["b0" + "44" * 15, "c0" + "55" * 15, "d0" + "66" * 15],
            ],
            "generation_methods": [
                {"source_class": "OS_CSPRNG", "api": "os.urandom"}
            ] * 6,
        },
        "10": {"not_before": run_start, "not_after": horizon, "run_start": run_start, "teardown": teardown, "ordinary_time_valid": True, "validation_time_status": "VALID", "validity_locally_rewritten": False},
        "11": {"issuer_actor": "OPS-KEYS", "caller_shape": "TYPED_BROKER"},
        "12": {"machine_profile_edge_leaf_count": 1},
        "13": {"san_dns": authorities, "san_ip": [], "san_uri": [], "san_email": []},
        "13A": {"subject_cn": transport["edge_certificate_subject_cn"], "hostname_authority": "DNS_SAN_ONLY", "cn_fallback": False},
        "14": {"issued_at": "2026-08-01T23:59:59Z", "run_start": run_start},
        "15": {"pre_run_root_operations": ["SELF_SIGN_ROOT", "SIGN_DECLARED_EDGE_LEAF"], "post_leaf_private_operation_succeeds": False},
        "15A": {"injected_condition": "COMPROMISE", "run_rejected": True, "fresh_run_required": True, "online_revocation_workaround": False, "old_run_reused": False, "recovery_action": "RESEED_RUN"},
        "16": {"filename": "transport-root.der", "encoding": "DER", "channel": "OUT_OF_BAND_WITH_BOOTSTRAP", "root_der_digest": "e" * 64},
        "17": {"root_source": "OUT_OF_BAND_BOOTSTRAP_SIDECAR"},
        "18": {"acceptance_stage": "AFTER_BOOTSTRAP_VERIFICATION", "matching_stage": "AFTER_BOOTSTRAP_VERIFICATION", "installation_stage": "AFTER_BOOTSTRAP_VERIFICATION", "bootstrap_trust_source": "INDEPENDENT_DURABLE_BOOTSTRAP_SPKI_PIN"},
        "19": {"digest_algorithm": "SHA-256", "der_digest": "e" * 64},
        "20": {"parsed_spki_match": True, "spki_parse_succeeded": True},
        "21": {"authenticated_validity": [run_start, horizon]},
        "22": {"logical_key_id": transport["trust"]["root_logical_key_id"]},
        "23": {"purpose": "TRANSPORT_TLS"},
        "24": {"trust_row_digest": "d" * 64},
        "25": {"certificate_run_id": "run-a", "authenticated_run_id": "run-a"},
        "26": {"authority": authorities[0], "authorities": authorities},
        "27": {"global_root_installed": False, "system_trust_store_mutated": False, "jvm_global_store_mutated": False},
        "28": {"bypass_mechanisms": []},
        "29": {"coredns_version": "1.14.6"},
        "30": {"artifact_source": "OFFICIAL_PINNED", "transport_lock_present": True, "coredns_digest_present": True, "coredns_digest_match": True},
        "31": {"zone_public": False, "zone_shared": False, "zone_digest_before": "b" * 64, "zone_digest_after": "b" * 64, "records_before": authorities, "records_after": authorities, "targets_before": ["192.0.2.10"], "targets_after": ["192.0.2.10"], "ttl_before": 30, "ttl_after": 30, "zone_bytes_before": "$ORIGIN bg-open-wallet.test.\n", "zone_bytes_after": "$ORIGIN bg-open-wallet.test.\n", "answers_before": authorities, "answers_after": authorities},
        "31A": {"authoritative_apex": transport["dns"]["authoritative_zone"], "root_zone_authoritative": False, "more_specific_partitions": [], "partition_kind": "NONE", "records_served_with_apex_authority": True},
        "32": {"zone_names": authorities},
        "33": {"authority_address_shapes": {name: {"A": ["192.0.2.10"], "AAAA": []} for name in authorities}, "single_edge_addresses": ["192.0.2.10"]},
        "34": {"ttl_seconds": transport["dns"]["record_ttl_seconds"]},
        "35": {"wildcard_record": False, "wildcard_success": False},
        "36": {"ns_records": [], "delegation_paths": []},
        "37": {"forward": False, "fallthrough": False, "public_retry": False},
        "38": {
            "zone_digest_before": "b" * 64,
            "zone_digest_after": "b" * 64,
            "zone_bytes_before": "$ORIGIN bg-open-wallet.test.\n; canonical fixture\n",
            "zone_bytes_after": "$ORIGIN bg-open-wallet.test.\n; canonical fixture\n",
            "observable_answers_before": {
                "owners": authorities,
                "addresses": ["192.0.2.10"],
                "ttl_seconds": 30,
            },
            "observable_answers_after": {
                "owners": authorities,
                "addresses": ["192.0.2.10"],
                "ttl_seconds": 30,
            },
            "authority_before": "AUTHORITATIVE",
            "authority_after": "AUTHORITATIVE",
        },
        "39": {"unknown_in_zone_rcode": "NXDOMAIN", "authoritative": True},
        "39A": {"zone": "bg-open-wallet.test", "eligible_zone_resolvers": ["192.0.2.53"], "run_coredns_address": "192.0.2.53", "container_default_fallback": False, "public_fallback": False, "direct_public_resolution": False},
        "39B": {"owner": "MAIN_CAMPAIGN_MANAGER", "scope": "EPHEMERAL_SPLIT_RESOLVER", "resolver": "192.0.2.53", "eligible_zone_resolvers": ["192.0.2.53"], "removed_at_horizon": True, "global_mutation": False, "permanent_mutation": False, "public_fallback": False, "early_removal": False},
        "39C": {"independent_inventory": True, "outside_scope_entries": []},
        "40": {"owner_declarations": ["OPS-PLATFORM"], "terminator": "NGINX", "crypto_stack": "OPENSSL3", "listener_addresses": ["192.0.2.10"], "transport": "TCP", "port": 443},
        "41": {"key_id": "transport-tls-edge-signer", "key_count": 1, "opaque": True, "extractable": False, "forbidden_copies": [], "fallback_kind": "NONE"},
        "42": {"token": "ISOLATED_TRANSPORT_SOFTHSM", "key_in_token": True, "key_outside_token": False},
        "43": {"acl": ["READ_OBJECT", "SIGN_CERTIFICATE_VERIFY"], "visible_keys": ["transport-tls-edge-signer"], "pin_location": "TMPFS_SECRET", "pin_mode": "0600", "signature_purpose": "TLS13_ECDSA_P256_SHA256_CERTIFICATE_VERIFY"},
        "43A": {"edge_enumerable_keys": ["transport-tls-edge-signer"], "edge_signable_keys": ["transport-tls-edge-signer"], "application_pkcs11_module": False, "application_pin_access": False, "application_private_key_access": False},
        "46": {"upstream_transport": "SPIFFE_MTLS", "expected_svid_match": True},
        "47": {"identity_establishing_forwarded_claims": []},
        "48": {"verification_location": "CLIENT", "root_source": "BOOTSTRAP_AUTHENTICATED_OUT_OF_BAND_TRANSPORT_ROOT_DER", "client_root_present": True, "client_root_digest_match": True, "root_chain_valid": True, "root_substitution": False, "http_request_sent_before_validation": False, "http_response_accepted_before_validation": False},
        "49": {"san_failure_kind": "NONE", "http_reached": False},
        "50": {"sni_present": True, "sni_matches_expected_exact_authority": True, "failure_destination_reached": "NONE"},
        "51": {"hostname_failure_kind": "NONE", "http_reached": False},
        "52": {"provider_state": "READY", "handshake_on_failure": False, "fallback_kind": "NONE"},
        "53": {"pin_state": "READY", "pin_exposure": "NONE", "pin_location": "TMPFS_SECRET", "pin_mode": "0600", "handshake_on_failure": False, "fallback_on_failure": False},
        "54": {"token_state": "READY", "token_isolated": True, "handshake_on_failure": False, "fallback_on_failure": False},
        "55": {"key_state": "READY", "authorized": True, "broader_access": False, "handshake_on_failure": False, "fallback_on_failure": False},
        "56": {"identity_failure_injected": True, "request_served": False, "failing_connection_closed": True, "identity_failure_caused_file_fallback": False, "identity_failure_caused_plaintext_fallback": False},
        "57": {"server_pin_match": True, "transport_root_trust_row_match": True, "projection_sequence": 0, "projection_bootstrap_binding_match": True, "projection_embedded_digest_match": True, "http_reached_before_all_checks": False, "aggregate_success_masks_failure": False, "binding_checks_independent": True},
        "58": {"trust_bootstrap_digest": "a" * 64, "initial_projection_digest": "b" * 64, "bootstrap_masks_projection_failure": False, "projection_masks_bootstrap_failure": False},
        "59": {"fallback_kind": "NONE"},
        "60": {"plaintext_downgrade_source": "NONE"},
        "61": {"cutover_timing": "EXACT", "decision_sets_observed": ["COMPLETE_PRE_TEARDOWN", "COMPLETE_STATIC_GONE"], "dynamic_upstream_after_teardown": False},
        "62": {"resource": "FINAL_STATUS", "methods": ["GET", "HEAD"], "final_bytes": True, "exact_bytes": True, "dynamic": False},
        "63": {"resource": "FINAL_TRUST", "methods": ["GET", "HEAD"], "final_bytes": True, "exact_bytes": True},
        "64": {"resource": "FINAL_TIME", "methods": ["GET", "HEAD"], "final_bytes": True, "exact_bytes": True},
        "65": {"resource": "FINAL_CERTIFICATION", "methods": ["GET", "HEAD"], "final_bytes": True, "exact_bytes": True},
        "66": {"resource": "FINAL_RELEASE", "methods": ["GET", "HEAD"], "final_bytes": True, "exact_bytes": True},
        "67": {"resource": "CONTENT_ADDRESSED_HISTORY", "methods": ["GET", "HEAD"], "content_addressed": True, "exact_bytes": True, "mutable": False},
        "69": {"current_time": "2026-09-15T00:00:00Z", "teardown": teardown, "horizon": horizon, "dns_plane": "STATIC_PUBLICATION_ONLY", "service_available": True},
        "70": {"current_time": "2026-09-15T00:00:00Z", "teardown": teardown, "horizon": horizon, "tls_plane": "STATIC_PUBLICATION_ONLY", "profile_conformant": True, "service_available": True},
        "71": {"current_time": "2026-09-15T00:00:00Z", "teardown": teardown, "horizon": horizon, "key_purpose": "STATIC_PUBLICATION_TLS_ONLY", "custody_state": "PRESENT"},
        "72": {"event_time": horizon, "horizon": horizon, "listener_running_after": False, "listener_stopped_before": False},
        "73": {"event_time": horizon, "horizon": horizon, "zone_view_available_after": False, "split_rules_available_after": False, "fallback_after": False},
        "74": {"event_time": horizon, "horizon": horizon, "listener_shutdown_order": 1, "key_destruction_order": 2, "key_destroyed": True},
        "75": {"current_time": horizon, "horizon": horizon, "new_connection_accepted": False},
        "76": {"current_time": horizon, "horizon": horizon, "route_accepted": False},
        "77": {"current_time": horizon, "horizon": horizon, "edge_private_object_present": False, "successful_edge_private_operations": []},
    }


def positive_fixture(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    profile = profile or load_profile()
    expectations = _expectations(profile)
    return {
        "fixture_class": "NON_DEPLOYABLE_POLICY_ORACLE_ONLY",
        "profile_id": profile["profile_id"],
        "execution_overlay": profile["execution_overlay"],
        "rows": {row: deepcopy(expectations[row]) for row in IMPLEMENTED_ROWS},
    }


def positive_condition_context(
    row: str, profile: dict[str, Any] | None = None
) -> TLSObservation:
    expected = _expectations(profile if profile is not None else load_profile())[row]
    return TLSObservation(deepcopy(expected), expected)


def evidence_fields(
    profile: dict[str, Any] | None = None,
) -> dict[str, frozenset[str]]:
    """Return the closed accepted field inventory for every implemented row."""

    expectations = _expectations(profile if profile is not None else load_profile())
    return {
        row: frozenset(expectations[row]) | TLS_IGNORED_OBSERVATIONS.get(row, frozenset())
        for row in IMPLEMENTED_ROWS
    }


PositiveContract = Callable[[dict[str, Any], dict[str, Any]], bool]


TLS_CONDITION_OWNED_ABSENCE_FIELDS: dict[str, frozenset[str]] = {
    "9A": frozenset(("mounted_chain_digest",)),
    "13A": frozenset(("subject_cn",)),
    "16": frozenset(("root_der_digest",)),
    "19": frozenset(("der_digest",)),
    "21": frozenset(("authenticated_validity",)),
    "22": frozenset(("logical_key_id",)),
    "23": frozenset(("purpose",)),
    "24": frozenset(("trust_row_digest",)),
    "42": frozenset(("token",)),
    "58": frozenset(("trust_bootstrap_digest", "initial_projection_digest")),
}


TLS_POSITIVE_CONTRACT_FIELDS: dict[str, frozenset[str]] = {
    "7": frozenset(("new_connection",)),
    "13A": frozenset(("hostname_authority",)),
    "15A": frozenset(("injected_condition", "fresh_run_required")),
    "39A": frozenset(("zone",)),
    "39B": frozenset(("owner", "scope")),
    "39C": frozenset(("independent_inventory",)),
    "41": frozenset(("opaque",)),
    "42": frozenset(("key_in_token",)),
    "48": frozenset(("verification_location", "root_source")),
    "56": frozenset(("identity_failure_injected",)),
    "62": frozenset(("resource",)),
    "63": frozenset(("resource",)),
    "64": frozenset(("resource",)),
    "65": frozenset(("resource",)),
    "66": frozenset(("resource",)),
    "67": frozenset(("resource", "exact_bytes")),
}


def _required_fields_present(
    row: str, expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    condition_owned = TLS_CONDITION_OWNED_ABSENCE_FIELDS.get(row, frozenset())
    return set(expected) - condition_owned <= set(observation)


def _no_additional_positive_decision(
    _expected: dict[str, Any], _observation: dict[str, Any]
) -> bool:
    return True


def _declared_positive_decisions(
    row: str, expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    fields = TLS_POSITIVE_CONTRACT_FIELDS.get(row, frozenset())
    if row == "15A":
        return (
            observation.get("injected_condition")
            in {
                "COMPROMISE",
                "WRONG_TRANSPORT_CERTIFICATE",
                "INVALID_TRANSPORT_PRIVATE_OPERATION",
            }
            and observation.get("fresh_run_required") is True
        )
    if row == "39B":
        return (
            observation.get("owner") == "MAIN_CAMPAIGN_MANAGER"
            and observation.get("scope")
            in {"EPHEMERAL_NETWORK_NAMESPACE", "EPHEMERAL_SPLIT_RESOLVER"}
        )
    return all(observation.get(field) == expected[field] for field in fields)


def _row_1_positive_contract(
    expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    authorities = observation.get("authorities")
    profiles = observation.get("profiles_by_authority")
    trust_inputs = observation.get("trust_inputs")
    required = set(expected["authorities"])
    if not (
        isinstance(authorities, list)
        and isinstance(profiles, dict)
        and isinstance(trust_inputs, list)
    ):
        return False
    if required.issubset(set(authorities)) and (
        len(authorities) != len(required) or set(authorities) != required
    ):
        return False
    if required.issubset(set(profiles)) and set(profiles) != required:
        return False
    return set(expected["trust_inputs"]).issubset(set(trust_inputs))


def _row_3_positive_contract(
    expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    advertised = observation.get("advertised_alpn")
    if not isinstance(advertised, list):
        return False
    required = set(expected["advertised_alpn"])
    return not required.issubset(set(advertised)) or (
        len(advertised) == len(required) and set(advertised) == required
    )


def _row_9b_positive_contract(
    _expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    batches = observation.get("serial_batches")
    methods = observation.get("generation_methods")
    return (
        isinstance(batches, list)
        and bool(batches)
        and all(isinstance(batch, list) and bool(batch) for batch in batches)
        and isinstance(methods, list)
        and bool(methods)
    )


def _has_member(field: str, member: Any) -> PositiveContract:
    def predicate(
        _expected: dict[str, Any], observation: dict[str, Any]
    ) -> bool:
        values = observation.get(field)
        return isinstance(values, list) and member in values

    return predicate


def _has_members(field: str, members: frozenset[Any]) -> PositiveContract:
    def predicate(
        _expected: dict[str, Any], observation: dict[str, Any]
    ) -> bool:
        values = observation.get(field)
        return isinstance(values, list) and members.issubset(set(values))

    return predicate


def _row_43a_positive_contract(
    _expected: dict[str, Any], observation: dict[str, Any]
) -> bool:
    return all(
        isinstance(observation.get(field), list)
        and "transport-tls-edge-signer" in observation[field]
        for field in ("edge_enumerable_keys", "edge_signable_keys")
    )


TLS_POSITIVE_CONTRACTS: dict[str, PositiveContract] = {
    row: _no_additional_positive_decision for row in IMPLEMENTED_ROWS
}
TLS_POSITIVE_CONTRACTS.update(
    {
        "1": _row_1_positive_contract,
        "3": _row_3_positive_contract,
        "9B": _row_9b_positive_contract,
        "15": _has_member("pre_run_root_operations", "SELF_SIGN_ROOT"),
        "41": lambda _expected, observation: isinstance(
            observation.get("key_count"), int
        )
        and observation["key_count"] >= 1,
        "43": _has_members(
            "acl", frozenset(("READ_OBJECT", "SIGN_CERTIFICATE_VERIFY"))
        ),
        "43A": _row_43a_positive_contract,
        "61": lambda _expected, observation: isinstance(
            observation.get("decision_sets_observed"), list
        )
        and bool(observation["decision_sets_observed"]),
        **{
            row: _has_members("methods", frozenset(("GET", "HEAD")))
            for row in ("62", "63", "64", "65", "66", "67")
        },
    }
)


def positive_contract_holds(
    row: str, observation: dict[str, Any], expected: dict[str, Any]
) -> bool:
    """Evaluate the row positive case without entering the condition registry."""

    if not _required_fields_present(row, expected, observation):
        return False
    try:
        contract = TLS_POSITIVE_CONTRACTS.get(row, _no_additional_positive_decision)
        return bool(contract(expected, observation)) and _declared_positive_decisions(
            row, expected, observation
        )
    except (KeyError, IndexError, TypeError, ValueError, PolicyError):
        return False


def validate_rule(row: str, observation: dict[str, Any], *, profile: dict[str, Any] | None = None) -> None:
    if row in UNRESOLVED_ROWS:
        raise PolicyError(f"TLS-{row}-UNRESOLVED", "canon does not decide this rule")
    if row in RECORDED_ROWS:
        raise PolicyError(f"TLS-{row}-RECORDED", "owned by BGOW-001.36 and not graded here")
    if row not in IMPLEMENTED_ROWS:
        raise PolicyError("TLS-MATRIX", f"row {row} is outside the pinned matrix")
    try:
        expected = _expectations(profile if profile is not None else load_profile())[row]
    except (KeyError, TypeError, ValueError, PolicyError):
        raise PolicyError(f"TLS-{row}", "the row expectation could not be constructed")
    if not isinstance(observation, dict):
        raise PolicyError(f"TLS-{row}", "observation is not an object")
    ignored = TLS_IGNORED_OBSERVATIONS.get(row, frozenset())
    unknown = sorted(set(observation) - set(expected) - ignored)
    if unknown:
        raise PolicyError(f"TLS-{row}-UNKNOWN-FIELD", "unknown evidence field(s): " + ", ".join(unknown))
    if not positive_contract_holds(row, observation, expected):
        raise PolicyError(
            f"TLS-{row}", "the row-specific positive contract was not satisfied"
        )
    validate_condition_context(row, TLSObservation(observation, expected))


def observe_coredns_artifact(root: Path = ROOT) -> dict[str, Any]:
    """Row 30 read from the accepted transport lock and its official by-digest CoreDNS pull receipt."""

    try:
        digest = validate_accepted_owner_locks(root)["transport"]["coredns_image_manifest_sha256"]
    except PolicyError:
        return {"artifact_source": "UNPINNED", "transport_lock_present": False,
                "coredns_digest_present": False, "coredns_digest_match": False}
    return {"artifact_source": "OFFICIAL_PINNED", "transport_lock_present": True, "coredns_digest_present": True,
            "coredns_digest_match": PINNED_IMAGES["coredns"].endswith("@sha256:" + digest)}


def validate_condition_context(row: str, context: TLSObservation) -> None:
    conditions = row_conditions("TLS", row)
    if tuple(condition.identifier.rsplit("-", 1)[-1] for condition in conditions) != TLS_CONDITIONS[row]:
        raise PolicyError(f"TLS-{row}-REGISTRY", "executable condition order drifted from the declaration")
    for condition in conditions:
        try:
            holds = condition.predicate(context)
        except (KeyError, IndexError, TypeError, ValueError, PolicyError):
            holds = False
        if not holds:
            raise PolicyError(condition.identifier, condition.refusal_reason)


def validate_fixture(fixture: dict[str, Any], *, profile: dict[str, Any] | None = None) -> None:
    profile = profile or load_profile()
    if fixture.get("fixture_class") != "NON_DEPLOYABLE_POLICY_ORACLE_ONLY":
        raise PolicyError("TLS-FIXTURE", "fixture is not marked non-deployable")
    rows = fixture.get("rows")
    if not isinstance(rows, dict) or set(rows) != set(IMPLEMENTED_ROWS):
        raise PolicyError("TLS-MATRIX", "fixture row set does not exactly equal the implemented matrix")
    for row in IMPLEMENTED_ROWS:
        validate_rule(row, rows[row], profile=profile)


def mutate_fixture(fixture: dict[str, Any], row: str, path: str, value: Any) -> dict[str, Any]:
    result = deepcopy(fixture)
    set_nested(result["rows"][row], path, value)
    return result


def observed_value(fixture: dict[str, Any], row: str, path: str) -> Any:
    return nested(fixture["rows"][row], path)
