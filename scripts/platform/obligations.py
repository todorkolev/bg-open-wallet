"""Manager-pinned condition declarations for the BGOW-001.05 proof tables.

The names are negative-case/guard decisions, never caller assertions.  Runtime
validators bind them to concrete observations in ``tls_matrix`` and
``bootstrap``.  Row inventories are derived from these declarations; there is
no second hand-written implemented-row list.
"""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any, Callable, Iterator


def _names(value: str) -> tuple[str, ...]:
    return tuple(value.split()) if value else ()


TLS_CONDITIONS: dict[str, tuple[str, ...]] = {
    "1": _names("missing_authority_profile_coverage alternate_authority_source partial_authority_profile public_ca_reuse production_trust_reuse"),
    "2": _names("older_protocol newer_protocol other_cipher_suite"),
    "3": _names("other_negotiated_alpn missing_h2_offer missing_http11_offer"),
    "4": _names("poa_http11 poa_other_protocol"),
    "5": _names("accepted_early_data"),
    "6": _names("resumed_session accepted_resumption_ticket accepted_resumption_psk"),
    "7": _names("missing_fresh_certificate_verify certificate_verify_count_not_one"),
    "8": _names("wrong_trust_domain missing_root extra_root wrong_root_artifact_id wrong_root_logical_key_id non_self_signed_root wrong_root_curve wrong_root_signature_hash root_ca_false wrong_root_path_length missing_root_key_usage extra_root_key_usage substituted_root_key_usage"),
    "8A": _names("wrong_root_not_before wrong_root_not_after root_validity_over_61_days"),
    "9": _names("wrong_leaf_artifact_id wrong_leaf_logical_key_id wrong_leaf_curve wrong_leaf_signature_hash leaf_ca_true wrong_leaf_key_usage wrong_leaf_eku aki_root_ski_mismatch missing_ski multiple_edge_leaves intermediate_certificate missing_root_certificate wrong_leaf_root_chain"),
    "9A": _names("missing_mounted_chain different_mounted_chain writable_chain_mount mutable_chain_copy tls_uses_different_chain"),
    "9B": _names("zero_serial negative_serial wrong_serial_width fixed_serial deterministic_serial non_csprng_serial"),
    "10": _names("wrong_leaf_not_before wrong_leaf_not_after leaf_validity_over_61_days expired_leaf_accepted not_yet_valid_leaf_accepted locally_rewritten_validity"),
    "11": _names("wrong_leaf_issuer direct_non_broker_issuance_caller"),
    "12": _names("additional_machine_profile_edge_leaf"),
    "13": _names("missing_dns_san extra_dns_san wildcard_san ip_san uri_san email_san case_changed_san non_profile_san"),
    "13A": _names("wrong_subject_cn missing_subject_cn cn_hostname_fallback"),
    "14": _names("leaf_issued_at_run_start leaf_issued_after_run_start"),
    "15": _names("third_root_private_operation second_edge_leaf root_private_operation_after_leaf"),
    "15A": _names("continue_compromised_run online_revocation_workaround certificate_substitution reuse_invalidated_run"),
    "16": _names("missing_transport_root_der different_transport_root_der wrong_sidecar_filename wrong_sidecar_encoding wrong_distribution_channel"),
    "17": _names("downloaded_root discovered_root aia_root dns_root other_network_derived_root"),
    "18": _names("sidecar_accepted_before_bootstrap sidecar_matched_before_bootstrap sidecar_installed_before_bootstrap sidecar_derived_bootstrap_trust"),
    "19": _names("missing_der_digest mismatched_der_digest wrong_digest_algorithm"),
    "20": _names("spki_parse_failure spki_mismatch"),
    "21": _names("missing_authenticated_validity mismatched_authenticated_validity"),
    "22": _names("missing_logical_key mismatched_logical_key"),
    "23": _names("missing_transport_purpose wrong_transport_purpose"),
    "24": _names("missing_transport_trust_row transport_trust_row_mismatch"),
    "25": _names("cross_run_trust_reuse"),
    "26": _names("authority_outside_inventory"),
    "27": _names("global_root_install system_trust_store_mutation jvm_global_trust_store_mutation"),
    "28": _names("certificate_clickthrough warning_override disabled_verification equivalent_trust_bypass"),
    "29": _names("wrong_coredns_version"),
    "30": _names("unofficial_coredns_artifact missing_transport_lock absent_coredns_digest coredns_digest_mismatch"),
    "31": _names("public_zone shared_zone zone_digest_drift zone_record_change zone_target_change zone_ttl_change zone_byte_serialization_change observable_answer_change"),
    "31A": _names("root_zone_authority different_zone_apex more_specific_zone canonical_zone_partition records_served_without_apex_authority"),
    "32": _names("missing_zone_name extra_zone_name case_changed_zone_name non_profile_zone_name"),
    "33": _names("missing_a_record undeclared_address_record different_edge_target authorities_split_across_edges undeclared_aaaa_record"),
    "34": _names("wrong_dns_ttl"),
    "35": _names("wildcard_record wildcard_derived_success"),
    "36": _names("in_scope_ns_record in_scope_delegation_path"),
    "37": _names("zone_forwarding zone_fallthrough public_dns_retry"),
    "38": _names("owner_set_changed address_set_changed ttl_changed authority_classification_changed canonical_zone_bytes_changed canonical_zone_digest_changed"),
    "39": _names("unknown_name_success unknown_name_referral unknown_name_fallback unknown_name_nodata non_authoritative_unknown_failure"),
    "39A": _names("another_zone_resolver multiple_zone_resolvers container_default_fallback public_fallback direct_public_resolution"),
    "39B": _names("global_resolver_mutation permanent_resolver_mutation another_host_zone_resolver host_public_fallback early_resolver_removal retained_resolver_state"),
    "39C": _names("unrelated_host_scope_mutation unrelated_container_scope_mutation orphan_resolver_state resolver_persistence_after_horizon"),
    "40": _names("wrong_component_owner shared_component_owner missing_component_owner ambiguous_component_owner wrong_tls_terminator wrong_crypto_stack multiple_edge_addresses wrong_listener_transport wrong_listener_port"),
    "41": _names("extra_edge_signing_key wrong_edge_signing_key exportable_edge_key pem_private_key_copy jks_private_key_copy pkcs12_private_key_copy environment_private_key_copy command_line_private_key_copy image_layer_private_key_copy volume_private_key_copy backup_private_key_copy evidence_private_key_copy file_key_fallback memory_key_fallback"),
    "42": _names("missing_transport_token wrong_transport_token key_outside_transport_token"),
    "43": _names("edge_write_access edge_generate_access edge_import_access edge_export_access edge_delete_access edge_administrative_access edge_general_sign_access broad_token_visibility wrong_pin_mode wrong_pin_location other_signature_purpose"),
    "43A": _names("edge_enumerates_transport_root edge_signs_with_transport_root edge_enumerates_non_edge_key edge_signs_with_non_edge_key application_loads_pkcs11_module application_reads_edge_pin application_obtains_edge_private_key"),
    "44": (),
    "45": (),
    "46": _names("plaintext_upstream unilateral_tls_upstream non_spiffe_upstream mismatched_spiffe_identity"),
    "47": _names("forwarded_header_establishes_identity x_forwarded_header_establishes_identity equivalent_forwarded_claim_establishes_identity"),
    "48": _names("missing_client_root wrong_client_root untrusted_leaf_reaches_http root_substitution_reaches_http"),
    "49": _names("missing_or_mismatched_san_reaches_http cn_fallback_reaches_http wildcard_reaches_http non_exact_san_reaches_http"),
    "50": _names("missing_sni_reaches_http mismatched_sni_reaches_http missing_sni_reaches_upstream mismatched_sni_reaches_upstream"),
    "51": _names("wrong_hostname_reaches_http cn_fallback_hostname_reaches_http disabled_hostname_verification_reaches_http wildcard_hostname_reaches_http"),
    "52": _names("missing_pkcs11_provider wrong_pkcs11_provider provider_loss provider_failure_allows_handshake provider_failure_allows_file_fallback provider_failure_allows_other_fallback"),
    "53": _names("missing_edge_pin wrong_edge_pin exposed_edge_pin wrong_pin_delivery pin_failure_allows_handshake pin_failure_allows_fallback"),
    "54": _names("missing_transport_token wrong_transport_token token_loss token_outside_isolation token_failure_allows_handshake token_failure_allows_fallback"),
    "55": _names("missing_edge_key wrong_edge_key unauthorized_edge_key broader_key_access key_failure_allows_handshake key_failure_allows_fallback"),
    "56": _names("identity_failure_serves_request identity_failure_leaves_connection_open identity_failure_causes_file_fallback identity_failure_causes_plaintext_fallback"),
    "57": _names("server_pin_mismatch transport_root_row_mismatch projection_sequence_not_zero projection_bootstrap_binding_mismatch projection_embedded_digest_mismatch http_before_all_binding_checks aggregate_binding_success_masks_failure binding_checks_not_independent"),
    "58": _names("missing_trust_bootstrap_digest mismatched_trust_bootstrap_digest missing_initial_projection_digest mismatched_initial_projection_digest bootstrap_binding_masks_projection_failure projection_binding_masks_bootstrap_failure"),
    "59": _names("pem_key_fallback filesystem_key_fallback memory_import_key_fallback other_file_key_fallback"),
    "60": _names("tls_plaintext_downgrade mtls_plaintext_downgrade"),
    "61": _names("early_dynamic_route_removal late_dynamic_route_removal surviving_dynamic_admission mixed_route_set_observed"),
    "62": _names("status_mutation_method non_final_status_bytes non_exact_status_bytes dynamic_status_route"),
    "63": _names("trust_mutation_method non_final_trust_bytes non_exact_trust_bytes"),
    "64": _names("time_mutation_method non_final_time_bytes non_exact_time_bytes"),
    "65": _names("certification_mutation_method non_final_certification_bytes non_exact_certification_bytes"),
    "66": _names("release_mutation_method non_final_release_bytes non_exact_release_bytes"),
    "67": _names("mutable_history non_content_addressed_history history_write_method"),
    "68": (),
    "69": _names("dynamic_dns_service non_static_dns_service dns_stops_early dns_serves_at_horizon dns_serves_after_horizon"),
    "70": _names("dynamic_plane_handshake nonconformant_static_handshake tls_stops_early tls_handshake_at_or_after_horizon"),
    "71": _names("edge_key_used_for_other_purpose edge_key_destroyed_early edge_key_missing_before_horizon edge_key_custody_at_or_after_horizon"),
    "72": _names("listener_transition_not_at_horizon listener_stops_early listener_remains_at_or_after_horizon"),
    "73": _names("resolver_scope_stops_early resolver_scope_remains_after_horizon resolver_falls_through_after_horizon"),
    "74": _names("edge_key_destroyed_early edge_key_destroyed_before_listener_shutdown edge_key_custody_survives"),
    "75": _names("connection_accepted_at_horizon connection_accepted_after_horizon"),
    "76": _names("route_accepted_at_or_after_horizon"),
    "77": _names("certificate_verify_after_horizon general_sign_after_horizon key_generation_after_horizon key_import_after_horizon key_export_after_horizon key_derivation_after_horizon other_private_key_use_after_horizon edge_private_custody_survives"),
}


BOOTSTRAP_CONDITIONS: dict[str, tuple[str, ...]] = {
    "1": _names("incomplete_key_history_coverage wrong_covered_key_scope current_cardinality_not_one next_cardinality_not_zero certificate_not_bound_to_current_key"),
    "2": _names("rp_registry_not_sequence_zero pid_status_not_sequence_zero trusted_time_not_sequence_zero genesis_bytes_not_exact genesis_bytes_not_immutable genesis_not_compact_jws genesis_not_durably_staged genesis_issued_at_not_run_start genesis_expiry_not_run_start_plus_24h signer_not_current_at_signature signer_not_current_through_run_start"),
    "3": _names("wrong_bootstrap_profile wrong_bootstrap_artifact wrong_bootstrap_signer wrong_signature_algorithm wrong_wire_serialization malformed_compact_jws_wire invalid_compact_jws_signature payload_field_set_mismatch trust_root_field_set_mismatch trust_root_order_mismatch trust_root_cardinality_mismatch trust_root_value_source_mismatch trust_root_exact_values_mismatch key_history_field_set_mismatch key_history_order_mismatch key_history_coverage_incomplete key_history_binding_mismatch duplicate_key_history_name_sequence missing_key_history_required_value unknown_key_history_member genesis_digest_field_set_mismatch genesis_digest_formula_mismatch bootstrap_signer_history_mismatch projection_signer_history_mismatch signature_outside_generated_at_second client_build_preceded_signature timestamp_order_invalid preparation_gap_over_15m"),
    "4": _names("stored_bootstrap_bytes_not_exact bootstrap_not_durably_stored bootstrap_key_destroyed_before_storage"),
    "5": _names("durable_storage_incomplete destruction_not_after_generated_at destruction_not_before_run_start non_atomic_terminal_transition private_key_not_destroyed signing_not_after_mismatch row_not_retired_validation_only current_row_survives next_row_survives public_row_not_retained_through_bootstrap_expiry public_row_not_retained_through_release_history_horizon"),
    "5A": _names("second_bootstrap_signature bootstrap_use_after_destruction generated_replacement_key imported_replacement_key authorized_other_private_version"),
    "6": _names("successor_not_staged_before_run_start wrong_successor_logical_key successor_public_row_not_staged multiple_next_rows next_on_other_covered_key wrong_sequence_zero_cutover"),
    "7": _names("prepared_before_bootstrap_terminal prepared_before_next_key_staging prepared_at_or_after_run_start projection_not_prepared missing_bootstrap_digest missing_terminal_bootstrap_row missing_current_trust_signer missing_next_trust_signer"),
    "8": _names("projection_signature_outside_run_start_second projection_issued_at_not_exact_run_start projection_expiry_not_run_start_plus_24h projection_payload_not_prepared_payload"),
    "9A": _names("mutable_signed_triple non_rfc3339_utc_seconds_triple invalid_timestamp_order preparation_gap_over_15m teardown_not_expires_at duration_not_over_24h duration_over_30d machine_literal_mismatch locally_derived_horizon locally_rewritten_horizon locally_extended_horizon missing_initial_projection_signature wrong_initial_projection_signature"),
    "9B": _names("invalid_accepted_context_schema signed_horizon_binding_mismatch bootstrap_binding_mismatch initial_projection_binding_mismatch transport_binding_mismatch"),
    "10": _names("missing_bootstrap_compact_jws missing_bootstrap_signer_spki_digest missing_initial_projection_jws_digest missing_transport_root_der bootstrap_not_preexisting embedded_digest_formula_mismatch"),
    "11": _names("bootstrap_input_not_embedded projection_input_not_embedded transport_root_input_not_embedded bootstrap_generation_did_not_precede_build"),
    "12": _names("wrong_trust_bootstrap_digest wrong_initial_projection_digest non_lowercase_bootstrap_digest_formula non_lowercase_projection_digest_formula"),
    "13": _names("unknown_genesis_artifact publication_before_run_start inactive_horizon missing_projection_signature mutated_prestaged_bytes prior_traffic prior_credential_issuance prior_current_head_publication prior_consumer_acceptance"),
    "14": _names("rp_registry_successor_late pid_status_successor_late trusted_time_successor_late"),
    "15": _names("subsequent_head_before_run_start inactive_horizon missing_initial_projection artifact_specific_rule_failure"),
    "16": _names("traffic_before_run_start traffic_without_active_horizon traffic_without_initial_projection_signature"),
    "17": _names("issuance_before_run_start issuance_without_active_horizon issuance_without_initial_projection_signature"),
    "18": _names("consumer_acceptance_before_run_start consumer_acceptance_without_active_horizon consumer_acceptance_without_initial_projection_signature"),
    "19": _names("genesis_not_staged_before_bootstrap_signature bootstrap_not_signed_during_generated_at_second bootstrap_not_stored_before_destruction bootstrap_key_not_destroyed_before_run_start trust_successor_not_staged_before_run_start projection_not_prepared_before_run_start projection_not_signed_during_run_start_second"),
    "20": _names("reused_run_id reused_signed_triple reused_bootstrap_triple backdated_generated_at backdated_run_start"),
    "21": (),
}


TLS_ROWS = tuple(TLS_CONDITIONS)
BOOTSTRAP_ROWS = tuple(BOOTSTRAP_CONDITIONS)


Predicate = Callable[[Any], bool]
FailingCase = Callable[[Any], Any]


@dataclass(frozen=True)
class ExecutableCondition:
    """One manager-pinned condition with its enforcement and isolated case."""

    identifier: str
    table: str
    row: str
    predicate: Predicate
    refusal_reason: str
    failing_case: FailingCase


CONDITION_REGISTRY: "OrderedDict[str, ExecutableCondition]" = OrderedDict()


def register_condition(condition: ExecutableCondition) -> None:
    if condition.identifier in CONDITION_REGISTRY:
        raise RuntimeError(f"duplicate executable condition: {condition.identifier}")
    expected_prefix = f"{condition.table}-{condition.row}-"
    if not condition.identifier.startswith(expected_prefix):
        raise RuntimeError(f"condition identifier has wrong row prefix: {condition.identifier}")
    CONDITION_REGISTRY[condition.identifier] = condition


def row_conditions(table: str, row: str) -> tuple[ExecutableCondition, ...]:
    declarations = TLS_CONDITIONS if table == "TLS" else BOOTSTRAP_CONDITIONS
    return tuple(
        CONDITION_REGISTRY[f"{table}-{row}-{name}"]
        for name in declarations[row]
        if f"{table}-{row}-{name}" in CONDITION_REGISTRY
    )


@contextmanager
def disabled_predicate(identifier: str) -> Iterator[None]:
    """Replace exactly one registered predicate and restore it on every exit."""

    original = CONDITION_REGISTRY[identifier]
    CONDITION_REGISTRY[identifier] = replace(original, predicate=lambda _: True)
    try:
        yield
    finally:
        CONDITION_REGISTRY[identifier] = original
