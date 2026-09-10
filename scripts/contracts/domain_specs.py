"""Exact executable vocabulary for the 44 canonical BGOW contract boundaries.

Composite contracts are deliberately represented as multiple messages and
independent named state machines.  The vocabulary never merges transport,
domain, key-history, publication or result states merely to fit one enum.
"""

from __future__ import annotations


SYNTHETIC_WEBAUTHN_RP_ID = "selfcare.bg-open-wallet.test"
SYNTHETIC_WEBAUTHN_ORIGIN = f"https://{SYNTHETIC_WEBAUTHN_RP_ID}"


def msg(name: str, operation: str, *fields: tuple[str, str]) -> dict[str, object]:
    return {"name": name, "operation": operation, "fields": fields}


def sm(name: str, states: tuple[str, ...], *transitions: tuple[str, str]) -> dict[str, object]:
    return {"name": name, "states": states, "transitions": transitions}


def spec(
    domain: str,
    protocol: str,
    messages: tuple[dict[str, object], ...],
    machines: tuple[dict[str, object], ...],
    errors: tuple[str, ...],
    invariants: tuple[str, ...],
    *,
    future: dict[str, object] | None = None,
    full: dict[str, object] | None = None,
) -> dict[str, object]:
    # A one-element tuple is easy to omit accidentally in the declarative
    # table.  Normalize it here while the executable validator still checks
    # the resulting machine collection and every transition.
    if isinstance(machines, dict):
        machines = (machines,)
    return {
        "domain": domain,
        "protocol": protocol,
        "messages": messages,
        "state_machines": machines,
        "errors": errors,
        "invariants": invariants,
        "future": future,
        # The SYNTHETIC_FULL_V1 branch of the SAME canonical boundary, present
        # only where the FULL selection routes a boundary the parent overlay
        # disables. It is a materialised domain vocabulary, not a promotion
        # note: `future` stays what it was and keeps its NOT_ADMITTED state,
        # because a real external actor is still gated.
        "full": full,
    }


def full_branch(
    domain: str,
    protocol: str,
    messages: tuple[dict[str, object], ...],
    machines: tuple[dict[str, object], ...],
    errors: tuple[str, ...],
    invariants: tuple[str, ...],
) -> dict[str, object]:
    """A materialised SYNTHETIC_FULL_V1 domain vocabulary for one boundary."""
    if isinstance(machines, dict):
        machines = (machines,)
    return {
        "domain": domain,
        "protocol": protocol,
        "messages": messages,
        "state_machines": machines,
        "errors": errors,
        "invariants": invariants,
        "future": None,
        "full": None,
    }


def disabled(
    domain: str,
    protocol: str,
    error_prefix: str,
    future_domain: str,
    future_messages: tuple[str, ...],
    future_states: tuple[str, ...],
    invariants: tuple[str, ...],
    full: dict[str, object] | None = None,
) -> dict[str, object]:
    return spec(
        domain,
        "synthetic-disabled-gate-v1",
        (msg("disabled_invocation", "VERIFY_NO_ROUTE"),),
        (),
        (f"{error_prefix}_DISABLED", f"{error_prefix}_INVOCATION_REJECTED", f"{error_prefix}_NO_ROUTE"),
        (
            "ACTIVE_ROUTE_PROCESS_IMAGE_ENDPOINT_CREDENTIAL_EGRESS_QUEUE_DATABASE_AND_STATE_ABSENT",
            "INVOCATION_REJECTS_BEFORE_CALL_QUEUE_RETRY_OR_DURABLE_STATE",
            *invariants,
        ),
        future={
            "domain": future_domain,
            "messages": future_messages,
            "protocol": protocol,
            "states": future_states,
            "promotion_state": "NOT_ADMITTED",
        },
        full=full,
    )


CONTRACT_SPECS: dict[str, dict[str, object]] = {
    "CTR-001": spec(
        "wallet_unit_authority", "wallet-unit-lifecycle-v1",
        (
            msg("install_unit", "INSTALL_WALLET_UNIT", ("account_handle", "id128"), ("unit_handle", "id128"), ("installation_binding_digest", "digest"), ("run_id_binding", "id128"), ("project_activation_phase", "enum:PROJECT_PENDING"), ("arf_unit_state", "enum:INSTALLED")),
            msg("activate_unit", "ACTIVATE_WALLET_UNIT", ("account_handle", "id128"), ("unit_handle", "id128"), ("activation_request_id", "id128"), ("activation_binding_digest", "digest"), ("activation_attempt", "integer"), ("challenge_issued_at", "timestamp"), ("challenge_expires_at", "timestamp"), ("webauthn_credential_id", "id128"), ("webauthn_rp_id", f"enum:{SYNTHETIC_WEBAUTHN_RP_ID}"), ("webauthn_origin", f"enum:{SYNTHETIC_WEBAUTHN_ORIGIN}"), ("webauthn_user_verification", "enum:VERIFIED"), ("webauthn_confirmation_digest", "digest"), ("independent_recovery_enrollment", "enum:CONFIRMED"), ("recovery_enrollment_receipt_digest", "digest"), ("keystore_key_digest", "digest"), ("selected_keystore_evidence_digest", "digest"), ("selected_keystore_result", "enum:PASS"), ("user_control_challenge", "challenge256"), ("user_control_proof_digest", "digest"), ("user_control_result", "enum:PASS"), ("future_attestation_capability", "enum:AUTHORIZED"), ("idempotency_disposition", "enum:FIRST_COMMIT,SAME_COMMITTED_RESULT"), ("project_activation_phase", "enum:COMMITTED"), ("arf_resulting_state", "enum:OPERATIONAL"), ("cancelled", "false"), ("abandoned", "false"), ("activation_receipt_digest", "digest"), ("credential_flow_wia_count", "integer"), ("credential_flow_ka_count", "integer")),
            msg("reconcile_activation", "RECONCILE_WALLET_UNIT_ACTIVATION", ("activation_request_id", "id128"), ("activation_binding_digest", "digest"), ("prior_result_digest", "digest"), ("result_digest", "digest"), ("resolution", "enum:SAME_COMMITTED_RESULT,CANCELLED_NON_OPERATIONAL,ABANDONED_NON_OPERATIONAL,AMBIGUOUS_NON_OPERATIONAL,CONFLICT_REJECTED"), ("attempt_count", "integer"), ("side_effect_count", "integer"), ("arf_resulting_state", "enum:OPERATIONAL,INSTALLED")),
            msg("issue_process_wia", "ISSUE_ONE_PROCESS_WIA", ("issuance_process_id", "id128"), ("unit_handle", "id128"), ("run_id", "id128"), ("target_issuer", "uri"), ("c_nonce", "challenge256"), ("c_nonce_issued_at", "timestamp"), ("c_nonce_expires_at", "timestamp"), ("wia_compact_jwt", "compact_jws"), ("wia_sha256", "digest"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("planned_teardown_at", "timestamp"), ("trusted_wia_root_digest", "digest"), ("signer_state", "enum:CURRENT"), ("wallet_instance_status", "enum:NOT_REVOKED"), ("process_wia_count", "integer"), ("maximum_use_count", "integer"), ("observed_use_count", "integer"), ("replay_cache_key_digest", "digest")),
            msg("issue_pid_nonce_bound_ka", "ISSUE_PID_NONCE_BOUND_KA", ("issuance_process_id", "id128"), ("unit_handle", "id128"), ("run_id", "id128"), ("credential_format", "enum:PID_MDOC,PID_SD_JWT_VC"), ("credential_ordinal", "integer"), ("target_issuer", "uri"), ("c_nonce", "challenge256"), ("c_nonce_issued_at", "timestamp"), ("c_nonce_expires_at", "timestamp"), ("wia_sha256", "digest"), ("ka_compact_jwt", "compact_jws"), ("ka_sha256", "digest"), ("expected_target_keys", "jwk_list"), ("expected_target_key_jkts", "jkt_list"), ("target_key_ordinals", "integer_list"), ("ordered_target_key_set_sha256", "digest"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("planned_teardown_at", "timestamp"), ("trusted_ka_root_digest", "digest"), ("signer_state", "enum:CURRENT"), ("key_storage_status", "enum:NOT_REVOKED"), ("maximum_use_count", "integer"), ("observed_use_count", "integer"), ("replay_cache_key_digest", "digest")),
            msg("issue_poa_nonce_bound_ka", "ISSUE_POA_30_KEY_NONCE_BOUND_KA", ("issuance_process_id", "id128"), ("unit_handle", "id128"), ("run_id", "id128"), ("target_issuer", "uri"), ("c_nonce", "challenge256"), ("c_nonce_issued_at", "timestamp"), ("c_nonce_expires_at", "timestamp"), ("wia_sha256", "digest"), ("ka_compact_jwt", "compact_jws"), ("ka_sha256", "digest"), ("expected_target_keys", "jwk_list"), ("expected_target_key_jkts", "jkt_list"), ("target_key_ordinals", "integer_list"), ("ordered_target_key_set_jcs", "base64url"), ("ordered_target_key_set_sha256", "digest"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("planned_teardown_at", "timestamp"), ("trusted_ka_root_digest", "digest"), ("signer_state", "enum:CURRENT"), ("key_storage_status", "enum:NOT_REVOKED"), ("maximum_use_count", "integer"), ("observed_use_count", "integer"), ("replay_cache_key_digest", "digest")),
            msg("change_unit_status", "CHANGE_WALLET_UNIT_STATUS", ("unit_handle", "id128"), ("target_status", "enum:OPERATIONAL,VALID,REVOKED"), ("authority_receipt_digest", "digest")),
        ),
        (
            sm("wallet_unit_lifecycle", ("INSTALLED", "OPERATIONAL", "VALID", "REVOKED"), ("INSTALLED", "OPERATIONAL"), ("INSTALLED", "REVOKED"), ("OPERATIONAL", "VALID"), ("VALID", "OPERATIONAL"), ("OPERATIONAL", "REVOKED"), ("VALID", "REVOKED")),
            sm("activation_transaction", ("PROJECT_PENDING", "COMMITTED_OPERATIONAL", "CANCELLED_NON_OPERATIONAL", "ABANDONED_NON_OPERATIONAL", "AMBIGUOUS_NON_OPERATIONAL", "CONFLICT_REJECTED"), ("PROJECT_PENDING", "COMMITTED_OPERATIONAL"), ("PROJECT_PENDING", "CANCELLED_NON_OPERATIONAL"), ("PROJECT_PENDING", "ABANDONED_NON_OPERATIONAL"), ("PROJECT_PENDING", "AMBIGUOUS_NON_OPERATIONAL"), ("PROJECT_PENDING", "CONFLICT_REJECTED")),
            sm("wia_process", ("REQUESTED", "ACTIVE", "COMPLETED", "EXPIRED", "INVALIDATED"), ("REQUESTED", "ACTIVE"), ("ACTIVE", "COMPLETED"), ("ACTIVE", "EXPIRED"), ("ACTIVE", "INVALIDATED")),
            sm("ka_use", ("REQUESTED", "ISSUED", "CONSUMED", "REPLACED_AFTER_INVALID_NONCE", "EXPIRED", "INVALIDATED"), ("REQUESTED", "ISSUED"), ("ISSUED", "CONSUMED"), ("ISSUED", "REPLACED_AFTER_INVALID_NONCE"), ("ISSUED", "EXPIRED"), ("ISSUED", "INVALIDATED")),
        ),
        ("WUA_REPLAY", "WUA_BINDING_FAILED", "WUA_RECOVERY_ENROLLMENT_REQUIRED", "WUA_USER_CONTROL_FAILED", "WUA_AMBIGUOUS_RESULT", "WUA_ACTIVATION_ATTESTATION_PROHIBITED", "WUA_WIA_WIRE_INVALID", "WUA_KA_WIRE_INVALID", "WUA_NONCE_BINDING_MISMATCH", "WUA_KEY_BINDING_MISMATCH", "WUA_ATTESTATION_EXPIRED", "WUA_ATTESTATION_REPLAY"),
        (
            "ACCOUNT_UNIT_WEBAUTHN_AND_CHALLENGE_IDENTIFIERS_HAVE_AT_LEAST_128_BITS_ENTROPY",
            "PROJECT_PENDING_ACTIVATION_AND_PROJECT_LOCAL_HOLD_ARE_ORTHOGONAL_TO_THE_EXACT_ARF_WALLET_UNIT_LIFECYCLE",
            "ACTIVATION_ISSUES_NO_WIA_OR_KA_AND_ACCEPTS_NO_ACTIVATION_TIME_WIA_OR_KA",
            "WIA_AND_KA_ARE_LOW_S_ES256_COMPACT_JWS_WITH_VALID_P256_KEYS_VERIFIED_DER_LEAF_TO_ROOT_X5C_WITH_ROOT_OMITTED_NO_KID_EXACT_REGISTERED_TYP_AND_FIFTEEN_MINUTE_ONE_USE_LIFETIME",
            "KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL",
        ),
    ),
    "CTR-002": spec(
        "pid_pair_and_poa_grant", "openid4vci-pid-pair-v1",
        (
            msg("verify_android_callback_association", "VERIFY_ANDROID_CALLBACK_ASSOCIATION", ("run_id", "id128"), ("run_hex", "run_hex"), ("callback_uri", "uri"), ("association_uri", "uri"), ("application_id", "application_id"), ("association_document_bytes", "base64url"), ("association_document_sha256", "digest"), ("release_application_identity_digest", "digest"), ("android_signer_certificate_fingerprint", "sha256_fingerprint"), ("android_manifest_digest", "digest"), ("system_trust_root_digest", "digest"), ("system_trust_root_state", "enum:INSTALLED"), ("split_dns_digest", "digest"), ("split_dns_state", "enum:CONFIGURED"), ("os_verification_evidence_digest", "digest"), ("os_association_state", "enum:VERIFIED"), ("link_open_application_id", "application_id"), ("link_open_state", "enum:VERIFIED"), ("teardown_plan_digest", "digest")),
            msg("verify_ios_callback_association", "VERIFY_IOS_CALLBACK_ASSOCIATION", ("run_id", "id128"), ("run_hex", "run_hex"), ("callback_uri", "uri"), ("association_uri", "uri"), ("application_id", "application_id"), ("association_document_bytes", "base64url"), ("association_document_sha256", "digest"), ("release_application_identity_digest", "digest"), ("ios_entitlement_digest", "digest"), ("developer_mode_state", "enum:ENABLED"), ("direct_origin_fetch_state", "enum:VERIFIED_NO_CDN"), ("system_trust_root_digest", "digest"), ("system_trust_root_state", "enum:INSTALLED"), ("split_dns_digest", "digest"), ("split_dns_state", "enum:CONFIGURED"), ("os_verification_evidence_digest", "digest"), ("os_association_state", "enum:VERIFIED"), ("link_open_application_id", "application_id"), ("link_open_state", "enum:VERIFIED"), ("teardown_plan_digest", "digest")),
            msg("pid_authorization_par", "SUBMIT_PID_PAR", ("authorization_request_id", "id128"), ("authorization_kind", "enum:INITIAL,ORDINARY_REISSUANCE,LOST_UNIT_REPLACEMENT"), ("run_id", "id128"), ("client_id", "uri"), ("callback_uri", "uri"), ("authorization_server_issuer", "uri"), ("authorization_endpoint", "uri"), ("par_endpoint", "uri"), ("oauth_state", "challenge256"), ("pkce_challenge", "challenge256"), ("pkce_method", "enum:S256"), ("response_type", "enum:code"), ("scope", "enum:pid_mdoc pid_sd_jwt_vc proof_of_age_replenishment"), ("ordinary_dpop_jwk", "p256_jwk"), ("ordinary_dpop_jkt", "challenge256"), ("poa_dpop_jwk", "p256_jwk"), ("poa_dpop_jkt", "challenge256"), ("poa_par_dpop_proof", "compact_jws"), ("accepted_proof_digest", "digest"), ("wia_compact_jwt", "compact_jws"), ("wia_digest", "digest"), ("wia_pop_proof", "compact_jws"), ("wia_pop_digest", "digest"), ("trusted_now", "timestamp"), ("callback_association_digest", "digest"), ("par_request_uri", "request_uri"), ("par_expires_in", "integer"), ("authorization_transaction_binding_digest", "digest")),
            msg("pid_authorization_callback", "CONSUME_PID_AUTHORIZATION_CALLBACK", ("authorization_request_id", "id128"), ("run_id", "id128"), ("client_id", "uri"), ("platform", "enum:ANDROID,IOS"), ("application_id", "application_id"), ("callback_uri", "uri"), ("callback_association_digest", "digest"), ("oauth_state", "challenge256"), ("expected_oauth_state", "challenge256"), ("authorization_code", "challenge256"), ("authorization_code_expires_at", "timestamp"), ("authorization_code_maximum_use_count", "integer"), ("par_request_uri", "request_uri"), ("issuer", "uri"), ("ordinary_dpop_jkt", "challenge256"), ("poa_dpop_jkt", "challenge256"), ("accepted_proof_digest", "digest"), ("wia_digest", "digest"), ("authorization_transaction_binding_digest", "digest")),
            msg("pid_token_exchange", "EXCHANGE_PID_AUTHORIZATION_CODE", ("authorization_request_id", "id128"), ("run_id", "id128"), ("client_id", "uri"), ("authorization_code", "challenge256"), ("authorization_code_digest", "digest"), ("pkce_verifier", "challenge256"), ("pkce_challenge", "challenge256"), ("pkce_verifier_digest", "digest"), ("par_request_uri", "request_uri"), ("oauth_state", "challenge256"), ("issuer", "uri"), ("callback_association_digest", "digest"), ("authorization_transaction_binding_digest", "digest"), ("grant_type", "enum:authorization_code"), ("callback_uri", "uri"), ("token_endpoint", "uri"), ("ordinary_dpop_jwk", "p256_jwk"), ("ordinary_dpop_jkt", "challenge256"), ("poa_dpop_jwk", "p256_jwk"), ("poa_dpop_jkt", "challenge256"), ("ordinary_dpop_proof", "compact_jws"), ("poa_token_dpop_proof", "compact_jws"), ("accepted_proof_digest", "digest"), ("wia_compact_jwt", "compact_jws"), ("wia_digest", "digest"), ("wia_pop_proof", "compact_jws"), ("wia_pop_digest", "digest"), ("trusted_now", "timestamp"), ("access_token", "base64url"), ("refresh_token", "base64url"), ("expires_in", "integer"), ("token_type", "enum:DPoP"), ("access_token_cnf_jkt", "challenge256"), ("refresh_family_jkt", "challenge256"), ("token_response_jcs", "base64url"), ("token_response_sha256", "digest")),
            msg("pid_mdoc_nonce_response", "OBTAIN_PID_MDOC_C_NONCE", ("authorization_request_id", "id128"), ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("credential_format", "enum:PID_MDOC"), ("format_ordinal", "integer"), ("nonce_endpoint", "uri"), ("request_body_octets", "integer"), ("authorization_present", "false"), ("dpop_present", "false"), ("c_nonce", "challenge256"), ("dpop_nonce", "challenge256"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("maximum_use_count", "integer")),
            msg("pid_sd_jwt_vc_nonce_response", "OBTAIN_PID_SD_JWT_VC_C_NONCE", ("authorization_request_id", "id128"), ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("credential_format", "enum:PID_SD_JWT_VC"), ("format_ordinal", "integer"), ("nonce_endpoint", "uri"), ("request_body_octets", "integer"), ("authorization_present", "false"), ("dpop_present", "false"), ("c_nonce", "challenge256"), ("dpop_nonce", "challenge256"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("maximum_use_count", "integer")),
            msg("pid_mdoc_credential_exchange", "ISSUE_PID_MDOC_CREDENTIAL", ("authorization_request_id", "id128"), ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("credential_format", "enum:PID_MDOC"), ("credential_configuration_id", "enum:pid_mdoc_v1"), ("format_ordinal", "integer"), ("credential_endpoint", "uri"), ("target_public_jwk", "p256_jwk"), ("ordinary_dpop_jkt", "challenge256"), ("c_nonce", "challenge256"), ("dpop_nonce", "challenge256"), ("wia_digest", "digest"), ("ka_compact_jwt", "compact_jws"), ("ka_sha256", "digest"), ("credential_proof_jwt", "compact_jws"), ("access_token", "base64url"), ("credential_dpop_proof", "compact_jws"), ("credential_request_jcs", "base64url"), ("credential_request_sha256", "digest"), ("credential_response_jcs", "base64url"), ("credential_response_sha256", "digest"), ("credential_count", "integer"), ("credential_digest", "digest"), ("status_reference_digest", "digest"), ("mdoc_iaca_der_sha256", "digest"), ("mdoc_document_signer_der_sha256", "digest"), ("mdoc_document_signer_key_version", "enum:CURRENT_SINGLE_RUN_VERSION"), ("mdoc_document_signer_activated_at", "timestamp"), ("mdoc_document_signer_replacement_count", "integer"), ("mdoc_crl_der", "base64url"), ("mdoc_crl_sha256", "digest"), ("mdoc_crl_this_update", "timestamp"), ("mdoc_crl_next_update", "timestamp"), ("usable_before_pair_activation", "false")),
            msg("pid_sd_jwt_vc_credential_exchange", "ISSUE_PID_SD_JWT_VC_CREDENTIAL", ("authorization_request_id", "id128"), ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("credential_format", "enum:PID_SD_JWT_VC"), ("credential_configuration_id", "enum:pid_sd_jwt_vc_v1"), ("format_ordinal", "integer"), ("credential_endpoint", "uri"), ("target_public_jwk", "p256_jwk"), ("ordinary_dpop_jkt", "challenge256"), ("c_nonce", "challenge256"), ("dpop_nonce", "challenge256"), ("wia_digest", "digest"), ("ka_compact_jwt", "compact_jws"), ("ka_sha256", "digest"), ("credential_proof_jwt", "compact_jws"), ("access_token", "base64url"), ("credential_dpop_proof", "compact_jws"), ("credential_request_jcs", "base64url"), ("credential_request_sha256", "digest"), ("credential_response_jcs", "base64url"), ("credential_response_sha256", "digest"), ("credential_count", "integer"), ("credential_digest", "digest"), ("status_reference_digest", "digest"), ("sd_jwt_issuer_root_der_sha256", "digest"), ("sd_jwt_issuer_leaf_der_sha256", "digest"), ("sd_jwt_disclosure_count", "integer"), ("usable_before_pair_activation", "false")),
            msg("complete_pid_credential_sequence", "COMPLETE_ORDERED_PID_CREDENTIAL_SEQUENCE", ("authorization_request_id", "id128"), ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("client_id", "uri"), ("callback_uri", "uri"), ("callback_association_digest", "digest"), ("oauth_state_digest", "digest"), ("par_request_uri", "request_uri"), ("authorization_code_digest", "digest"), ("authorization_transaction_binding_digest", "digest"), ("token_response_sha256", "digest"), ("access_token_digest", "digest"), ("ordinary_dpop_jkt", "challenge256"), ("poa_dpop_jkt", "challenge256"), ("accepted_proof_digest", "digest"), ("first_format", "enum:PID_MDOC"), ("second_format", "enum:PID_SD_JWT_VC"), ("wia_digest", "digest"), ("first_key_digest", "digest"), ("second_key_digest", "digest"), ("first_nonce_digest", "digest"), ("second_nonce_digest", "digest"), ("first_ka_digest", "digest"), ("second_ka_digest", "digest"), ("first_proof_digest", "digest"), ("second_proof_digest", "digest"), ("first_request_sha256", "digest"), ("second_request_sha256", "digest"), ("first_response_sha256", "digest"), ("second_response_sha256", "digest"), ("transaction_commit_count", "integer"), ("full_transaction_digest", "digest")),
            msg("pid_invalid_nonce_restart", "RESTART_ONE_PID_FORMAT_AFTER_INVALID_NONCE", ("issuance_transaction_id", "id128"), ("affected_format", "enum:PID_MDOC,PID_SD_JWT_VC"), ("restart_attempt", "integer"), ("no_side_effects_receipt_digest", "digest"), ("target_key_digest", "digest"), ("replacement_target_key_digest", "digest"), ("wia_digest", "digest"), ("replacement_wia_digest", "digest"), ("token_binding_digest", "digest"), ("replacement_token_binding_digest", "digest"), ("old_nonce_digest", "digest"), ("new_nonce_digest", "digest"), ("old_ka_digest", "digest"), ("new_ka_digest", "digest"), ("old_proof_digest", "digest"), ("new_proof_digest", "digest"), ("other_format_state_digest", "digest"), ("unchanged_other_format_state_digest", "digest"), ("par_repeat_count", "integer"), ("authorization_repeat_count", "integer"), ("token_repeat_count", "integer"), ("other_format_repeat_count", "integer"), ("old_material_destroyed", "true")),
            msg("pid_partial_compensation", "COMPENSATE_PARTIAL_PID_RESULT", ("issuance_transaction_id", "id128"), ("partial_credential_digest", "digest"), ("revocation_receipt_digest", "digest"), ("deletion_receipt_digest", "digest"), ("status_outbox_commit_digest", "digest"), ("revocation_committed", "true"), ("deletion_committed", "true"), ("new_authorization_required", "true"), ("usable_after_compensation", "false")),
            msg("activate_pid_pair", "ACTIVATE_PID_PAIR_ATOMICALLY", ("issuance_transaction_id", "id128"), ("run_id", "id128"), ("activation_request_id", "id128"), ("activation_challenge", "challenge256"), ("activation_kind", "enum:INITIAL,ORDINARY_REISSUANCE,LOST_UNIT_REPLACEMENT"), ("predecessor_pair_reference", "predecessor_reference"), ("ordered_pair_jcs", "base64url"), ("ordered_pair_digest", "digest"), ("pid_mdoc_digest", "digest"), ("pid_sd_jwt_vc_digest", "digest"), ("pid_mdoc_target_jwk", "p256_jwk"), ("pid_sd_jwt_vc_target_jwk", "p256_jwk"), ("pid_mdoc_target_jkt", "challenge256"), ("pid_sd_jwt_vc_target_jkt", "challenge256"), ("mdoc_activation_proof", "compact_jws"), ("sd_jwt_vc_activation_proof", "compact_jws"), ("ordered_proof_digests", "list_digest"), ("predecessor_disposition", "enum:NOT_APPLICABLE"), ("predecessor_status_outbox_commit_reference", "enum:NONE_INITIAL"), ("pair_lineage_digest", "digest"), ("pair_activation_receipt", "compact_jws"), ("pair_activation_receipt_digest", "digest"), ("activated_at", "timestamp"), ("receipt_expires_at", "timestamp"), ("receipt_checked_at", "timestamp"), ("pid_status_epoch", "integer"), ("gate_lift_count", "integer")),
            msg("issue_poa_grant", "ISSUE_WALLET_TO_ATTESTATION_GRANT", ("grant_endpoint", "uri"), ("grant_jti", "id128"), ("wia_compact_jwt", "compact_jws"), ("ka_compact_jwt", "compact_jws"), ("ordered_target_public_keys", "jwk_list"), ("grant_padded_request", "base64url"), ("grant_padded_request_sha256", "digest"), ("grant_compact_jwt", "compact_jws"), ("grant_digest", "digest"), ("grant_padded_response", "base64url"), ("grant_padded_response_sha256", "digest"), ("padding_length", "integer"), ("http_method", "enum:POST"), ("http_version", "enum:HTTP_2_TLS_1_3"), ("content_encoding", "enum:bgow-pad-v1"), ("request_content_length", "integer"), ("response_content_length", "integer"), ("stream_count", "integer"), ("header_table_size", "integer"), ("huffman_state", "enum:DISABLED"), ("data_frame_payload_bytes", "integer"), ("release_timing_digest", "digest"), ("transport_shape_digest", "digest"), ("audience", "enum:SVC-ATTEST"), ("request_id", "id128"), ("run_id", "id128"), ("wia_digest", "digest"), ("ka_digest", "digest"), ("dedicated_dpop_jkt", "challenge256"), ("ordered_key_set_digest", "digest"), ("request_binding_digest", "digest"), ("derivation_reference", "id128"), ("predicate", "enum:age_over_18"), ("predicate_value", "true"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("one_time_state", "enum:COMMITTED_UNCONSUMED"), ("observed_use_count", "integer"), ("idempotency_retention_hours", "integer")),
        ),
        (
            sm("pid_authorization", ("CREATED", "ASSOCIATION_VERIFIED", "PAR_ACCEPTED", "CALLBACK_ACCEPTED", "TOKEN_ISSUED", "CANCELLED", "EXPIRED", "REJECTED"), ("CREATED", "ASSOCIATION_VERIFIED"), ("ASSOCIATION_VERIFIED", "PAR_ACCEPTED"), ("PAR_ACCEPTED", "CALLBACK_ACCEPTED"), ("CALLBACK_ACCEPTED", "TOKEN_ISSUED"), ("CREATED", "CANCELLED"), ("ASSOCIATION_VERIFIED", "CANCELLED"), ("PAR_ACCEPTED", "EXPIRED"), ("PAR_ACCEPTED", "REJECTED"), ("CALLBACK_ACCEPTED", "REJECTED")),
            sm("pid_format_subflow", ("NONCE_PENDING", "NONCE_ISSUED", "KA_ISSUED", "CREDENTIAL_REQUESTED", "ISSUED_PENDING_ACTIVATION", "INVALID_NONCE_CONFIRMED", "RESTART_NONCE_ISSUED", "RESTART_KA_ISSUED", "RESTART_REQUESTED", "COMPENSATION_PENDING", "COMPENSATED"), ("NONCE_PENDING", "NONCE_ISSUED"), ("NONCE_ISSUED", "KA_ISSUED"), ("KA_ISSUED", "CREDENTIAL_REQUESTED"), ("CREDENTIAL_REQUESTED", "ISSUED_PENDING_ACTIVATION"), ("CREDENTIAL_REQUESTED", "INVALID_NONCE_CONFIRMED"), ("INVALID_NONCE_CONFIRMED", "RESTART_NONCE_ISSUED"), ("RESTART_NONCE_ISSUED", "RESTART_KA_ISSUED"), ("RESTART_KA_ISSUED", "RESTART_REQUESTED"), ("RESTART_REQUESTED", "ISSUED_PENDING_ACTIVATION"), ("INVALID_NONCE_CONFIRMED", "COMPENSATION_PENDING"), ("CREDENTIAL_REQUESTED", "COMPENSATION_PENDING"), ("COMPENSATION_PENDING", "COMPENSATED")),
            sm("pid_pair_activation", ("PAIR_PENDING", "ACTIVATION_REQUESTED", "AMBIGUOUS_PENDING", "ACTIVE", "COMPENSATION_PENDING", "COMPENSATED", "EXPIRED"), ("PAIR_PENDING", "ACTIVATION_REQUESTED"), ("ACTIVATION_REQUESTED", "ACTIVE"), ("ACTIVATION_REQUESTED", "AMBIGUOUS_PENDING"), ("AMBIGUOUS_PENDING", "ACTIVE"), ("ACTIVATION_REQUESTED", "COMPENSATION_PENDING"), ("AMBIGUOUS_PENDING", "COMPENSATION_PENDING"), ("COMPENSATION_PENDING", "COMPENSATED"), ("PAIR_PENDING", "EXPIRED"), ("ACTIVATION_REQUESTED", "EXPIRED")),
            sm("poa_grant", ("REQUESTED", "COMMITTED", "CONSUMED", "EXPIRED", "CONFLICT_REJECTED"), ("REQUESTED", "COMMITTED"), ("COMMITTED", "CONSUMED"), ("COMMITTED", "EXPIRED"), ("REQUESTED", "CONFLICT_REJECTED")),
        ),
        ("PID_INVALID_NONCE", "PID_PAIR_PARTIAL", "PID_PAIR_AMBIGUOUS", "PID_BINDING_MISMATCH", "POA_GRANT_REPLAY", "POA_GRANT_CONFLICT", "PID_CALLBACK_BINDING_MISMATCH", "PID_CALLBACK_REPLAY", "PID_AUTHORIZATION_BINDING_MISMATCH", "PID_DPOP_PROOF_INVALID", "PID_DPOP_JKT_MISMATCH", "PID_DPOP_ATH_INVALID", "PID_TOKEN_BINDING_MISMATCH", "PID_WIA_BINDING_MISMATCH", "PID_KA_BINDING_MISMATCH", "PID_CREDENTIAL_PROOF_INVALID", "PID_STATE_REPLAY", "PID_STATE_BINDING_MISMATCH", "PID_RESTART_EXHAUSTED", "PID_RESTART_BINDING_MISMATCH", "PID_COMPENSATION_INCOMPLETE", "PID_PAIR_RECEIPT_INVALID", "PID_PAIR_RECEIPT_EXPIRED"),
        (
            "ANDROID_AND_IOS_CALLBACK_ASSOCIATION_BYTES_APPLICATION_ID_RUN_STATE_AND_EXACT_REDIRECT_ARE_OS_VERIFIED_BEFORE_AUTHORIZATION",
            "PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST",
            "EACH_ORDERED_PID_FORMAT_USES_FRESH_NONCE_KA_TARGET_KEY_AND_EXACT_ONE_JWT_PROOF_UNDER_THE_SAME_VALID_ONE_PROCESS_WIA",
            "CREDENTIAL_DPOP_ATH_ENDPOINT_JKT_ACCESS_TOKEN_AND_PROOF_JWK_KA_NONCE_AUDIENCE_SIGNATURE_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE",
            "ONE_AUTHENTICATED_INVALID_NONCE_RESTART_IS_SCOPED_TO_THE_AFFECTED_FORMAT_WITH_FRESH_MATERIAL_AND_COMPLETE_PARTIAL_COMPENSATION",
            "TWO_KEY_ACTIVATION_AND_RECEIPT_BIND_EXACT_PENDING_PAIR_PROFILE_RUN_CHALLENGE_KIND_PREDECESSOR_STATUS_AND_LINEAGE_FOR_TWENTY_FOUR_HOURS",
            "POA_GRANT_IS_ONE_TIME_FIVE_MINUTES_DEDICATED_KEY_BOUND_AND_EXCLUDES_SOURCE_PERSON_ACCOUNT_AND_PID_DATA",
            "REPLAY_MIXED_REUSED_CROSS_RUN_PARTIAL_DIVERGENT_OR_EXPIRED_STATE_NEVER_ACTIVATES_OR_RETURNS_SUCCESS",
        ),
    ),
    "CTR-003": spec(
        "authentic_source_decision", "synthetic-authentic-source-v1",
        (
            msg("lookup_pid_source", "LOOKUP_PID_AUTHENTIC_SOURCE", ("transaction_id", "id128"), ("purpose", "enum:PID_ISSUANCE"), ("source_profile_id", "opaque"), ("source_schema_version", "opaque"), ("source_snapshot_digest", "digest"), ("fresh_until", "timestamp"), ("authorization_digest", "digest")),
            msg("source_decision", "RETURN_SOURCE_DECISION", ("transaction_id", "id128"), ("decision", "enum:EXACT_MATCH,NO_MATCH,PARTIAL_MATCH,AMBIGUOUS"), ("provenance_digest", "digest"), ("issuance_binding_digest", "digest"), ("reason_code", "opaque")),
        ),
        (sm("source_lookup", ("REQUESTED", "EXACT_MATCH", "NO_MATCH", "PARTIAL_MATCH", "AMBIGUOUS", "EXPIRED"), ("REQUESTED", "EXACT_MATCH"), ("REQUESTED", "NO_MATCH"), ("REQUESTED", "PARTIAL_MATCH"), ("REQUESTED", "AMBIGUOUS"), ("REQUESTED", "EXPIRED")),),
        ("SOURCE_UNAUTHORISED", "SOURCE_STALE", "SOURCE_SCHEMA_MISMATCH", "SOURCE_PROVENANCE_INVALID", "SOURCE_AMBIGUOUS"),
        (
            "ATTESTATION_ISSUANCE_LOOKUP_IS_DISABLED_BY_Q_22",
            "POA_DERIVATION_NEVER_CALLS_THE_AUTHENTIC_SOURCE",
            "SOURCE_RESULT_IS_MINIMISED_AND_BOUND_TO_ONE_ISSUANCE_TRANSACTION",
        ),
    ),
    "CTR-004": spec(
        "identity_proofing_outcome", "synthetic-proofing-v1",
        (
            msg("proofing_request", "REQUEST_IDENTITY_PROOFING", ("proofing_transaction_id", "id128"), ("purpose", "enum:PID_ISSUANCE"), ("audience", "enum:SVC-PID"), ("oauth_state", "challenge256"), ("issuer_transaction_id", "id128"), ("opaque_subject_reference", "id128"), ("profile_id", "enum:synthetic-proofing-v1"), ("assurance_claim", "enum:SYNTHETIC_ONLY"), ("expires_at", "timestamp")),
            msg("proofing_outcome", "RETURN_IDENTITY_PROOFING_OUTCOME", ("proofing_transaction_id", "id128"), ("outcome", "enum:VERIFIED,CANCELLED,FAILED,AMBIGUOUS,DOWNGRADED,EXPIRED"), ("evidence_digest", "digest"), ("binding_digest", "digest"), ("reason_code", "opaque"), ("assurance_claim", "enum:SYNTHETIC_ONLY")),
        ),
        (sm("proofing_transaction", ("REQUESTED", "VERIFIED", "CANCELLED", "FAILED", "AMBIGUOUS", "DOWNGRADED", "EXPIRED"), ("REQUESTED", "VERIFIED"), ("REQUESTED", "CANCELLED"), ("REQUESTED", "FAILED"), ("REQUESTED", "AMBIGUOUS"), ("REQUESTED", "DOWNGRADED"), ("REQUESTED", "EXPIRED")),),
        ("PROOFING_REPLAY", "PROOFING_BINDING_FAILED", "PROOFING_AMBIGUOUS", "PROOFING_DOWNGRADED", "PROOFING_EXPIRED"),
        ("ONLY_SYNTHETIC_ONLY_ASSURANCE_IS_ADMITTED", "PROVIDER_OUTAGE_BELONGS_TO_CTR_029", "OPAQUE_SUBJECT_REFERENCE_IS_TRANSACTION_SCOPED"),
    ),
    "CTR-005": spec(
        "rp_administration_and_projection", "rp-registry-projection-v1",
        (
            msg("rp_admin_change", "CHANGE_RP_ADMIN_LIFECYCLE", ("rp_id", "id128"), ("target_status", "enum:REGISTERED,SUSPENDED,CANCELLED"), ("authority_digest", "digest"), ("effective_at", "timestamp")),
            msg("rp_signed_projection", "PUBLISH_SIGNED_RP_PROJECTION", ("profile_id", "opaque"), ("sequence", "integer"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("previous_projection_digest", "digest"), ("payload_digest", "digest"), ("rp_id", "id128"), ("service_instance_id", "id128"), ("purpose_ids", "list_opaque"), ("allowed_attribute_ids", "list_opaque"), ("legal_declarations", "enum:NOT_APPLICABLE_SYNTHETIC")),
        ),
        (
            sm("rp_admin_lifecycle", ("REGISTERED", "SUSPENDED", "CANCELLED"), ("REGISTERED", "SUSPENDED"), ("SUSPENDED", "REGISTERED"), ("REGISTERED", "CANCELLED"), ("SUSPENDED", "CANCELLED")),
            sm("rp_projection_publication", ("PREPARED", "PUBLISHED", "SUPERSEDED", "REJECTED"), ("PREPARED", "PUBLISHED"), ("PUBLISHED", "SUPERSEDED"), ("PREPARED", "REJECTED")),
        ),
        ("RP_PROJECTION_CHAIN_BREAK", "RP_PROJECTION_STALE", "RP_UNKNOWN", "RP_REVOKED", "RP_POLICY_MISMATCH"),
        ("RP_ADMIN_LIFECYCLE_AND_SIGNED_PROJECTION_ARE_INDEPENDENT", "PROJECTION_IS_EXACT_SIGNED_ENVELOPE_WITH_SEQUENCE_AND_PREVIOUS_DIGEST", "SYNTHETIC_LEGAL_DECLARATIONS_ARE_EXPLICIT_NA"),
    ),
    "CTR-006": spec(
        "rp_access_certificate_and_crl", "rp-access-ca-v1",
        (
            msg("issue_rp_access_certificate", "ISSUE_RP_ACCESS_CERTIFICATE", ("rp_id", "id128"), ("purpose", "enum:ONLINE_REQUEST_SIGNING,PROXIMITY_READER_AUTH"), ("csr_der_digest", "digest"), ("spki_digest", "digest"), ("leaf_der_digest", "digest"), ("x5c_chain_digest", "digest"), ("projection_digest", "digest"), ("run_scoped_common_name", "id128"), ("issued_at", "timestamp"), ("valid_until", "timestamp")),
            msg("publish_rp_access_crl", "PUBLISH_RP_ACCESS_CRL_V2", ("crl_der_digest", "digest"), ("crl_sequence", "integer"), ("this_update", "timestamp"), ("next_update", "timestamp"), ("revocation_committed_at", "timestamp"), ("published_at", "timestamp"), ("aki_digest", "digest"), ("revoked_serials_digest", "digest")),
        ),
        (sm("rp_access_certificate", ("REQUESTED", "ISSUED", "REVOKED", "EXPIRED"), ("REQUESTED", "ISSUED"), ("ISSUED", "REVOKED"), ("ISSUED", "EXPIRED")), sm("rp_access_crl", ("PREPARED", "PUBLISHED", "SUPERSEDED"), ("PREPARED", "PUBLISHED"), ("PUBLISHED", "SUPERSEDED"))),
        ("RP_CERT_CHAIN_INVALID", "RP_CERT_ORDER_INVALID", "RP_CERT_KEY_MISMATCH", "RP_CERT_ALGORITHM_INVALID", "RP_CERT_EKU_INVALID", "RP_CERT_RP_MISMATCH", "RP_CERT_STALE", "RP_CERT_UNKNOWN"),
        ("CERTIFICATE_IS_EXACT_DER_AND_X5C_BINDING", "P256_SHA256_KEY_USAGE_EKU_AKI_SKI_AND_RUN_SCOPED_CN_ARE_EXACT", "CRL_IS_VERSION_2_WITH_STRICT_SEQUENCE_AND_TIME"),
    ),
    "CTR-007": disabled("rp_registration_certificate_disabled", "future-rp-registration-ca-v1", "RP_REGCERT", "rp_registration_certificate_future", ("registration_certificate_request", "registration_certificate_result", "revocation"), ("REQUESTED", "ISSUED", "REVOKED", "EXPIRED"), ("ACTIVE_SCOPE_HAS_NO_UNAVAILABLE_RUNTIME_ERROR",)),
    "CTR-008": spec(
        "online_and_proximity_presentation", "presentation-transport-v1",
        (
            msg("online_request", "CREATE_ONLINE_OPENID4VP_REQUEST", ("request_uri", "uri"), ("jar_digest", "digest"), ("x5c_chain_digest", "digest"), ("client_id", "opaque"), ("dcql_query_digest", "digest"), ("response_uri", "uri"), ("response_mode", "enum:direct_post.jwt"), ("ecdh_key_digest", "digest"), ("jwe_profile", "opaque")),
            msg("online_response", "CONSUME_ONLINE_OPENID4VP_RESPONSE", ("session_id", "id128"), ("encrypted_response_digest", "digest"), ("presentation_digest", "digest"), ("authorization_digest", "digest"), ("gone_after_read", "enum:GONE")),
            msg("proximity_request", "CREATE_PROXIMITY_MDOC_REQUEST", ("qr_digest", "digest"), ("ble_session_id", "id128"), ("session_transcript_digest", "digest"), ("reader_ephemeral_key_digest", "digest"), ("device_engagement_key_digest", "digest"), ("reader_auth_key_digest", "digest"), ("device_signature_key_digest", "digest"), ("reader_auth_digest", "digest"), ("device_response_status", "integer"), ("session_data_status", "integer")),
            msg("proximity_response", "CONSUME_PROXIMITY_MDOC_RESPONSE", ("ble_session_id", "id128"), ("device_response_digest", "digest"), ("device_signature_digest", "digest"), ("authorization_digest", "digest"), ("round_count", "integer")),
        ),
        (
            sm("online_session", ("REQUEST_READY", "RESPONSE_CONSUMING", "CONSUMED", "EXPIRED"), ("REQUEST_READY", "RESPONSE_CONSUMING"), ("RESPONSE_CONSUMING", "CONSUMED"), ("REQUEST_READY", "EXPIRED")),
            sm("proximity_session", ("QR_READY", "BLE_CONNECTED", "REQUEST_SENT", "RESPONSE_CONSUMING", "CONSUMED", "EXPIRED"), ("QR_READY", "BLE_CONNECTED"), ("BLE_CONNECTED", "REQUEST_SENT"), ("REQUEST_SENT", "RESPONSE_CONSUMING"), ("RESPONSE_CONSUMING", "CONSUMED"), ("QR_READY", "EXPIRED"), ("BLE_CONNECTED", "EXPIRED")),
        ),
        ("PRESENTATION_REPLAY", "PRESENTATION_BINDING_MISMATCH", "PRESENTATION_POLICY_MISMATCH", "PRESENTATION_EXPIRED", "PRESENTATION_AMBIGUOUS_CONSUMED", "PRESENTATION_SECOND_READ_GONE"),
        ("ONLINE_OPENID4VP_AND_PROXIMITY_MDOC_ARE_DISCRIMINATED_AND_NEVER_MIX_FIELDS", "ONLINE_RESPONSE_IS_JWE_AND_ONE_TIME_DIRECT_POST_JWT", "PROXIMITY_USES_EXACT_TRANSCRIPT_FOUR_KEY_ROLES_READER_AUTH_DEVICE_SIGNATURE_AND_SINGLE_ROUND", "INNER_DEVICE_RESPONSE_STATUS_IS_ZERO_AND_OUTER_SESSION_DATA_STATUS_IS_TWENTY", "AMBIGUITY_AND_CRASH_AFTER_CONSUMING_CONSUME_THE_RESPONSE"),
    ),
    "CTR-009": spec(
        "trust_projection_and_key_history", "synthetic-trust-projection-v1",
        (
            msg("signed_trust_projection", "PUBLISH_SIGNED_TRUST_PROJECTION", ("profile_id", "opaque"), ("sequence", "integer"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("previous_projection_digest", "digest"), ("payload_digest", "digest"), ("signature_digest", "digest"), ("root_set_digest", "digest"), ("key_history_digest", "digest")),
            msg("trust_key_history", "PUBLISH_TRUST_KEY_HISTORY", ("key_id", "id128"), ("key_version", "integer"), ("key_state", "enum:CURRENT,NEXT,RETIRED_VALIDATION_ONLY,REVOKED"), ("valid_from", "timestamp"), ("valid_until", "timestamp"), ("spki_digest", "digest")),
        ),
        (sm("trust_projection", ("PREPARED", "PUBLISHED", "SUPERSEDED", "REJECTED"), ("PREPARED", "PUBLISHED"), ("PUBLISHED", "SUPERSEDED"), ("PREPARED", "REJECTED")), sm("trust_key_history", ("NEXT", "CURRENT", "RETIRED_VALIDATION_ONLY", "REVOKED"), ("NEXT", "CURRENT"), ("CURRENT", "RETIRED_VALIDATION_ONLY"), ("NEXT", "REVOKED"), ("CURRENT", "REVOKED"), ("RETIRED_VALIDATION_ONLY", "REVOKED"))),
        ("TRUST_PROJECTION_CHAIN_BREAK", "TRUST_SIGNATURE_INVALID", "TRUST_ROOT_MISMATCH", "TRUST_KEY_HISTORY_INVALID", "TRUST_STALE"),
        ("PROJECTION_PUBLICATION_AND_KEY_HISTORY_ARE_INDEPENDENT_STATE_MACHINES", "RETIRED_VALIDATION_ONLY_KEYS_NEVER_SIGN_NEW_PROJECTIONS", "PROJECTION_SEQUENCE_EXPIRY_PREVIOUS_DIGEST_ROOT_SET_AND_KEY_HISTORY_ARE_SIGNED_TOGETHER"),
    ),
    "CTR-010": spec(
        "status_lists_allocations_and_cascades", "synthetic-status-publication-v1",
        (
            msg("publish_status_list", "PUBLISH_SIGNED_STATUS_LIST", ("status_type", "enum:WIA_CLIENT_STATUS,KA_KEY_STORAGE_STATUS,PROOF_OF_AGE_MDOC,PID_MDOC,PID_SD_JWT_VC"), ("list_uri", "uri"), ("sequence", "integer"), ("entry_count", "integer"), ("fixed_decoy_count", "integer"), ("allocatable_count", "integer"), ("rollover_threshold", "integer"), ("bits_per_entry", "integer"), ("encoded_list_digest", "digest"), ("jwt_digest", "digest"), ("signing_key_id", "id128"), ("issued_at", "timestamp"), ("expires_at", "timestamp")),
            msg("allocate_status_index", "ALLOCATE_STATUS_INDEX_CAS", ("status_type", "enum:WIA_CLIENT_STATUS,KA_KEY_STORAGE_STATUS,PROOF_OF_AGE_MDOC,PID_MDOC,PID_SD_JWT_VC"), ("list_uri", "uri"), ("index", "integer"), ("allocation_version", "integer"), ("credential_reference_digest", "digest")),
            msg("publish_pid_pair_snapshot", "PUBLISH_PID_PAIR_STATUS_SNAPSHOT", ("pid_status_epoch", "integer"), ("pid_mdoc_list_digest", "digest"), ("pid_sd_jwt_list_digest", "digest"), ("member_set_digest", "digest"), ("previous_snapshot_digest", "digest")),
            msg("register_poa_association", "REGISTER_WIA_KA_TO_30_POA_ASSOCIATION", ("association_id", "id128"), ("wia_status_reference_digest", "digest"), ("ka_status_reference_digest", "digest"), ("ordered_poa_status_references_digest", "digest"), ("credential_count", "integer"), ("valid_until", "timestamp")),
            msg("cascade_invalidation", "CASCADE_STATUS_INVALIDATION", ("source_status_type", "enum:WIA_CLIENT_STATUS,KA_KEY_STORAGE_STATUS"), ("source_reference_digest", "digest"), ("ordered_target_indices_digest", "digest"), ("target_count", "integer"), ("target_state", "enum:INVALID")),
        ),
        (sm("status_list_publication", ("PREPARED", "PUBLISHED", "SUPERSEDED", "TOMBSTONED"), ("PREPARED", "PUBLISHED"), ("PUBLISHED", "SUPERSEDED"), ("SUPERSEDED", "TOMBSTONED")), sm("status_allocation", ("RESERVED_DECOY", "UNUSED_ALLOCATABLE", "ASSIGNED"), ("UNUSED_ALLOCATABLE", "ASSIGNED")), sm("pid_pair_snapshot", ("PREPARED", "ATOMICALLY_PUBLISHED", "SUPERSEDED"), ("PREPARED", "ATOMICALLY_PUBLISHED"), ("ATOMICALLY_PUBLISHED", "SUPERSEDED")), sm("pid_pair_status", ("VALID", "SUSPENDED", "INVALID"), ("VALID", "SUSPENDED"), ("SUSPENDED", "VALID"), ("VALID", "INVALID"), ("SUSPENDED", "INVALID"))),
        ("STATUS_SIZE_INVALID", "STATUS_BIT_WIDTH_INVALID", "STATUS_ALLOCATION_CONFLICT", "STATUS_LIST_FIRST_VIOLATION", "STATUS_EPOCH_MISMATCH", "STATUS_CASCADE_PARTIAL", "STATUS_TOMBSTONE_MISSING"),
        ("STATUS_LIST_HAS_EXACT_16384_TOTAL_POSITIONS_4096_FIXED_DECOYS_12288_ALLOCATABLE_POSITIONS_AND_9216_ROLLOVER_THRESHOLD", "STATUS_ENCODING_IS_EXACT_ONE_OR_TWO_BITS_PER_PROFILE", "LIST_PUBLICATION_PRECEDES_ALLOCATION_AND_CREDENTIAL_RELEASE", "PID_PAIR_STATUS_SNAPSHOT_COMMITS_ATOMICALLY", "WIA_OR_KA_INVALIDATION_CASCADES_TO_EXACTLY_30_POA_INDICES_IN_ORDINAL_ORDER"),
    ),
    "CTR-011": spec(
        "transient_artifact_validation", "validation-report-v1",
        (
            msg("validation_request", "VALIDATE_TYPED_ARTIFACT", ("request_id", "id128"), ("artifact_type", "enum:PID_MDOC,PID_SD_JWT_VC,WIA,KA,TRUST_STATUS,RELEASE_EVIDENCE,DEVICE_SIGNING"), ("artifact_digest", "digest"), ("artifact_schema_version", "opaque"), ("profile_version", "opaque"), ("policy_version", "opaque"), ("requested_at", "timestamp"), ("expires_at", "timestamp")),
            msg("validation_result", "RETURN_TYPED_VALIDATION_RESULT", ("request_id", "id128"), ("result", "enum:VALID,INVALID,INDETERMINATE,UNSUPPORTED"), ("validated_at", "timestamp"), ("finding_codes", "list_opaque"), ("artifact_digest", "digest"), ("policy_digest", "digest")),
        ),
        (sm("validation_request", ("RECEIVED", "VALIDATING", "RESULT_RETURNED", "EXPIRED", "DELETED"), ("RECEIVED", "VALIDATING"), ("VALIDATING", "RESULT_RETURNED"), ("RECEIVED", "EXPIRED"), ("VALIDATING", "EXPIRED"), ("RESULT_RETURNED", "DELETED"), ("EXPIRED", "DELETED")),),
        ("VALIDATION_FORMAT_UNSUPPORTED", "VALIDATION_SCHEMA_MISMATCH", "VALIDATION_POLICY_FAILED", "VALIDATION_EXPIRED", "VALIDATION_CALLER_URL_PROHIBITED"),
        ("VALID_INVALID_INDETERMINATE_AND_UNSUPPORTED_ARE_OUTPUTS_NEVER_REQUESTED_INPUT", "EACH_ARTIFACT_TYPE_HAS_EXACT_SCHEMA_PROFILE_POLICY_AND_TYPED_FINDINGS", "REQUEST_INPUT_AND_RESULT_ARE_AUTHENTICATED_TRANSIENT_MAX_15_MINUTES_NO_BACKUP_NO_URL_FETCH", "VALIDATION_REPORT_IS_NOT_A_SIGNED_REUSABLE_PROJECTION_OR_CACHE"),
    ),
    "CTR-012": disabled("qualified_signature_provider_disabled", "future-csc-etsi-v1", "QTSP", "qualified_signature_and_seal_future", ("provider_choice", "dtbsr_authorization", "signature_result", "seal_result"), ("CHOICES_PRESENTED", "USER_SELECTED", "AUTHORIZED", "SIGNED", "VALIDATED", "FAILED"), ("FUTURE_MODEL_REQUIRES_AT_LEAST_TWO_CHOICES_AND_SEPARATE_QES_QSEAL_ROLE_CAPACITY_AND_AUTHORIZATION", "PRESELECTION_SWITCH_AND_DOWNGRADE_ARE_PROHIBITED")),
    "CTR-013": spec(
        "release_transparency_transaction", "release-transparency-transaction-v1",
        (
            msg("prepare_release_commitment", "PREPARE_RELEASE_TRANSPARENCY_COMMITMENT", ("release_manifest_digest", "digest"), ("artifact_set_digest", "digest"), ("request_id", "id128"), ("run_id", "id128")),
            msg("accept_log_commitment", "ACCEPT_LOG_COMMITMENT", ("release_manifest_digest", "digest"), ("log_commitment_digest", "digest"), ("integrated_at", "timestamp"), ("finalization_id", "id128")),
            msg("finalize_release_commitment", "FINALIZE_RELEASE_TRANSPARENCY_COMMITMENT", ("finalization_id", "id128"), ("checkpoint_digest", "digest"), ("witness_set_digest", "digest"), ("finalized_at", "timestamp")),
        ),
        (sm("release_transparency_transaction", ("REQUEST_VALIDATED", "LOG_PREPARED", "LOG_COMMITMENT_ACCEPTED", "ARTIFACT_ISSUED", "LOG_FINALIZED", "FINALIZATION_PENDING", "ABORTED", "ABORTED_AFTER_COMMIT", "SECURITY_INCIDENT", "COMPLETED"), ("REQUEST_VALIDATED", "LOG_PREPARED"), ("LOG_PREPARED", "LOG_COMMITMENT_ACCEPTED"), ("LOG_PREPARED", "ABORTED"), ("LOG_COMMITMENT_ACCEPTED", "ARTIFACT_ISSUED"), ("LOG_COMMITMENT_ACCEPTED", "ABORTED_AFTER_COMMIT"), ("ARTIFACT_ISSUED", "LOG_FINALIZED"), ("ARTIFACT_ISSUED", "FINALIZATION_PENDING"), ("ARTIFACT_ISSUED", "SECURITY_INCIDENT"), ("FINALIZATION_PENDING", "LOG_FINALIZED"), ("FINALIZATION_PENDING", "SECURITY_INCIDENT"), ("LOG_FINALIZED", "COMPLETED"))),
        ("TLOG_MANIFEST_MISMATCH", "TLOG_COMMITMENT_BINDING_MISMATCH", "TLOG_FINALIZATION_PENDING", "TLOG_FINALIZATION_MISMATCH", "TLOG_IDENTITY_EVENT_FORBIDDEN", "TLOG_POST_COMMIT_ABORT_REQUIRES_EVIDENCE"),
        ("PREPARE_COMMIT_AND_FINALIZATION_BIND_EXACT_RELEASE_REQUEST_RUN_AND_DIGESTS", "FAILURE_AFTER_LOG_COMMITMENT_NEVER_RETURNS_TO_PREPARED", "IDENTITY_EVENTS_NEVER_ENTER_THE_RELEASE_TRANSPARENCY_LOG"),
    ),
    "CTR-014": spec(
        "c2sp_checkpoint_witness_quorum", "c2sp-witness-quorum-v1",
        (
            msg("rekor_checkpoint", "VERIFY_REKOR_C2SP_CHECKPOINT", ("origin", "opaque"), ("tree_size", "integer"), ("root_hash", "digest"), ("c2sp_note_bytes_digest", "digest"), ("inclusion_proof_digest", "digest"), ("project_jws_digest", "digest"), ("external_log_key_metadata_digest", "digest")),
            msg("witness_quorum", "VERIFY_ORDERED_WITNESS_QUORUM", ("checkpoint_digest", "digest"), ("ordered_signature_lines_digest", "digest"), ("witness_domains", "list_opaque"), ("quorum_required", "integer"), ("issued_at", "timestamp"), ("witnessed_at", "timestamp")),
        ),
        (sm("checkpoint_quorum", ("CHECKPOINT_VERIFIED", "WITNESSING", "QUORUM_MET", "BELOW_QUORUM", "SPLIT_VIEW"), ("CHECKPOINT_VERIFIED", "WITNESSING"), ("WITNESSING", "QUORUM_MET"), ("WITNESSING", "BELOW_QUORUM"), ("WITNESSING", "SPLIT_VIEW")),),
        ("CHECKPOINT_NOTE_INVALID", "CHECKPOINT_PROOF_INVALID", "CHECKPOINT_PROJECT_JWS_INVALID", "WITNESS_BELOW_QUORUM", "WITNESS_DOMAIN_DUPLICATE", "WITNESS_SPLIT_VIEW"),
        ("C2SP_NOTE_BYTES_AND_PROOF_ARE_DISTINCT", "PROJECT_JWS_KEYS_EXTERNAL_LOG_KEY_AND_WITNESS_KEYS_ARE_DISTINCT", "WITNESS_LINES_ARE_FULL_ORDERED_UTF8_LINES", "EXACTLY_THREE_DISTINCT_WITNESS_DOMAINS_AND_DURABLE_TWO_OF_THREE_QUORUM", "PREVIOUS_CHECKPOINT_DIGEST_IS_NOT_AN_INCLUSION_PROOF"),
    ),
    "CTR-015": spec(
        "synthetic_unit_notice_handoff", "synthetic-institutional-handoffs-v1",
        (msg("unit_notice_handoff", "HAND_OFF_SYNTHETIC_UNIT_NOTICE", ("profile_id", "opaque"), ("run_id", "id128"), ("destination", "id128"), ("one_time_challenge", "challenge256"), ("binding_digest", "digest"), ("template_id", "enum:UNIT_REVOKED_BG_EN_V1"), ("attempt_number", "integer"), ("queued_at", "timestamp"), ("attempt_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp")),),
        (sm("institutional_handoff", ("QUEUED", "HANDED_OFF", "DELIVERED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "DELIVERED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("DELIVERED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("NOTICE_REPLAY", "NOTICE_BINDING_FAILED", "NOTICE_DELIVERY_RETRYABLE", "NOTICE_RETRY_EXHAUSTED", "NOTICE_EXPIRED"),
        ("DESTINATION_AND_CHALLENGE_HAVE_AT_LEAST_128_BITS_ENTROPY", "RETRY_IS_BOUNDED_TO_MAXIMUM_FIVE_WITH_EXACT_TIMINGS", "PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_AND_NO_BACKUP", "SYNTHETIC_RECEIPT_IS_NOT_DELIVERY_PROOF"),
    ),
    "CTR-016": spec(
        "synthetic_support_handoff", "synthetic-institutional-handoffs-v1",
        (msg("support_handoff", "HAND_OFF_SYNTHETIC_SUPPORT_CASE", ("profile_id", "opaque"), ("run_id", "id128"), ("destination", "id128"), ("one_time_handle", "id128"), ("preview_digest", "digest"), ("selected_scope_digest", "digest"), ("authorization_digest", "digest"), ("category", "enum:SUPPORT,VULNERABILITY,SECURITY"), ("created_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp")),),
        (sm("institutional_handoff", ("CANCELLED", "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("CANCELLED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "RECEIVED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("RECEIVED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("SUPPORT_SCOPE_INVALID", "SUPPORT_REDACTION_FAILED", "SUPPORT_REPLAY", "SUPPORT_HANDOFF_RETRYABLE", "SUPPORT_HANDOFF_FINAL"),
        ("PREVIEW_SELECTION_AND_FRESH_AUTHORIZATION_PRECEDE_HANDOFF", "D4_AND_CREDENTIAL_PAYLOAD_ARE_FORBIDDEN", "HANDOFF_PERFORMS_NO_EXTERNAL_ACTION", "PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP"),
    ),
    "CTR-017": spec(
        "synthetic_dpa_handoff", "synthetic-institutional-handoffs-v1",
        (msg("dpa_handoff", "HAND_OFF_SYNTHETIC_DPA_REPORT", ("profile_id", "opaque"), ("run_id", "id128"), ("destination", "id128"), ("contact_priority", "integer"), ("ts8_contact_digest", "digest"), ("one_time_handle", "id128"), ("selected_scope_digest", "digest"), ("created_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp")),),
        (sm("institutional_handoff", ("CANCELLED", "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("CANCELLED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "RECEIVED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("RECEIVED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("DPA_CONTACT_MISSING", "DPA_CONTACT_PRIORITY_INVALID", "DPA_REPLAY", "DPA_HANDOFF_RETRYABLE", "DPA_HANDOFF_FINAL"),
        ("TS8_CONTACT_ORDER_IS_RELEASE_PINNED_AND_NOT_HARDCODED_TO_BG", "RUN_SCOPED_ADDRESS_HAS_AT_LEAST_128_BITS_ENTROPY", "HANDOFF_PERFORMS_NO_EXTERNAL_ACTION", "PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP"),
    ),
    "CTR-018": spec(
        "contract_artifact_compatibility", "contract-release-v1",
        (
            msg("version_change", "DECLARE_CONTRACT_VERSION_CHANGE", ("artifact_id", "opaque"), ("media_type", "opaque"), ("source_version", "opaque"), ("target_version", "opaque"), ("source_digest", "digest"), ("target_digest", "digest"), ("change_set_digest", "digest")),
            msg("compatibility_result", "RETURN_CONTRACT_COMPATIBILITY_RESULT", ("artifact_id", "opaque"), ("baseline_digest", "digest"), ("candidate_digest", "digest"), ("classification", "enum:COMPATIBLE,DEPRECATED,BREAKING"), ("finding_codes", "list_opaque"), ("result_digest", "digest")),
        ),
        (sm("contract_release", ("CANDIDATE", "VALIDATED", "RELEASED", "REJECTED"), ("CANDIDATE", "VALIDATED"), ("VALIDATED", "RELEASED"), ("CANDIDATE", "REJECTED"), ("VALIDATED", "REJECTED")),),
        ("CONTRACT_SCHEMA_INVALID", "CONTRACT_UNKNOWN_VERSION", "CONTRACT_COMPATIBILITY_FAILED", "CONTRACT_DIGEST_MISMATCH"),
        ("VERSION_CHANGE_AND_COMPATIBILITY_RESULT_ARE_DISTINCT_MESSAGES", "ARTIFACT_ID_MEDIA_TYPE_VERSIONS_DIGESTS_AND_BASELINE_ARE_EXACT", "NO_RUNTIME_CONTRACT_REGISTRY_EXISTS"),
    ),
    "CTR-019": spec(
        "policy_model_release_and_consumption", "policy-model-release-v1",
        (
            msg("policy_bundle", "RELEASE_POLICY_BUNDLE", ("bundle_digest", "digest"), ("model_manifest_digest", "digest"), ("policy_version", "opaque"), ("approval_state", "enum:APPROVED_PROJECT_PROFILE"), ("profile_id", "opaque")),
            msg("policy_consumption", "ADMIT_POLICY_CONSUMPTION", ("model_id", "opaque"), ("model_digest", "digest"), ("applicability_state", "enum:ACTIVE,INACTIVE,NOT_APPLICABLE_SYNTHETIC,PENDING_PROMOTION_APPROVAL"), ("catalogue_provenance_digest", "digest"), ("compatibility_digest", "digest")),
            msg("policy_migration", "EXECUTE_POLICY_SCHEMA_MIGRATION", ("source_policy_digest", "digest"), ("target_policy_digest", "digest"), ("mapping_digest", "digest"), ("compatibility_class", "enum:COMPATIBLE,EXPLICIT_MIGRATION_REQUIRED,INCOMPATIBLE"), ("round_trip_digest", "digest")),
        ),
        (sm("policy_release", ("CANDIDATE", "VALIDATED", "APPROVED_PROJECT_PROFILE", "ACTIVE", "INACTIVE", "REJECTED"), ("CANDIDATE", "VALIDATED"), ("VALIDATED", "APPROVED_PROJECT_PROFILE"), ("APPROVED_PROJECT_PROFILE", "ACTIVE"), ("ACTIVE", "INACTIVE"), ("CANDIDATE", "REJECTED"), ("VALIDATED", "REJECTED"))),
        ("POLICY_UNKNOWN_VERSION", "POLICY_UNKNOWN_ENUM_VALUE", "POLICY_CANDIDATE_NOT_APPROVED", "POLICY_UNRESOLVED_APPLICABILITY", "POLICY_MIXED_VERSION", "POLICY_LOSSY_MIGRATION"),
        ("APPROVAL_APPLICABILITY_COMPATIBILITY_AND_BUILD_STATE_ARE_DISTINCT", "POLICY_MODELS_COVER_PURPOSE_BASIS_PROCESSOR_IDENTIFIER_TELEMETRY_RETENTION_RIGHTS_PROVENANCE_AND_LIFECYCLE", "NO_RUNTIME_POLICY_REGISTRY_RESOLVER_OR_CATALOGUE_CLIENT_EXISTS", "AUTHORIZATION_CONSENT_AND_LAWFUL_BASIS_ARE_NEVER_CONFLATED"),
    ),
    "CTR-020": spec(
        "testkit_fixture_simulator_control_and_result", "testkit-control-plan-v1",
        (
            msg("semantic_fixture", "DECLARE_SEMANTIC_FIXTURE", ("fixture_id", "opaque"), ("input_digest", "digest"), ("initial_state_digest", "digest"), ("injected_failure", "opaque"), ("expected_trace_digest", "digest"), ("expected_result_code", "opaque")),
            msg("simulator_definition", "DECLARE_PROTOCOL_SIMULATOR", ("simulator_id", "opaque"), ("protocol_profile", "opaque"), ("state_machine_digest", "digest"), ("input_schema_digest", "digest"), ("output_schema_digest", "digest")),
            msg("control_plan", "DECLARE_IMPLEMENTATION_CONTROL_PLAN", ("control_plan_digest", "digest"), ("control_ids", "list_opaque"), ("requirement_ids", "list_opaque"), ("acceptance_ids", "list_opaque"), ("evidence_schema_digest", "digest")),
            msg("immutable_test_result", "RETURN_IMMUTABLE_TEST_RESULT", ("result_id", "opaque"), ("fixture_id", "opaque"), ("actual_trace_digest", "digest"), ("actual_result_code", "opaque"), ("evidence_digest", "digest"), ("signature_digest", "digest")),
        ),
        (sm("test_execution", ("PLANNED", "RUNNING", "RESULT_COMMITTED", "FAILED"), ("PLANNED", "RUNNING"), ("RUNNING", "RESULT_COMMITTED"), ("RUNNING", "FAILED")),),
        ("TESTKIT_FIXTURE_INVALID", "TESTKIT_SIMULATOR_MISMATCH", "TESTKIT_CONTROL_COVERAGE_INCOMPLETE", "TESTKIT_RESULT_MISMATCH", "TESTKIT_NONDETERMINISTIC"),
        ("FIXTURE_SIMULATOR_CONTROL_PLAN_AND_IMMUTABLE_RESULT_ARE_SEPARATE_ARTIFACTS", "EVERY_RESULT_BINDS_IDS_INPUT_OUTPUT_TRACE_FAILURE_EXPECTED_ACTUAL_REQUIREMENTS_ACCEPTANCE_EVIDENCE_AND_SIGNATURE", "GENERIC_MUTABLE_RUN_STATE_IS_NOT_EVIDENCE"),
    ),
    "CTR-021": spec(
        "runtime_release_manifest_bundle_and_closure", "runtime-release-manifest-v1",
        (
            msg("release_manifest", "VERIFY_RELEASE_MANIFEST", ("manifest_jws_digest", "digest"), ("sequence", "integer"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("row_count", "integer"), ("family_count", "integer"), ("unsigned_set_digest", "digest"), ("successor_kind", "enum:GENESIS,HEARTBEAT,ARTIFACT_CHANGE"), ("predecessor_digest", "digest")),
            msg("transparency_bundle", "VERIFY_TRANSPARENCY_BUNDLE", ("bundle_digest", "digest"), ("bundle_size", "integer"), ("rekor_checkpoint_digest", "digest"), ("inclusion_proof_digest", "digest"), ("witness_lines_digest", "digest"), ("quorum_required", "integer"), ("integrated_at", "timestamp"), ("witnessed_at", "timestamp")),
            msg("release_capsule", "VERIFY_RELEASE_CAPSULE", ("capsule_digest", "digest"), ("capsule_size", "integer"), ("manifest_digest", "digest"), ("bundle_digest", "digest"), ("closure_digest", "digest"), ("created_at", "timestamp")),
            msg("oci_closure", "VERIFY_TRANSITIVE_OCI_CLOSURE", ("root_artifact_digest", "digest"), ("sbom_digest", "digest"), ("provenance_digest", "digest"), ("evidence_digest", "digest"), ("oci_index_digest", "digest"), ("transitive_closure_digest", "digest"), ("foreign_url_count", "integer")),
            msg("head_cas", "COMMIT_RELEASE_HEAD_CAS", ("expected_head_digest", "digest"), ("new_head_digest", "digest"), ("manifest_digest", "digest"), ("bundle_digest", "digest"), ("closure_digest", "digest")),
            msg("rollback_selection", "SELECT_RELEASE_ROLLBACK_ORIGIN", ("failed_head_digest", "digest"), ("origin_sequence", "integer"), ("origin_manifest_digest", "digest"), ("origin_bundle_digest", "digest"), ("origin_closure_digest", "digest")),
            msg("kill_policy", "APPLY_RELEASE_KILL_POLICY", ("manifest_digest", "digest"), ("kill_policy_digest", "digest"), ("effective_at", "timestamp"), ("reason_code", "opaque")),
            msg("garbage_collection", "COLLECT_UNREFERENCED_RELEASE_CLOSURE", ("candidate_digest", "digest"), ("last_reference_expiry", "timestamp"), ("teardown_plus_31d", "timestamp"), ("current_head_reference_count", "integer"), ("rollback_reference_count", "integer")),
        ),
        (
            sm("release_head", ("BOOTSTRAP", "STAGED", "ADMITTED", "KILLED", "ROLLED_BACK", "REJECTED"), ("BOOTSTRAP", "STAGED"), ("STAGED", "ADMITTED"), ("ADMITTED", "STAGED"), ("ADMITTED", "KILLED"), ("ADMITTED", "ROLLED_BACK"), ("STAGED", "REJECTED")),
            sm("closure_retention", ("REFERENCED", "RETENTION_HORIZON", "GC_ELIGIBLE", "DELETED"), ("REFERENCED", "RETENTION_HORIZON"), ("RETENTION_HORIZON", "GC_ELIGIBLE"), ("GC_ELIGIBLE", "DELETED")),
        ),
        ("RELEASE_MANIFEST_INVALID", "RELEASE_CHAIN_BREAK", "RELEASE_SUCCESSOR_XOR_INVALID", "RELEASE_BUNDLE_INVALID", "RELEASE_KEY_TIME_QUORUM_INVALID", "RELEASE_HEAD_CAS_EARLY", "RELEASE_PARTIAL_TUPLE_CHANGE", "RELEASE_POLICY_ARTIFACT_CONFUSION", "RELEASE_NON_ORIGIN_ROLLBACK", "RELEASE_EARLY_GC", "RELEASE_OCI_CLOSURE_INCOMPLETE", "RELEASE_UNSAFE_ARCHIVE"),
        ("MANIFEST_IS_EXACT_24_HOUR_MACHINE_JWS_MAX_262144_BINDING_ONE_UNSIGNED_21_ROW_20_FAMILY_JCS_SET", "SUCCESSOR_HEARTBEAT_XOR_ARTIFACT_CHANGE_IS_EXACT", "TRANSPARENCY_BUNDLE_MAX_4_MIB_USES_DISTINCT_REKOR_WITNESS_AND_PROJECT_KEYS_AND_DURABLE_TWO_OF_THREE_WITHIN_15_MINUTES", "ISSUED_AT_LE_INTEGRATED_AT_LE_WITNESSED_AT_LE_EXPIRES_AT", "MANIFEST_BUNDLE_AND_COMPLETE_CLOSURE_ARE_DURABLE_BEFORE_ATOMIC_HEAD_CAS", "ROLLBACK_SELECTS_EARLIEST_GENESIS_OR_ARTIFACT_CHANGING_ORIGIN_NEVER_LATER_HEARTBEAT", "CLOSURE_RETAINED_UNTIL_LATER_OF_TEARDOWN_PLUS_31_DAYS_AND_LAST_REFERENCE_EXPIRY", "VALID_KILL_POLICY_BLOCKS_EXECUTION_AND_IS_NOT_AN_INVALID_MANIFEST", "MUTABLE_OCI_TAGS_FOREIGN_URLS_AND_INCOMPLETE_NESTED_CLOSURE_REJECT"),
    ),
    "CTR-022": spec(
        "synthetic_incident_notification_handoff", "synthetic-institutional-handoffs-v1",
        (msg("incident_handoff", "HAND_OFF_SYNTHETIC_INCIDENT_PACKAGE", ("profile_id", "opaque"), ("run_id", "id128"), ("destination", "id128"), ("one_time_handle", "id128"), ("recipient_class", "enum:AUTHORITY,RELYING_PARTY,WALLET_HOLDER"), ("deadline_at", "timestamp"), ("approval_digest", "digest"), ("package_version", "integer"), ("correction_of_digest", "digest"), ("package_digest", "digest"), ("created_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp")),),
        (sm("institutional_handoff", ("QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "RECEIVED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("RECEIVED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("INCIDENT_RECIPIENT_UNKNOWN", "INCIDENT_APPROVAL_MISSING", "INCIDENT_DEADLINE_BREACH", "INCIDENT_VERSION_CONFLICT", "INCIDENT_HANDOFF_RETRYABLE", "INCIDENT_HANDOFF_FINAL"),
        ("DESTINATION_IS_RUN_SCOPED_AND_ONE_TIME", "PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP", "HANDOFF_PERFORMS_NO_EXTERNAL_ACTION_AND_NEVER_CLAIMS_REGULATORY_RECEIPT", "RETRYABLE_AND_FINAL_FAILURES_ARE_DISTINCT"),
    ),
    "CTR-023": spec(
        "synthetic_rp_erasure_handoff", "synthetic-institutional-handoffs-v1",
        (msg("rp_erasure_handoff", "HAND_OFF_SYNTHETIC_RP_ERASURE_REQUEST", ("profile_id", "opaque"), ("run_id", "id128"), ("destination", "id128"), ("one_time_handle", "id128"), ("rp_id", "id128"), ("selected_claim_ids", "list_opaque"), ("created_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp")),),
        (sm("institutional_handoff", ("CANCELLED", "NO_CHANNEL", "REGISTRY_DENIED", "LOOKUP_FAILED", "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("CANCELLED", "DELETED"), ("NO_CHANNEL", "DELETED"), ("REGISTRY_DENIED", "DELETED"), ("LOOKUP_FAILED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "RECEIVED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("RECEIVED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("ERASURE_NO_CHANNEL", "ERASURE_REGISTRY_DENIED", "ERASURE_LOOKUP_FAILED", "ERASURE_REPLAY", "ERASURE_HANDOFF_RETRYABLE", "ERASURE_HANDOFF_FINAL"),
        ("DESTINATION_IS_RUN_SCOPED_ONE_TIME_AND_NO_BACKUP", "PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS", "SYNTHETIC_HANDOFF_RECEIPT_NEVER_MEANS_RP_ERASURE_COMPLETED", "NO_EXTERNAL_OR_HUMAN_DELIVERY_OCCURS"),
    ),
    "CTR-024": spec(
        "holder_selfcare_auth_recovery_and_successor", "holder-selfcare-webauthn-v1",
        (
            msg("holder_authentication", "AUTHENTICATE_HOLDER_WEBAUTHN_L2", ("account_handle", "id128"), ("credential_id", "id128"), ("challenge", "challenge256"), ("origin", "uri"), ("rp_id", "opaque"), ("challenge_issued_at", "timestamp"), ("challenge_expires_at", "timestamp"), ("session_expires_at", "timestamp"), ("authentication_receipt_digest", "digest")),
            msg("recovery_method_change", "ENROLL_OR_CHANGE_RECOVERY_METHOD", ("account_handle", "id128"), ("recovery_method_id", "id128"), ("independence_evidence_digest", "digest"), ("change_receipt_digest", "digest")),
            msg("unit_inventory", "READ_SINGLE_UNIT_INVENTORY", ("account_handle", "id128"), ("unit_handle", "id128"), ("unit_status", "enum:INSTALLED,OPERATIONAL,VALID,REVOKED"), ("inventory_digest", "digest")),
            msg("lost_unit_action", "HOLD_OR_TERMINALLY_REVOKE_LOST_UNIT", ("account_handle", "id128"), ("unit_handle", "id128"), ("action", "enum:PROJECT_LOCAL_HOLD,TERMINAL_REVOKE"), ("authority_receipt_digest", "digest")),
            msg("successor_initiation", "INITIATE_ONE_FOR_ONE_SUCCESSOR", ("revoked_unit_handle", "id128"), ("successor_request_id", "id128"), ("terminal_revocation_receipt_digest", "digest"), ("new_key_required", "enum:REQUIRED"), ("key_restore", "enum:PROHIBITED")),
        ),
        (sm("holder_authentication", ("CHALLENGE_ISSUED", "AUTHENTICATED", "REPLAY_REJECTED", "BINDING_REJECTED", "RATE_LIMITED", "FACTOR_UNAVAILABLE", "AMBIGUOUS"), ("CHALLENGE_ISSUED", "AUTHENTICATED"), ("CHALLENGE_ISSUED", "REPLAY_REJECTED"), ("CHALLENGE_ISSUED", "BINDING_REJECTED"), ("CHALLENGE_ISSUED", "RATE_LIMITED"), ("CHALLENGE_ISSUED", "FACTOR_UNAVAILABLE"), ("CHALLENGE_ISSUED", "AMBIGUOUS")), sm("successor", ("NOT_REQUESTED", "TERMINAL_REVOCATION_CONFIRMED", "SUCCESSOR_PENDING", "SUCCESSOR_ACTIVATED"), ("NOT_REQUESTED", "TERMINAL_REVOCATION_CONFIRMED"), ("TERMINAL_REVOCATION_CONFIRMED", "SUCCESSOR_PENDING"), ("SUCCESSOR_PENDING", "SUCCESSOR_ACTIVATED"))),
        ("SELFCARE_REPLAY", "SELFCARE_BINDING_FAILED", "SELFCARE_FACTOR_UNAVAILABLE", "SELFCARE_RATE_LIMITED", "SELFCARE_AMBIGUOUS", "SELFCARE_UNIT_NOT_TERMINAL"),
        ("ACCOUNT_AND_CHALLENGE_HAVE_AT_LEAST_128_BITS_ENTROPY", "WEBAUTHN_LEVEL_2_ORIGIN_RP_ID_CHALLENGE_AND_RECEIPT_BINDING_IS_EXACT", "SUCCESSOR_ONLY_AFTER_TERMINAL_REVOCATION_AND_IS_ONE_FOR_ONE", "PRIVATE_KEYS_ARE_NEVER_RESTORED", "SIMULTANEOUS_MULTI_UNIT_EXTENSION_REMAINS_DISABLED"),
    ),
    "CTR-025": disabled("wallet_unit_service_disabled", "future-wallet-unit-service-v1", "WUS", "delegated_wallet_unit_service_future", ("delegated_transaction", "typed_result", "authoritative_projection"), ("REQUESTED", "AUTHORIZED", "COMPLETED", "NOT_COMPLETED", "EXPIRED"), ("FUTURE_MODEL_ALLOWS_ONLY_DEVICE_BOUND_PROJECTION_WITH_D4_AND_CREDENTIAL_VAULT_PROHIBITED", "ONLY_SVC_WP_MAY_ADVANCE_AUTHORITATIVE_WALLET_UNIT_LIFECYCLE")),
    "CTR-026": spec(
        "narrow_poa_credential_endpoint", "openid4vci-poa-credential-v1",
        (
            msg("poa_credential_request", "REQUEST_30_POA_CREDENTIALS_ON_STANDARD_ENDPOINT", ("grant_jti", "id128"), ("grant_digest", "digest"), ("request_id", "id128"), ("run_id", "id128"), ("derivation_reference", "id128"), ("wia_digest", "digest"), ("ka_digest", "digest"), ("ordered_30_key_set_digest", "digest"), ("c_nonce", "challenge256"), ("proof_jwt_digest", "digest"), ("issued_at", "timestamp"), ("grant_expires_at", "timestamp"), ("nonce_expires_at", "timestamp"), ("proof_expires_at", "timestamp"), ("padding_length", "integer")),
            msg("poa_status_association", "REGISTER_30_POA_STATUS_ASSOCIATION", ("association_id", "id128"), ("wia_reference_digest", "digest"), ("ka_reference_digest", "digest"), ("ordered_30_status_rows_digest", "digest"), ("credential_count", "integer"), ("valid_until", "timestamp")),
            msg("poa_credential_response", "RETURN_EXACT_30_POA_CREDENTIALS", ("grant_jti", "id128"), ("credential_set_digest", "digest"), ("credential_count", "integer"), ("ordered_key_set_digest", "digest"), ("status_association_digest", "digest"), ("response_padding_length", "integer")),
        ),
        (sm("poa_server_request", ("RECEIVED", "GRANT_COMMITTED", "NONCE_ISSUED", "STATUS_ASSOCIATION_COMMITTED", "RESPONSE_COMMITTED", "CONSUMED", "EXPIRED", "CONFLICT_REJECTED"), ("RECEIVED", "GRANT_COMMITTED"), ("GRANT_COMMITTED", "NONCE_ISSUED"), ("NONCE_ISSUED", "STATUS_ASSOCIATION_COMMITTED"), ("STATUS_ASSOCIATION_COMMITTED", "RESPONSE_COMMITTED"), ("RESPONSE_COMMITTED", "CONSUMED"), ("RECEIVED", "EXPIRED"), ("GRANT_COMMITTED", "EXPIRED"), ("RECEIVED", "CONFLICT_REJECTED")), sm("poa_wallet_pool", ("AVAILABLE", "RESERVED", "CONSUMING", "CONSUMED"), ("AVAILABLE", "RESERVED"), ("RESERVED", "AVAILABLE"), ("RESERVED", "CONSUMING"), ("CONSUMING", "CONSUMED"))),
        ("POA_GRANT_REPLAY", "POA_GRANT_CONFLICT", "POA_INVALID_NONCE", "POA_PROOF_INVALID", "POA_COUNT_INVALID", "POA_STATUS_ASSOCIATION_PARTIAL", "POA_PADDING_INVALID", "POA_PRECOMMIT_RECOVERY_PENDING", "POA_POST_BYTE_AMBIGUOUS_CONSUMED", "POA_SECOND_READ_GONE"),
        ("USES_ONE_STANDARD_OPENID4VCI_CREDENTIAL_ENDPOINT_AND_NO_BATCH_ENDPOINT", "GRANT_IS_ONE_TIME_EXACT_JTI_REQUEST_RUN_DERIVATION_WIA_KA_AND_ORDERED_30_KEY_BINDING", "NONCE_KA_AND_SOLE_PROOF_JWT_NONCE_ARE_IDENTICAL", "PROOF_JWK_IS_EXACT_FOUR_MEMBER_PUBLIC_KEY_WITH_NO_ALG_USE_KEY_OPS_OR_KID", "STATUS_ASSOCIATION_COMMITS_BEFORE_RELEASE_AND_HAS_EXACT_30_ORDINAL_ROWS", "REQUEST_AND_RESPONSE_PADDING_ARE_EXACT_65536_AND_1048576_BYTES", "AMBIGUITY_AFTER_CONSUMING_AND_CRASH_CONSUME_WITH_NO_COMPENSATING_RECOVERY", "SAME_BINDING_REPLAY_IS_BYTE_IDENTICAL_CONFLICT_REJECTS_AND_EXPIRY_IS_GONE"),
    ),
    "CTR-027": spec(
        "verifier_raw_response_and_one_time_result", "verifier-session-result-v1",
        (
            msg("raw_response_intake", "PARSE_AND_DELETE_RAW_PRESENTATION_RESPONSE", ("session_id", "id128"), ("rp_id", "id128"), ("request_digest", "digest"), ("raw_response_digest", "digest"), ("decryption_key_digest", "digest"), ("session_created_at", "timestamp"), ("session_expires_at", "timestamp"), ("received_at", "timestamp"), ("absolute_delete_at", "timestamp")),
            msg("verifier_result", "CREATE_MINIMISED_VERIFIER_RESULT", ("session_id", "id128"), ("typed_outcome", "enum:VALID,INVALID,INDETERMINATE,UNSUPPORTED"), ("result_digest", "digest"), ("finding_codes", "list_opaque"), ("created_at", "timestamp"), ("result_expires_at", "timestamp"), ("replay_cache_expires_at", "timestamp")),
            msg("result_delivery", "DELIVER_AND_DELETE_VERIFIER_RESULT", ("session_id", "id128"), ("one_time_delivery_reference", "id128"), ("result_digest", "digest"), ("committed_delivery_receipt_digest", "digest"), ("delete_receipt_digest", "digest")),
        ),
        (sm("raw_response", ("RECEIVED", "PARSED", "DELETED", "EXPIRED", "REPLAY_REJECTED"), ("RECEIVED", "PARSED"), ("PARSED", "DELETED"), ("RECEIVED", "EXPIRED"), ("RECEIVED", "REPLAY_REJECTED")), sm("verifier_result", ("CREATED", "DELIVERY_COMMITTING", "DELIVERED_AND_DELETED", "EXPIRED", "SECOND_READ_REJECTED"), ("CREATED", "DELIVERY_COMMITTING"), ("DELIVERY_COMMITTING", "DELIVERED_AND_DELETED"), ("CREATED", "EXPIRED"), ("DELIVERED_AND_DELETED", "SECOND_READ_REJECTED"))),
        ("VERIFIER_REPLAY", "VERIFIER_EXPIRY", "VERIFIER_POLICY_FAILED", "VERIFIER_VALIDATION_FAILED", "VERIFIER_LINKABILITY", "VERIFIER_PERSISTENCE_PROHIBITED", "VERIFIER_SECOND_READ"),
        ("REQUEST_SESSION_TTL_IS_5_MINUTES_RAW_AND_RESULT_ABSOLUTE_TTL_MAX_15_MINUTES", "RAW_RESPONSE_AND_DECRYPTION_KEY_DELETE_AFTER_ONE_PARSE_WITH_NO_BACKUP", "RESULT_DELETES_AFTER_COMMITTED_ONE_TIME_DELIVERY", "REPLAY_CACHE_IS_24_HOURS_AND_CONTAINS_NO_PRESENTATION_VALUES", "CRASH_OR_AMBIGUITY_NEVER_EXTENDS_TTL_OR_CREATES_A_SECOND_RESULT"),
    ),
    "CTR-028": spec(
        "verifier_control_artifact_cache", "verifier-control-artifacts-v1",
        (
            msg("signed_trust_time_projection", "CACHE_SIGNED_TRUST_AND_TIME_PROJECTION", ("projection_digest", "digest"), ("signature_digest", "digest"), ("root_set_digest", "digest"), ("key_history_digest", "digest"), ("trusted_utc", "timestamp"), ("issued_at", "timestamp"), ("fresh_until", "timestamp"), ("freshness_class", "enum:LOW,ELEVATED"), ("max_skew_seconds", "integer"), ("monotonic_anchor_digest", "digest")),
            msg("signed_rp_crl", "CACHE_SIGNED_RP_ACCESS_CRL", ("crl_digest", "digest"), ("this_update", "timestamp"), ("next_update", "timestamp"), ("sequence", "integer")),
            msg("signed_ds_crl", "CACHE_SIGNED_MDOC_DS_CRL", ("crl_digest", "digest"), ("this_update", "timestamp"), ("next_update", "timestamp"), ("sequence", "integer")),
            msg("signed_status_artifact", "CACHE_TYPE_SEPARATED_STATUS_ARTIFACT", ("status_type", "enum:WIA_CLIENT_STATUS,KA_KEY_STORAGE_STATUS,PROOF_OF_AGE_MDOC,PID_MDOC,PID_SD_JWT_VC"), ("jwt_digest", "digest"), ("sequence", "integer"), ("iat", "timestamp"), ("exp", "timestamp"), ("ttl_seconds", "integer")),
            msg("unsigned_validation_policy", "CACHE_UNSIGNED_RELEASE_BOUND_VALIDATION_POLICY", ("policy_digest", "digest"), ("release_manifest_digest", "digest"), ("policy_version", "opaque"), ("compiled_artifact_digest", "digest")),
        ),
        (sm("control_artifact_cache", ("EMPTY", "STAGED", "CURRENT", "STALE", "REJECTED"), ("EMPTY", "STAGED"), ("STAGED", "CURRENT"), ("CURRENT", "STAGED"), ("CURRENT", "STALE"), ("STAGED", "REJECTED"))),
        ("VERIFIER_TRUST_STALE", "VERIFIER_STATUS_UNKNOWN", "VERIFIER_REVOKED", "VERIFIER_ROLLBACK", "VERIFIER_CHAIN_BREAK", "VERIFIER_TIME_UNCERTAIN", "VERIFIER_POLICY_DIGEST_MISMATCH"),
        ("THERE_IS_NO_VALIDATION_PROJECTION_POLICY_SIGNER_OR_REUSABLE_REPORT_CACHE", "CTR_011_VALIDATION_CALL_AND_RESULT_REMAIN_TRANSIENT_REQUEST_BOUND", "LOW_FRESHNESS_MAX_24_HOURS_ELEVATED_MAX_1_HOUR_HIGH_PROHIBITED", "TRUSTED_UTC_PLUS_MONOTONIC_DELTA_MAX_SKEW_5_MINUTES_AND_REBOOT_LOSS_FAILS_CLOSED", "RP_AND_DS_CRLS_PUBLISH_MAX_15_MINUTES_NEXT_UPDATE_MAX_24_HOURS", "STATUS_NUMERIC_TTL_900_IS_REFRESH_SCHEDULING_WHILE_JWT_EXP_MINUS_IAT_IS_2678400_AND_HARD_AGE_MAX_31_DAYS", "NO_PRESENTATION_TRIGGERED_FETCH_OR_TELEMETRY"),
    ),
    "CTR-029": spec(
        "selected_identity_proofing_provider", "synthetic-proofing-v1",
        (
            msg("provider_session", "CREATE_SELECTED_PROOFING_PROVIDER_SESSION", ("provider_session_id", "id128"), ("proofing_transaction_id", "id128"), ("purpose", "enum:PID_ISSUANCE"), ("audience", "enum:ADP-IDPROOF"), ("oauth_state", "challenge256"), ("profile_id", "enum:synthetic-proofing-v1"), ("assurance", "enum:SYNTHETIC_ONLY"), ("created_at", "timestamp"), ("expires_at", "timestamp")),
            msg("provider_callback", "CONSUME_PROOFING_PROVIDER_CALLBACK", ("provider_session_id", "id128"), ("callback_nonce", "challenge256"), ("provider_result_reference", "id128"), ("ceremony_digest", "digest"), ("callback_received_at", "timestamp")),
            msg("provider_outcome", "RETURN_PROVIDER_PROOFING_OUTCOME", ("provider_session_id", "id128"), ("outcome", "enum:VERIFIED,CANCELLED,EXPIRED,REPLAY_REJECTED,DOWNGRADED,AMBIGUOUS,REMEDIATION_REQUIRED"), ("evidence_digest", "digest"), ("reason_code", "opaque"), ("remediation_reference", "id128")),
        ),
        (sm("provider_session", ("CREATED", "CEREMONY_PENDING", "CALLBACK_RECEIVED", "VERIFIED", "CANCELLED", "EXPIRED", "REPLAY_REJECTED", "DOWNGRADED", "AMBIGUOUS", "REMEDIATION_REQUIRED"), ("CREATED", "CEREMONY_PENDING"), ("CEREMONY_PENDING", "CALLBACK_RECEIVED"), ("CALLBACK_RECEIVED", "VERIFIED"), ("CREATED", "CANCELLED"), ("CEREMONY_PENDING", "CANCELLED"), ("CREATED", "EXPIRED"), ("CEREMONY_PENDING", "EXPIRED"), ("CEREMONY_PENDING", "REPLAY_REJECTED"), ("CALLBACK_RECEIVED", "DOWNGRADED"), ("CALLBACK_RECEIVED", "AMBIGUOUS"), ("CALLBACK_RECEIVED", "REMEDIATION_REQUIRED"))),
        ("PROVIDER_CALLBACK_REPLAY", "PROVIDER_RESULT_AMBIGUOUS", "PROVIDER_DOWNGRADED", "PROVIDER_EXPIRED", "PROVIDER_REMEDIATION_REQUIRED", "PROOFING_PROVIDER_UNAVAILABLE"),
        ("ONLY_SYN_AND_SYNTHETIC_ONLY_PROFILES_ARE_ADMITTED", "PROVIDER_PURPOSE_AUDIENCE_STATE_PROFILE_TIMES_TRANSACTION_REFERENCES_AND_ASSURANCE_ARE_EXACT", "RAW_PROVIDER_SECRETS_AND_UNNECESSARY_ARTIFACTS_ARE_PROHIBITED"),
    ),
    "CTR-030": disabled("provider_notification_disabled", "future-ts2-provider-notification-v1", "PROVIDER_NOTIFICATION", "ts2_provider_notification_future", ("provider_package", "authority_approval", "four_eyes_approval", "etag_version", "submission_receipt"), ("DRAFT", "APPROVED", "QUEUED", "ACCEPTED", "SUPERSEDED", "WITHDRAWN", "REJECTED"), ("FUTURE_ADAPTER_NEVER_APPROVES_OR_QUALIFIES_A_PROVIDER",), full=full_branch(
                "provider_notification_synthetic_full", "synthetic-ts2-provider-notification-v1",
                (
                    msg("submit_provider_package", "SUBMIT_SYNTHETIC_TS2_PROVIDER_PACKAGE", ("submission_id", "id128"), ("provider_record_id", "id128"), ("provider_category", "enum:WRP registrar,Wallet Provider/solution,PID Provider,RP Access-CA"), ("receiver", "enum:PKG_TESTKIT_INTERNAL_SYNTHETIC_TS2_RECEIVER"), ("receiver_endpoint", "uri"), ("package_jcs", "base64url"), ("package_sha256", "digest"), ("package_version", "integer"), ("idempotency_key", "id128"), ("submitted_at", "timestamp"), ("commission_route", "false"), ("official_publication_claim", "false"), ("qualification_claim", "false")),
                    msg("receipt_provider_package", "RECEIPT_SYNTHETIC_TS2_SUBMISSION", ("submission_id", "id128"), ("receipt_id", "id128"), ("receipt_sha256", "digest"), ("package_sha256", "digest"), ("package_version", "integer"), ("receipt_state", "enum:ACCEPTED,REJECTED"), ("received_at", "timestamp"), ("official_publication_claim", "false"), ("qualification_claim", "false")),
                    msg("reject_non_admitted_category", "REJECT_NON_ADMITTED_CATEGORY_BEFORE_SUBMISSION", ("submission_id", "id128"), ("requested_category", "enum:PubEAA,QTSP,QEAA,NON_QUALIFIED_EAA"), ("rejection_reason", "enum:PROVIDER_NOTIFICATION_CATEGORY_NOT_ADMITTED"), ("promotion_gate", "enum:REGULATION_2025_1569_ARTICLE_5_ANNEX_III_REAL_ACTOR"), ("receiver_call_made", "false"), ("durable_state_created", "false"), ("queue_or_retry_created", "false")),
                    msg("simulate_publication", "SIMULATE_SYNTHETIC_PUBLICATION", ("receipt_id", "id128"), ("publication_id", "id128"), ("publication_sha256", "digest"), ("publication_state", "enum:SIMULATED"), ("commission_route", "false"), ("official_publication_claim", "false")),
                ),
                (
                    sm("synthetic_ts2_submission", ("DRAFT", "SUBMITTED", "RECEIPTED", "PUBLISHED_SIMULATED", "REJECTED", "SUPERSEDED", "WITHDRAWN"), ("DRAFT", "SUBMITTED"), ("DRAFT", "REJECTED"), ("SUBMITTED", "RECEIPTED"), ("SUBMITTED", "REJECTED"), ("RECEIPTED", "PUBLISHED_SIMULATED"), ("RECEIPTED", "SUPERSEDED"), ("PUBLISHED_SIMULATED", "SUPERSEDED"), ("RECEIPTED", "WITHDRAWN"), ("PUBLISHED_SIMULATED", "WITHDRAWN")),
                ),
                ("PROVIDER_NOTIFICATION_CATEGORY_NOT_ADMITTED", "PROVIDER_NOTIFICATION_RECEIPT_BINDING_MISMATCH", "PROVIDER_NOTIFICATION_REPLAYED_SUBMISSION", "PROVIDER_NOTIFICATION_VERSION_CONFLICT", "PROVIDER_NOTIFICATION_OFFICIAL_ROUTE_PROHIBITED"),
                (
                    "EXACTLY_FOUR_ADMITTED_CATEGORIES_DISPATCH_TO_THE_INTERNAL_SYNTHETIC_RECEIVER_AND_PUBEAA_IS_A_NEGATIVE_ROUTE_BEFORE_SUBMISSION",
                    "SUBMISSION_RECEIPT_AND_SIMULATED_PUBLICATION_ARE_DISTINCT_STATES_AND_NONE_IS_AN_OFFICIAL_DISPATCH_PUBLICATION_OR_QUALIFICATION_CLAIM",
                    "PER_RECIPIENT_AND_VERSION_IDEMPOTENCY_MAKES_A_REPLAYED_SUBMISSION_THE_SAME_RECEIPT_AND_NEVER_A_SECOND_DISPATCH",
                    "NO_COMMISSION_OR_REAL_TS2_ROUTE_EXISTS_AND_THE_ADAPTER_NEVER_APPROVES_OR_QUALIFIES_A_PROVIDER",
                ),
            )),
    "CTR-031": disabled("catalogue_runtime_disabled", "future-ts11-catalogue-v1", "CATALOGUE", "ts11_catalogue_future", ("signed_catalogue_snapshot", "catalogue_provenance", "catalogue_read"), ("CANDIDATE", "APPROVED", "ACTIVE", "SUPERSEDED", "REVOKED"), ("ACTIVE_LOCAL_RELEASE_MANIFESTS_ARE_NOT_A_RUNTIME_CATALOGUE", "FUTURE_MODEL_REQUIRES_PROVENANCE_SIGNATURE_EFFECTIVE_INTERVAL_VERSION_BASELINE_AND_HARD_ROLLBACK_CONFLICT_STALE_SCHEMA_ERRORS"), full=full_branch(
                "catalogue_synthetic_full", "synthetic-common-catalogue-v1",
                (
                    msg("admit_definition_snapshot", "ADMIT_SYNTHETIC_CATALOGUE_DEFINITION_SNAPSHOT", ("snapshot_id", "id128"), ("namespace", "enum:urn:bg-open-wallet:synthetic:catalogue:1"), ("definition_id", "opaque"), ("definition_jcs", "base64url"), ("definition_sha256", "digest"), ("snapshot_version", "integer"), ("previous_snapshot_reference", "predecessor_reference"), ("release_manifest_sha256", "digest"), ("source", "enum:RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE"), ("external_fetch_made", "false"), ("effective_from", "timestamp"), ("effective_until", "timestamp")),
                    msg("admit_state_snapshot", "ADMIT_SYNTHETIC_CATALOGUE_STATE_SNAPSHOT", ("snapshot_id", "id128"), ("definition_sha256", "digest"), ("profile_state", "enum:EXPERIMENTAL,DEPRECATED,BLOCKED"), ("state_sha256", "digest"), ("previous_state_reference", "predecessor_reference"), ("review_reference", "uri"), ("effective_from", "timestamp"), ("effective_until", "timestamp"), ("release_manifest_sha256", "digest")),
                    msg("read_snapshot", "READ_RELEASE_BOUND_CATALOGUE_SNAPSHOT", ("read_id", "id128"), ("consumer_component", "enum:ADP-REG,APP-AND,APP-IOS,APP-VERIFIER,SVC-PID,SVC-ATTEST,SVC-PREG,SVC-RPREG,SVC-TRUST,SVC-VAL,SVC-VERIFIER"), ("snapshot_id", "id128"), ("definition_sha256", "digest"), ("state_sha256", "digest"), ("read_at", "timestamp"), ("use_independent_refresh", "true"), ("credential_lifecycle_payload_received", "false"), ("external_fetch_made", "false")),
                    msg("reject_unusable_snapshot", "REJECT_UNUSABLE_CATALOGUE_SNAPSHOT", ("read_id", "id128"), ("rejection_reason", "enum:CATALOGUE_SNAPSHOT_DIGEST_MISMATCH,CATALOGUE_SNAPSHOT_ROLLBACK,CATALOGUE_SNAPSHOT_STALE,CATALOGUE_SNAPSHOT_BLOCKED,CATALOGUE_UNKNOWN_NAMESPACE"), ("observed_snapshot_version", "integer"), ("expected_minimum_version", "integer"), ("definition_returned", "false"), ("durable_state_created", "false")),
                ),
                (
                    sm("catalogue_snapshot", ("CANDIDATE", "ACTIVE", "SUPERSEDED", "BLOCKED", "REJECTED"), ("CANDIDATE", "ACTIVE"), ("CANDIDATE", "REJECTED"), ("ACTIVE", "SUPERSEDED"), ("ACTIVE", "BLOCKED"), ("BLOCKED", "SUPERSEDED")),
                ),
                ("CATALOGUE_SNAPSHOT_DIGEST_MISMATCH", "CATALOGUE_SNAPSHOT_ROLLBACK", "CATALOGUE_SNAPSHOT_STALE", "CATALOGUE_SNAPSHOT_BLOCKED", "CATALOGUE_UNKNOWN_NAMESPACE"),
                (
                    "DEFINITION_AND_STATE_SNAPSHOT_BYTES_ARE_EXACT_JCS_WITH_SHA256_BOUND_BY_THE_EXISTING_SIGNED_RELEASE_MANIFEST_AND_ARE_NEVER_LIVE_DOWNLOADED",
                    "A_MISSING_EXPIRED_BLOCKED_OR_ROLLED_BACK_STATE_REFUSES_THE_READ_AND_RETURNS_NO_DEFINITION",
                    "CONSUMERS_REFRESH_USE_INDEPENDENTLY_AND_THE_CATALOGUE_IS_A_POLICY_INPUT_THAT_NEVER_RECEIVES_A_CREDENTIAL_LIFECYCLE_PAYLOAD",
                    "A_STATE_CHANGE_REQUIRES_A_NEW_VERIFIED_RELEASE_BOUND_SNAPSHOT_AND_NEVER_AN_IN_SESSION_REINTERPRETATION",
                ),
            )),
    "CTR-032": disabled("identity_matching_disabled", "future-cross-border-matching-v1", "MATCHING", "cross_border_identity_matching_future", ("matching_request", "matching_decision", "remediation"), ("REQUESTED", "MATCH", "NO_MATCH", "AMBIGUOUS", "INSUFFICIENT", "REMEDIATION_REQUIRED", "EXPIRED"), ("FUTURE_MODEL_BINDS_COUNTRY_PROFILE_ATTRIBUTES_PROVENANCE_RULES_VERSION_REASON_AND_EVIDENCE", "SILENT_MERGE_IS_PROHIBITED"), full=full_branch(
                "identity_matching_synthetic_full", "synthetic-cross-border-match-v1",
                (
                    msg("submit_matching_request", "SUBMIT_SYNTHETIC_CROSS_BORDER_MATCH", ("transaction_reference", "id128"), ("issuer_transaction_binding_digest", "digest"), ("country_pair", "opaque"), ("applied_profile", "enum:synthetic-cross-border-match-v1"), ("applied_profile_version", "integer"), ("source_provenance", "uri"), ("minimum_attribute_set_digest", "digest"), ("original_attribute_digest", "digest"), ("normalised_attribute_digest", "digest"), ("transliteration_applied", "true"), ("submitted_at", "timestamp"), ("raw_input_deletion_deadline", "timestamp")),
                    msg("return_matching_outcome", "RETURN_SYNTHETIC_MATCH_OUTCOME", ("transaction_reference", "id128"), ("issuer_transaction_binding_digest", "digest"), ("applied_profile", "enum:synthetic-cross-border-match-v1"), ("applied_profile_version", "integer"), ("outcome", "enum:MATCH,NO_MATCH,AMBIGUOUS,INSUFFICIENT"), ("issuance_continuation_permitted", "false"), ("confidence_threshold_used", "false"), ("reusable_subject_hash_emitted", "false"), ("replay_marker_digest", "digest"), ("replay_marker_expires_at", "timestamp"), ("decided_at", "timestamp")),
                    msg("block_issuance_continuation", "BLOCK_ISSUANCE_CONTINUATION", ("transaction_reference", "id128"), ("outcome", "enum:NO_MATCH,AMBIGUOUS,INSUFFICIENT"), ("rejection_reason", "enum:MATCHING_OUTCOME_BLOCKS_CONTINUATION"), ("manual_merge_offered", "false"), ("silent_merge_performed", "false"), ("new_proofing_entry_point_requires_separate_authentication", "true")),
                    msg("purge_matching_inputs", "PURGE_SYNTHETIC_MATCHING_INPUTS", ("transaction_reference", "id128"), ("raw_input_digest", "digest"), ("deletion_receipt_digest", "digest"), ("deleted_at", "timestamp"), ("population_cache_retained", "false"), ("backup_created", "false"), ("central_dossier_created", "false")),
                ),
                (
                    sm("synthetic_matching_transaction", ("REQUESTED", "MATCH", "NO_MATCH", "AMBIGUOUS", "INSUFFICIENT", "PURGED"), ("REQUESTED", "MATCH"), ("REQUESTED", "NO_MATCH"), ("REQUESTED", "AMBIGUOUS"), ("REQUESTED", "INSUFFICIENT"), ("MATCH", "PURGED"), ("NO_MATCH", "PURGED"), ("AMBIGUOUS", "PURGED"), ("INSUFFICIENT", "PURGED")),
                ),
                ("MATCHING_OUTCOME_BLOCKS_CONTINUATION", "MATCHING_SOURCE_NOT_ALLOWLISTED", "MATCHING_TRANSACTION_BINDING_MISMATCH", "MATCHING_REPLAY_MARKER_CONFLICT", "MATCHING_MANUAL_MERGE_PROHIBITED"),
                (
                    "ONLY_AN_EXACT_MATCH_MAY_CONTINUE_ISSUANCE_AND_NO_MATCH_AMBIGUOUS_AND_INSUFFICIENT_ARE_SEPARATE_BLOCKING_OUTCOMES",
                    "NO_FUZZY_CONFIDENCE_THRESHOLD_IS_EQUATED_WITH_EXACT_IDENTITY_AND_NO_MANUAL_OR_SILENT_MERGE_CONTROL_EXISTS",
                    "THE_IDENTIFIER_IS_A_SINGLE_USE_TRANSACTION_REFERENCE_AND_NEVER_A_REUSABLE_SUBJECT_HASH_STABLE_RP_VISIBLE_ID_OR_CENTRAL_DOSSIER",
                    "RAW_INPUTS_ARE_DELETED_AT_TERMINAL_RESULT_OR_WITHIN_FIFTEEN_MINUTES_AND_THE_OPAQUE_REPLAY_MARKER_EXPIRES_WITHIN_TWENTY_FOUR_HOURS_WITHOUT_BACKUP",
                ),
            )),
    "CTR-033": disabled("payment_sca_disabled", "future-ts12-payment-sca-v1", "PAYMENT_SCA", "payment_sca_future", ("sca_authorization_request", "sca_acknowledgement", "sca_result"), ("REQUESTED", "ACKNOWLEDGED", "AUTHORIZED", "REJECTED", "EXPIRED"), ("FUTURE_MODEL_REQUIRES_RULEBOOK_JAR_SD_JWT_KB_JWT_FRESH_JTI_AUDIENCE_NONCE_TRANSACTION_HASH_AND_TWO_DISTINCT_AMR_FACTORS", "ACTIVE_INVOCATION_REJECTS_BEFORE_WALLET_AUTHORIZATION"), full=full_branch(
                "payment_sca_synthetic_full", "synthetic-ts12-sca-v1",
                (
                    msg("request_sca_authorization", "REQUEST_SYNTHETIC_TS12_SCA_AUTHORIZATION", ("sca_session_id", "id128"), ("payment_rp", "enum:PKG_TESTKIT_INTERNAL_SYNTHETIC_PAYMENT_RP"), ("transaction_type", "enum:PAYMENT,LOGIN_RISK_TRANSACTION,ACCOUNT_ACCESS,E_MANDATE"), ("transaction_schema_sha256", "digest"), ("transaction_data_sha256", "digest"), ("signed_request_jar", "compact_jws"), ("signed_request_sha256", "digest"), ("response_mode", "enum:direct_post.jwt"), ("audience", "uri"), ("nonce", "challenge256"), ("request_encrypted", "true"), ("embedded_disclosure_policy_sha256", "digest"), ("localisation_verified", "true"), ("unsigned_branch_used", "false"), ("expires_at", "timestamp")),
                    msg("present_sca_attestation", "PRESENT_SYNTHETIC_SCA_ATTESTATION", ("sca_session_id", "id128"), ("attestation_vct", "enum:urn:bg-open-wallet:synthetic:sca:1"), ("attestation_sha256", "digest"), ("holder_binding_digest", "digest"), ("kb_jwt", "compact_jws"), ("kb_jwt_jti", "id128"), ("kb_jwt_nonce", "challenge256"), ("kb_jwt_audience", "uri"), ("kb_jwt_response_mode", "enum:direct_post.jwt"), ("kb_jwt_transaction_data_hash", "digest"), ("amr_possession_category", "enum:POSSESSION_DEDICATED_NON_EXPORTABLE_TEST_KEY"), ("amr_knowledge_category", "enum:KNOWLEDGE_LOCAL_SYNTHETIC_PIN"), ("distinct_factor_category_count", "integer"), ("fresh_user_action_performed", "true"), ("status_state", "enum:VALID"), ("factor_secret_disclosed", "false")),
                    msg("return_sca_result", "RETURN_SYNTHETIC_SCA_RESULT", ("sca_session_id", "id128"), ("result", "enum:AUTHENTICATED,REJECTED"), ("request_binding_digest", "digest"), ("holder_binding_digest", "digest"), ("transaction_binding_digest", "digest"), ("psp_acceptance_derived_from_result", "false"), ("psp_settlement_derived_from_result", "false"), ("exemption_derived_from_result", "false"), ("account_or_payment_history_aggregated", "false"), ("session_metadata_expires_at", "timestamp"), ("transient_payload_expires_at", "timestamp"), ("replay_digest_expires_at", "timestamp")),
                    msg("reject_sca_attempt", "REJECT_SYNTHETIC_SCA_ATTEMPT", ("sca_session_id", "id128"), ("rejection_reason", "enum:SCA_REPLAYED_JTI,SCA_DUPLICATE_FACTOR_CATEGORY,SCA_ALTERED_TRANSACTION_DATA,SCA_EXPIRED_CONSENT,SCA_MISSING_DISTINCT_FACTOR,SCA_CANCELLED,SCA_PSP_OUTAGE,SCA_UNSIGNED_REQUEST_NOT_CONFIRMED"), ("wallet_authorization_reached", "false"), ("provider_downgrade_performed", "false"), ("silent_trust_upgrade_performed", "false"), ("durable_state_created", "false")),
                    msg("simulate_psp_outcome", "SIMULATE_SEPARATE_PSP_OUTCOME", ("sca_session_id", "id128"), ("psp_outcome", "enum:ACCEPTED,DECLINED,SETTLED,OUTAGE"), ("psp_outcome_sha256", "digest"), ("derived_from_wallet_authentication", "false"), ("financial_sector_approval_claim", "false")),
                ),
                (
                    sm("synthetic_sca_session", ("REQUESTED", "PRESENTED", "AUTHENTICATED", "REJECTED", "EXPIRED", "PURGED"), ("REQUESTED", "PRESENTED"), ("REQUESTED", "REJECTED"), ("REQUESTED", "EXPIRED"), ("PRESENTED", "AUTHENTICATED"), ("PRESENTED", "REJECTED"), ("AUTHENTICATED", "PURGED"), ("REJECTED", "PURGED"), ("EXPIRED", "PURGED")),
                    sm("simulated_psp_outcome", ("PENDING", "ACCEPTED", "DECLINED", "SETTLED", "OUTAGE"), ("PENDING", "ACCEPTED"), ("PENDING", "DECLINED"), ("PENDING", "OUTAGE"), ("ACCEPTED", "SETTLED"), ("ACCEPTED", "DECLINED")),
                ),
                ("SCA_REPLAYED_JTI", "SCA_DUPLICATE_FACTOR_CATEGORY", "SCA_ALTERED_TRANSACTION_DATA", "SCA_EXPIRED_CONSENT", "SCA_MISSING_DISTINCT_FACTOR", "SCA_UNSIGNED_REQUEST_NOT_CONFIRMED"),
                (
                    "THE_FOUR_PINNED_TS12_TRANSACTION_SCHEMAS_ARE_RESOLVED_FROM_THE_RELEASE_BOUND_CATALOGUE_AND_NEVER_BY_LIVE_URL_FETCH",
                    "TWO_DISTINCT_AMR_FACTOR_CATEGORIES_A_UNIQUE_JTI_AND_EXACT_RESPONSE_MODE_AUDIENCE_NONCE_AND_TRANSACTION_DATA_HASH_ARE_REQUIRED_BEFORE_ANY_SUCCESS",
                    "AN_INVALID_SIGNATURE_NEVER_BECOMES_AN_UNSIGNED_REQUEST_AND_THE_UNSIGNED_BRANCH_REQUIRES_A_WARNING_AND_SEPARATE_CONFIRMATION",
                    "PSP_ACCEPTANCE_EXEMPTION_AND_SETTLEMENT_ARE_SEPARATE_SIMULATED_OUTCOMES_AND_ARE_NEVER_DERIVED_FROM_A_SUCCESSFUL_WALLET_AUTHENTICATION",
                    "NO_SECRET_PIN_ACCOUNT_CREDENTIAL_OR_PAYMENT_HISTORY_ENTERS_THE_API_LOGS_OR_PROOF_RESULT_AND_NOTHING_IS_BACKED_UP",
                ),
            )),
    "CTR-034": spec(
        "incident_finding_decision_and_action", "incident-orchestration-v1",
        (
            msg("incident_finding", "RECORD_INCIDENT_FINDING", ("incident_id", "id128"), ("actor_id", "id128"), ("scope_digest", "digest"), ("finding_digest", "digest"), ("found_at", "timestamp"), ("deadline_at", "timestamp")),
            msg("incident_assessment", "RECORD_INCIDENT_ASSESSMENT", ("incident_id", "id128"), ("assessor_id", "id128"), ("assessment_digest", "digest"), ("monitoring_plan_digest", "digest"), ("assessed_at", "timestamp")),
            msg("authority_decision", "RECORD_AUTHORITY_DECISION", ("incident_id", "id128"), ("authority_reference", "id128"), ("decision", "enum:PENDING,RECEIVED,NOT_APPLICABLE_SYNTHETIC"), ("decision_digest", "digest"), ("received_at", "timestamp")),
            msg("synthetic_action", "EXECUTE_SYNTHETIC_INCIDENT_ACTION", ("incident_id", "id128"), ("action_id", "id128"), ("action_scope_digest", "digest"), ("authorization_digest", "digest"), ("outcome", "enum:APPLIED,FAILED"), ("receipt_digest", "digest")),
            msg("timeline_event", "APPEND_IMMUTABLE_INCIDENT_TIMELINE", ("incident_id", "id128"), ("sequence", "integer"), ("previous_event_digest", "digest"), ("event_digest", "digest"), ("actor_id", "id128"), ("occurred_at", "timestamp")),
        ),
        (sm("incident_assessment", ("FINDING_RECORDED", "ASSESSING", "MONITORING", "PENDING_AUTHORITY_DECISION", "ACTION_PENDING", "ACTION_APPLIED", "ACTION_FAILED"), ("FINDING_RECORDED", "ASSESSING"), ("ASSESSING", "MONITORING"), ("ASSESSING", "PENDING_AUTHORITY_DECISION"), ("MONITORING", "PENDING_AUTHORITY_DECISION"), ("PENDING_AUTHORITY_DECISION", "ACTION_PENDING"), ("ACTION_PENDING", "ACTION_APPLIED"), ("ACTION_PENDING", "ACTION_FAILED")),),
        ("INCIDENT_DUPLICATE_EVENT", "INCIDENT_OUT_OF_ORDER", "INCIDENT_AUTHORITY_MISSING", "INCIDENT_DEADLINE_BREACH", "INCIDENT_ACTION_FAILED", "INCIDENT_TIMELINE_CHAIN_BREAK"),
        ("FINDING_ASSESSMENT_MONITORING_AUTHORITY_DECISION_ACTION_AND_TIMELINE_ARE_DISTINCT", "AUTOMATION_NEVER_INFERS_OR_CLOSES_A_LEGAL_OR_AUTHORITY_DECISION", "TIMELINE_IMMUTABLY_BINDS_ACTOR_SCOPE_DEADLINE_SEQUENCE_AND_PREVIOUS_DIGEST"),
    ),
    "CTR-035": spec(
        "synthetic_control_plane_identity_and_authorization", "synthetic-control-plane-v1",
        (
            msg("human_identity", "AUTHENTICATE_HUMAN_CONTROL_PLANE_ROLE", ("subject_id", "id128"), ("role", "enum:MAKER,CHECKER,KEY_CUSTODIAN,AUDITOR"), ("oidc_session_digest", "digest"), ("pam_lease_digest", "digest"), ("expires_at", "timestamp")),
            msg("workload_identity", "AUTHENTICATE_SPIFFE_WORKLOAD", ("spiffe_id", "uri"), ("svid_digest", "digest"), ("workload_selector_digest", "digest"), ("expires_at", "timestamp")),
            msg("authorization_decision", "AUTHORIZE_RBAC_ABAC_ACTION", ("principal_reference", "opaque"), ("action", "opaque"), ("resource_scope", "opaque"), ("rbac_policy_digest", "digest"), ("abac_context_digest", "digest"), ("decision", "enum:ALLOW,DENY,STEP_UP_REQUIRED")),
            msg("four_eyes_approval", "RECORD_FOUR_EYES_APPROVAL", ("action_id", "id128"), ("maker_id", "id128"), ("checker_id", "id128"), ("approval_digest", "digest"), ("expires_at", "timestamp")),
            msg("break_glass", "AUTHORIZE_BOUNDED_BREAK_GLASS", ("principal_id", "id128"), ("incident_id", "id128"), ("scope_digest", "digest"), ("reviewer_id", "id128"), ("expires_at", "timestamp"), ("review_due_at", "timestamp")),
        ),
        (sm("privileged_action", ("AUTHENTICATED", "STEP_UP_REQUIRED", "APPROVAL_PENDING", "AUTHORIZED", "DENIED", "BREAK_GLASS_ACTIVE", "BREAK_GLASS_EXPIRED", "REVIEWED"), ("AUTHENTICATED", "STEP_UP_REQUIRED"), ("AUTHENTICATED", "APPROVAL_PENDING"), ("APPROVAL_PENDING", "AUTHORIZED"), ("AUTHENTICATED", "DENIED"), ("AUTHENTICATED", "BREAK_GLASS_ACTIVE"), ("BREAK_GLASS_ACTIVE", "BREAK_GLASS_EXPIRED"), ("BREAK_GLASS_EXPIRED", "REVIEWED"))),
        ("IAM_IDENTITY_INVALID", "IAM_SVID_INVALID", "IAM_ROLE_DENIED", "IAM_APPROVAL_MISSING", "IAM_MAKER_CHECKER_SAME", "IAM_BREAK_GLASS_EXPIRED", "IAM_SESSION_REUSE"),
        ("HUMAN_FOUR_ROLE_IDENTITY_AND_SPIFFE_WORKLOAD_IDENTITY_ARE_INDEPENDENT", "RBAC_ABAC_PAM_FOUR_EYES_BREAK_GLASS_AND_REVIEW_BINDINGS_ARE_EXACT", "NO_SUPERADMIN_ROLE_OR_CROSS_PURPOSE_SESSION_REUSE_EXISTS"),
    ),
    "CTR-036": spec(
        "provider_neutral_key_operations_and_history", "synthetic-key-management-v1",
        (
            msg("key_create", "CREATE_NON_EXPORTABLE_KEY", ("key_id", "id128"), ("key_version", "integer"), ("purpose", "opaque"), ("owner", "opaque"), ("domain", "opaque"), ("algorithm", "opaque"), ("provider_boundary", "enum:SYNTHETIC_TEST_PROVIDER"), ("public_key_digest", "digest")),
            msg("key_sign", "SIGN_WITH_BOUND_KEY_VERSION", ("key_id", "id128"), ("key_version", "integer"), ("purpose", "opaque"), ("request_digest", "digest"), ("signature_digest", "digest")),
            msg("secret_lease", "LEASE_SECRET_WITHOUT_EXPORT", ("secret_id", "id128"), ("lease_id", "id128"), ("purpose", "opaque"), ("expires_at", "timestamp"), ("plaintext_export", "enum:PROHIBITED")),
            msg("key_rotation", "ROTATE_KEY_VERSION", ("key_id", "id128"), ("current_version", "integer"), ("next_version", "integer"), ("ceremony_evidence_digest", "digest"), ("cutover_at", "timestamp")),
            msg("key_reseed", "RESEED_AFTER_PROVIDER_LOSS", ("key_id", "id128"), ("new_key_id", "id128"), ("new_version", "integer"), ("provider_loss_evidence_digest", "digest"), ("old_key_revocation_digest", "digest")),
        ),
        (sm("key_history", ("NEXT", "CURRENT", "RETIRED_VALIDATION_ONLY", "REVOKED"), ("NEXT", "CURRENT"), ("CURRENT", "RETIRED_VALIDATION_ONLY"), ("NEXT", "REVOKED"), ("CURRENT", "REVOKED"), ("RETIRED_VALIDATION_ONLY", "REVOKED")), sm("secret_lease", ("ISSUED", "USED", "EXPIRED", "REVOKED"), ("ISSUED", "USED"), ("ISSUED", "EXPIRED"), ("ISSUED", "REVOKED"))),
        ("KEY_OPERATION_DENIED", "KEY_NON_EXPORTABLE", "KEY_VERSION_STALE", "KEY_PURPOSE_MISMATCH", "KEY_ROTATION_PENDING", "KEY_REVOKED", "KEY_PROVIDER_UNAVAILABLE", "KEY_FALLBACK_PROHIBITED"),
        ("KEY_VERSION_ID_PURPOSE_OWNER_DOMAIN_ALGORITHM_AND_PROVIDER_BOUNDARY_ARE_EXACT", "OPERATIONS_AND_KEY_HISTORY_ARE_INDEPENDENT", "PROVIDER_LOSS_RESEEDS_NEW_KEY_AND_REVOKES_OLD_WITH_NO_RECOVERY_REQUIRED_RESTORE", "NO_PLAINTEXT_PRODUCTION_TO_TEST_OR_TEE_TO_NON_TEE_FALLBACK"),
    ),
    "CTR-037": spec(
        "privacy_allowlisted_observability", "privacy-observability-v1",
        (
            msg("telemetry_event", "INGEST_ALLOWLISTED_TELEMETRY_EVENT", ("event_type", "opaque"), ("source_component", "opaque"), ("field_set_digest", "digest"), ("purpose", "opaque"), ("observer_class", "opaque"), ("join_policy", "enum:NO_JOIN,HOP_LOCAL_ONLY,ARTIFACT_DIGEST_ONLY"), ("retention_class", "enum:OPERATIONS_30D"), ("hop_local_id", "id128")),
            msg("security_audit_event", "APPEND_SECURITY_AUDIT_WORM_EVENT", ("event_type", "opaque"), ("source_component", "opaque"), ("artifact_digest", "digest"), ("outcome", "opaque"), ("purpose", "opaque"), ("retention_class", "enum:SECURITY_180D"), ("previous_event_digest", "digest")),
            msg("siem_alert", "EMIT_SIEM_ALERT", ("alert_type", "opaque"), ("source_event_digest", "digest"), ("severity", "enum:LOW,MEDIUM,HIGH,CRITICAL"), ("finding_codes", "list_opaque"), ("incident_reference", "opaque")),
        ),
        (sm("observability_processing", ("RECEIVED", "DROPPED", "REDACTED", "COARSENED", "INGESTED", "QUARANTINED", "ALERTED"), ("RECEIVED", "DROPPED"), ("RECEIVED", "REDACTED"), ("REDACTED", "COARSENED"), ("REDACTED", "INGESTED"), ("COARSENED", "INGESTED"), ("RECEIVED", "QUARANTINED"), ("INGESTED", "ALERTED"), ("QUARANTINED", "ALERTED"))),
        ("OBS_FIELD_FORBIDDEN", "OBS_SOURCE_UNKNOWN", "OBS_PURPOSE_MISSING", "OBS_JOIN_PROHIBITED", "OBS_RETENTION_INVALID", "OBS_EVENT_QUARANTINED", "OBS_PIPELINE_UNAVAILABLE"),
        ("ONLY_D1_D2_BOUNDED_METADATA_CROSSES_THIS_BOUNDARY", "TELEMETRY_AUDIT_WORM_AND_SIEM_ALERT_ARE_DISTINCT_MESSAGES", "FIELD_SOURCE_PURPOSE_OBSERVER_JOIN_AND_RETENTION_ARE_ALLOWLISTED", "BODY_CREDENTIAL_DISCLOSURE_AUTHORIZATION_STABLE_IDS_AND_IP_UA_TLS_PATH_TIME_GRAPH_ARE_PROHIBITED", "HOP_LOCAL_IDENTIFIERS_EXPIRE_AND_APPLICATION_TRUTH_IS_NEVER_INFERRED"),
    ),
    "CTR-038": spec(
        "content_addressed_evidence_lifecycle", "synthetic-evidence-v1",
        (
            msg("bounded_synthetic_evidence", "SUBMIT_BOUNDED_SYNTHETIC_EVIDENCE", ("evidence_digest", "digest"), ("provenance_digest", "digest"), ("schema_digest", "digest"), ("classification", "enum:D1,D2,D3"), ("purpose", "opaque"), ("basis", "enum:NOT_APPLICABLE_SYNTHETIC"), ("access_policy_digest", "digest"), ("retention_end", "timestamp"), ("backup_disposition", "enum:PROHIBITED_AND_ABSENT,EXPIRY_OR_OVERWRITE")),
            msg("public_nonidentity_evidence", "SUBMIT_INDEFINITE_PUBLIC_NONIDENTITY_EVIDENCE", ("evidence_digest", "digest"), ("provenance_digest", "digest"), ("schema_digest", "digest"), ("classification", "enum:D0"), ("purpose", "opaque"), ("public_release_reference", "opaque"), ("retention_rule", "enum:INDEFINITE_WHILE_SELECTED")),
            msg("evidence_review", "REVIEW_EVIDENCE", ("evidence_digest", "digest"), ("reviewer_role", "enum:AUDITOR"), ("review_digest", "digest"), ("decision", "enum:ACCEPTED,REJECTED"), ("reviewed_at", "timestamp")),
            msg("evidence_supersession", "SUPERSEDE_EVIDENCE_IMMUTABLY", ("old_evidence_digest", "digest"), ("new_evidence_digest", "digest"), ("supersession_reason", "opaque"), ("supersession_digest", "digest")),
            msg("evidence_erasure", "DELETE_OR_CRYPTO_ERASE_EVIDENCE", ("evidence_digest", "digest"), ("policy_digest", "digest"), ("method", "enum:DELETE,CRYPTO_ERASURE"), ("receipt_digest", "digest")),
        ),
        (sm("evidence_lifecycle", ("SUBMITTED", "VALIDATED", "REVIEW_PENDING", "ACCEPTED", "REJECTED", "SUPERSEDED", "ERASED"), ("SUBMITTED", "VALIDATED"), ("VALIDATED", "REVIEW_PENDING"), ("REVIEW_PENDING", "ACCEPTED"), ("REVIEW_PENDING", "REJECTED"), ("ACCEPTED", "SUPERSEDED"), ("ACCEPTED", "ERASED"), ("SUPERSEDED", "ERASED"))),
        ("EVIDENCE_DIGEST_MISMATCH", "EVIDENCE_PROVENANCE_INVALID", "EVIDENCE_SCHEMA_INVALID", "EVIDENCE_REVIEWER_INVALID", "EVIDENCE_PRIVACY_REJECTED", "EVIDENCE_RETENTION_INVALID", "EVIDENCE_OVERWRITE_PROHIBITED"),
        ("BOUNDED_SYNTHETIC_AND_INDEFINITE_PUBLIC_NONIDENTITY_EVIDENCE_ARE_DISTINCT", "REVIEWER_ROLE_IS_AUDITOR", "PROVENANCE_SUPERSESSION_PURPOSE_BASIS_ACCESS_RETENTION_AND_BACKUP_ARE_EXACT", "EVIDENCE_IS_CONTENT_ADDRESSED_AND_NEVER_OVERWRITTEN", "WALLET_PRIVATE_DATA_AND_IDENTITY_SEARCH_INDEX_ARE_PROHIBITED"),
    ),
    "CTR-039": disabled("external_attestation_issuer_disabled", "future-openid4vci-attestation-v1", "EXTERNAL_ISSUER", "generic_external_attestation_issuer_future", ("issuer_metadata", "authorization", "credential_request", "deferred_result", "status_binding"), ("OFFERED", "AUTHORIZED", "ISSUED", "DEFERRED", "EXPIRED", "REVOKED"), ("NARROW_POA_CTR_026_IS_SEPARATE_AND_MAKES_NO_EXTERNAL_ISSUER_OR_CATALOGUE_CALL",), full=full_branch(
                "external_attestation_issuer_synthetic_full", "synthetic-internal-aspsp-issuance-v1",
                (
                    msg("offer_sca_attestation", "OFFER_SYNTHETIC_SCA_ATTESTATION", ("issuance_id", "id128"), ("issuer", "enum:PKG_TESTKIT_INTERNAL_SYNTHETIC_ASPSP_ATTESTATION_PROVIDER"), ("issuer_endpoint", "uri"), ("credential_vct", "enum:urn:bg-open-wallet:synthetic:sca:1"), ("credential_format", "enum:SD_JWT_VC"), ("type_metadata_sha256", "digest"), ("embedded_disclosure_policy_sha256", "digest"), ("offered_at", "timestamp"), ("real_issuer_authority_claim", "false"), ("qualification_claim", "false")),
                    msg("issue_sca_attestation", "ISSUE_SYNTHETIC_SCA_ATTESTATION", ("issuance_id", "id128"), ("credential_sha256", "digest"), ("holder_binding_jwk", "p256_jwk"), ("holder_binding_jkt", "challenge256"), ("signing_algorithm", "enum:ES256"), ("synthetic_payer_reference", "opaque"), ("sca_category", "enum:PAYMENT,LOGIN_RISK_TRANSACTION,ACCOUNT_ACCESS,E_MANDATE"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("maximum_validity_seconds", "integer"), ("run_teardown_at", "timestamp"), ("issuer_key_expires_at", "timestamp"), ("status_namespace", "opaque"), ("poa_pool_touched", "false")),
                    msg("refresh_attestation_status", "REFRESH_TYPE_SEPARATED_ATTESTATION_STATUS", ("issuance_id", "id128"), ("status_namespace", "opaque"), ("status_state", "enum:VALID,INVALID,SUSPENDED"), ("status_signature_sha256", "digest"), ("refreshed_at", "timestamp"), ("use_independent_refresh", "true"), ("presentation_event_recorded", "false")),
                    msg("reject_issuance_attempt", "REJECT_SYNTHETIC_ISSUANCE_ATTEMPT", ("issuance_id", "id128"), ("rejection_reason", "enum:EXTERNAL_ISSUER_UNKNOWN_TYPE,EXTERNAL_ISSUER_INVALID_PROOF,EXTERNAL_ISSUER_STALE_STATUS,EXTERNAL_ISSUER_DUPLICATE_ISSUANCE,EXTERNAL_ISSUER_AUTHORITY_PROHIBITED"), ("usable_credential_returned", "false"), ("real_eaa_qeaa_or_psp_authority_asserted", "false"), ("durable_state_created", "false")),
                ),
                (
                    sm("synthetic_issuer_credential", ("OFFERED", "ISSUED", "SUSPENDED", "INVALIDATED", "EXPIRED"), ("OFFERED", "ISSUED"), ("OFFERED", "EXPIRED"), ("ISSUED", "SUSPENDED"), ("ISSUED", "INVALIDATED"), ("ISSUED", "EXPIRED"), ("SUSPENDED", "ISSUED"), ("SUSPENDED", "INVALIDATED")),
                ),
                ("EXTERNAL_ISSUER_UNKNOWN_TYPE", "EXTERNAL_ISSUER_INVALID_PROOF", "EXTERNAL_ISSUER_STALE_STATUS", "EXTERNAL_ISSUER_DUPLICATE_ISSUANCE", "EXTERNAL_ISSUER_AUTHORITY_PROHIBITED"),
                (
                    "ONLY_THE_INTERNAL_SYNTHETIC_ASPSP_ISSUER_ISSUES_THE_HOLDER_BOUND_ES256_SD_JWT_VC_AND_IT_ACQUIRES_NO_REAL_EAA_QEAA_OR_PSP_ISSUER_AUTHORITY",
                    "TYPE_KEY_STATUS_AND_LIFECYCLE_ARE_SEPARATE_FROM_THE_DEC_022_MEMBERSHIP_PATH_WHICH_REMAINS_SVC_ATTEST_THROUGH_CTR_026",
                    "VALIDITY_IS_AT_MOST_TWENTY_FOUR_HOURS_AND_IS_FURTHER_BOUNDED_BY_RUN_TEARDOWN_AND_ISSUER_KEY_VALIDITY",
                    "STATUS_IS_TYPE_SEPARATED_SIGNED_AND_REFRESHED_USE_INDEPENDENTLY_AND_AN_UNKNOWN_OR_STALE_STATUS_REFUSES",
                ),
            )),
    "CTR-040": disabled("provider_registry_disabled", "future-provider-registry-v1", "PROVIDER_REGISTRY", "provider_registry_future", ("provider_application", "registrar_decision", "provider_projection", "constrained_discovery"), ("DRAFT", "SUBMITTED", "APPROVED", "REJECTED", "ACTIVE", "SUSPENDED", "WITHDRAWN"), ("FUTURE_MODEL_BINDS_REGISTRAR_PROVIDER_TYPE_ENDPOINT_AUTHORITY_EVIDENCE_VERSION_RETENTION_AND_PROJECTION", "REGISTRY_NEVER_INFERS_QUALIFICATION_OR_CERTIFICATION"), full=full_branch(
                "provider_registry_synthetic_full", "synthetic-provider-registry-v1",
                (
                    msg("submit_provider_application", "SUBMIT_SYNTHETIC_PROVIDER_APPLICATION", ("application_id", "id128"), ("provider_record_id", "id128"), ("provider_category", "enum:WRP registrar,Wallet Provider/solution,PID Provider,RP Access-CA"), ("maker_principal", "id128"), ("maker_key_digest", "digest"), ("application_jcs", "base64url"), ("application_sha256", "digest"), ("submitted_at", "timestamp"), ("qualification_inferred", "false"), ("certification_inferred", "false")),
                    msg("decide_provider_application", "DECIDE_SYNTHETIC_PROVIDER_APPLICATION", ("application_id", "id128"), ("decision", "enum:APPROVED,REJECTED"), ("registrar_scope", "enum:REGISTRAR"), ("maker_principal", "id128"), ("checker_principal", "id128"), ("maker_key_digest", "digest"), ("checker_key_digest", "digest"), ("distinct_principals_and_keys", "true"), ("decision_sha256", "digest"), ("decided_at", "timestamp"), ("qualification_inferred", "false")),
                    msg("publish_registry_projection", "PUBLISH_VERSIONED_LEAST_DATA_PROJECTION", ("projection_id", "id128"), ("provider_record_id", "id128"), ("projection_version", "integer"), ("previous_projection_reference", "predecessor_reference"), ("projection_jcs", "base64url"), ("projection_sha256", "digest"), ("projection_signature", "compact_jws"), ("consumer_authentication_required", "true"), ("business_data_included", "false"), ("published_at", "timestamp")),
                    msg("reject_registry_operation", "REJECT_SYNTHETIC_REGISTRY_OPERATION", ("operation_id", "id128"), ("rejection_reason", "enum:PROVIDER_REGISTRY_UNAUTHORISED,PROVIDER_REGISTRY_DUPLICATE_RECORD,PROVIDER_REGISTRY_CONFLICTING_ROLE,PROVIDER_REGISTRY_STALE_VERSION,PROVIDER_REGISTRY_WITHDRAWN_RECORD"), ("projection_emitted", "false"), ("qualification_inferred", "false"), ("durable_state_created", "false")),
                    msg("suspend_relying_party_admission", "SUSPEND_RELYING_PARTY_ADMISSION", ("provider_record_id", "id128"), ("admission_state", "enum:RP_REVOKED"), ("suspension_reason", "enum:PROVIDER_REGISTRY_SUSPENDED_ADMISSION_IS_REVOKED"), ("projection_version", "integer"), ("effective_at", "timestamp")),
                ),
                (
                    sm("synthetic_provider_record", ("DRAFT", "SUBMITTED", "APPROVED", "REJECTED", "ACTIVE", "SUSPENDED", "WITHDRAWN"), ("DRAFT", "SUBMITTED"), ("SUBMITTED", "APPROVED"), ("SUBMITTED", "REJECTED"), ("APPROVED", "ACTIVE"), ("ACTIVE", "SUSPENDED"), ("SUSPENDED", "ACTIVE"), ("ACTIVE", "WITHDRAWN"), ("SUSPENDED", "WITHDRAWN")),
                ),
                ("PROVIDER_REGISTRY_UNAUTHORISED", "PROVIDER_REGISTRY_DUPLICATE_RECORD", "PROVIDER_REGISTRY_CONFLICTING_ROLE", "PROVIDER_REGISTRY_STALE_VERSION", "PROVIDER_REGISTRY_WITHDRAWN_RECORD"),
                (
                    "A_REGISTRAR_DECISION_REQUIRES_DISTINCT_MAKER_AND_CHECKER_PRINCIPALS_AND_KEYS_AND_THE_REGISTRAR_SCOPE_IS_NOT_A_SUPERADMIN_ROLE",
                    "DISCOVERY_IS_A_VERSIONED_SIGNED_LEAST_DATA_PROJECTION_TO_AUTHENTICATED_CONSUMERS_AND_CARRIES_NO_MODULE_BUSINESS_DATA",
                    "A_SUSPENDED_PROVIDER_ADMITS_ITS_RELYING_PARTIES_AS_RP_REVOKED_AND_A_STALE_OR_ROLLED_BACK_VERSION_IS_REFUSED",
                    "THE_REGISTRY_NEVER_INFERS_QUALIFICATION_OR_CERTIFICATION_AND_THE_REGISTRAR_IS_NOT_A_QTSP",
                ),
            )),
    "CTR-041": disabled("qualified_preservation_disabled", "future-qualified-preservation-v1", "PRESERVATION", "qualified_preservation_future", ("preservation_submission", "renewal", "proof_status", "independent_revalidation", "export"), ("SUBMITTED", "PRESERVED", "RENEWAL_PENDING", "RENEWED", "EXPORTED", "FAILED"), ("FUTURE_MODEL_BINDS_DOCUMENT_SIGNATURE_VALIDATION_QUALIFICATION_TRUST_PROOF_STATUS_RENEWAL_REVALIDATION_AND_EXPORT", "ORDINARY_EVIDENCE_IS_NOT_QUALIFIED_PRESERVATION")),
    "CTR-042": spec(
        "controller_scoped_rights_and_handoff", "controller-rights-v1",
        (
            msg("rights_intake_handoff", "HAND_OFF_CONTROLLER_SCOPED_RIGHTS_REQUEST", ("destination", "id128"), ("one_time_handle", "id128"), ("created_at", "timestamp"), ("payload_expires_at", "timestamp"), ("metadata_expires_at", "timestamp"), ("scope_digest", "digest")),
            msg("rights_request", "INTAKE_CONTROLLER_SCOPED_RIGHTS_REQUEST", ("request_id", "id128"), ("controller_scope", "id128"), ("requested_action", "enum:ACCESS,EXPORT,RECTIFICATION,RESTRICTION,OBJECTION,PORTABILITY,DELETION,OPTIONAL_CONTACT_REMOVAL,ACCOUNT_CLOSURE"), ("record_families", "list_opaque"), ("verification_profile", "opaque"), ("policy_digest", "digest")),
            msg("rights_acknowledgement", "ACKNOWLEDGE_RIGHTS_INTAKE", ("request_id", "id128"), ("intake_reference", "id128"), ("state", "enum:INTAKE_ACCEPTED"), ("verification_challenge_digest", "digest"), ("expires_at", "timestamp")),
            msg("rights_disposition", "RETURN_CONTROLLER_RIGHTS_DISPOSITION", ("request_id", "id128"), ("current_state", "enum:INTAKE_ACCEPTED,VERIFICATION_REQUIRED,VERIFIED_FOR_ACTION,SCOPED,ACTIVE_STORES_APPLIED,PROCESSORS_PENDING,BACKUP_ERASURE_PENDING,COMPLETED,VERIFICATION_FAILED,REJECTED,PARTIAL,RETAINED_WITH_BASIS_AND_EXPIRY"), ("store_receipts_digest", "digest"), ("processor_receipts_digest", "digest"), ("backup_disposition_digest", "digest"), ("retained_items_digest", "digest"), ("deletion_marker_digest", "digest"), ("restore_reconciliation_digest", "digest")),
            msg("processor_confirmation", "CONFIRM_PROCESSOR_RIGHTS_ACTION", ("request_id", "id128"), ("processor_id", "id128"), ("scope_digest", "digest"), ("result", "enum:CONFIRMED,NOT_APPLICABLE_SYNTHETIC,RETAINED_WITH_BASIS_AND_EXPIRY"), ("receipt_digest", "digest")),
            msg("deletion_marker", "PUBLISH_PURPOSE_BOUND_DELETION_MARKER", ("request_id", "id128"), ("marker_id", "id128"), ("record_scope_digest", "digest"), ("key_state_digest", "digest"), ("revocation_state_digest", "digest"), ("expiry_or_end_trigger", "opaque")),
            msg("restore_reconciliation", "RECONCILE_RESTORE_BEFORE_SERVE", ("request_id", "id128"), ("backup_generation_digest", "digest"), ("deletion_markers_digest", "digest"), ("key_and_revocation_state_digest", "digest"), ("replica_state_digest", "digest"), ("result", "enum:RECONCILED_BEFORE_SERVE,FAILED_CLOSED,NOT_APPLICABLE")),
        ),
        (sm("controller_rights", ("INTAKE_ACCEPTED", "VERIFICATION_REQUIRED", "VERIFIED_FOR_ACTION", "SCOPED", "ACTIVE_STORES_APPLIED", "PROCESSORS_PENDING", "BACKUP_ERASURE_PENDING", "COMPLETED", "VERIFICATION_FAILED", "REJECTED", "PARTIAL", "RETAINED_WITH_BASIS_AND_EXPIRY"), ("INTAKE_ACCEPTED", "VERIFICATION_REQUIRED"), ("INTAKE_ACCEPTED", "VERIFIED_FOR_ACTION"), ("INTAKE_ACCEPTED", "REJECTED"), ("VERIFICATION_REQUIRED", "VERIFIED_FOR_ACTION"), ("VERIFICATION_REQUIRED", "VERIFICATION_FAILED"), ("VERIFICATION_REQUIRED", "REJECTED"), ("VERIFIED_FOR_ACTION", "SCOPED"), ("VERIFIED_FOR_ACTION", "REJECTED"), ("SCOPED", "ACTIVE_STORES_APPLIED"), ("SCOPED", "PARTIAL"), ("SCOPED", "RETAINED_WITH_BASIS_AND_EXPIRY"), ("ACTIVE_STORES_APPLIED", "PROCESSORS_PENDING"), ("ACTIVE_STORES_APPLIED", "PARTIAL"), ("ACTIVE_STORES_APPLIED", "RETAINED_WITH_BASIS_AND_EXPIRY"), ("PROCESSORS_PENDING", "BACKUP_ERASURE_PENDING"), ("PROCESSORS_PENDING", "COMPLETED"), ("PROCESSORS_PENDING", "PARTIAL"), ("PROCESSORS_PENDING", "RETAINED_WITH_BASIS_AND_EXPIRY"), ("BACKUP_ERASURE_PENDING", "COMPLETED"), ("BACKUP_ERASURE_PENDING", "PARTIAL"), ("BACKUP_ERASURE_PENDING", "RETAINED_WITH_BASIS_AND_EXPIRY")), sm("institutional_handoff", ("QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED"), ("QUEUED", "HANDED_OFF"), ("QUEUED", "FAILED_RETRYABLE"), ("FAILED_RETRYABLE", "QUEUED"), ("FAILED_RETRYABLE", "FAILED_FINAL"), ("HANDED_OFF", "RECEIVED"), ("QUEUED", "EXPIRED"), ("HANDED_OFF", "EXPIRED"), ("RECEIVED", "DELETED"), ("FAILED_FINAL", "DELETED"), ("EXPIRED", "DELETED"))),
        ("RIGHTS_UNKNOWN_CONTROLLER_SCOPE", "RIGHTS_VERIFICATION_FAILED", "RIGHTS_SCOPE_REJECTED", "RIGHTS_HANDOFF_RETRYABLE", "RIGHTS_HANDOFF_FINAL", "RIGHTS_STORE_RECEIPT_MISSING", "RIGHTS_PROCESSOR_RECEIPT_MISSING", "RIGHTS_BACKUP_CONDITION_MISSING", "RIGHTS_PARTIAL_SCOPE_REMAINS", "RIGHTS_RETAINED_REASON_MISSING", "RIGHTS_RETENTION_REQUIREMENT_ACTIVE", "RIGHTS_FALSE_COMPLETION", "RIGHTS_RESTORE_RECONCILIATION_FAILED"),
        ("SHARED_INTAKE_HANDOFF_TRANSPORT_AND_CONTROLLER_WORKFLOW_ARE_DISTINCT", "TEST_SINK_RECEIVED_IS_NOT_INTAKE_ACCEPTED_AND_NEVER_COMPLETED", "NO_ACCOUNT_OR_STABLE_IDENTITY_IS_REQUIRED_AT_INTAKE", "COMPLETED_REQUIRES_ALL_STORE_PROJECTION_INDEX_CACHE_EXPORT_QUEUE_DLQ_PROCESSOR_BACKUP_MARKER_AND_RESTORE_EVIDENCE", "RETAINED_ITEMS_REQUIRE_REASON_SCOPE_AND_EXPIRY", "NO_CENTRAL_RIGHTS_IDENTITY_OR_ACTIVITY_GRAPH_EXISTS", "BACKUP_RESTORE_RECONCILIATION_OCCURS_IN_ISOLATION_BEFORE_TRAFFIC"),
    ),
    "CTR-043": spec(
        "manifest_selected_device_security_boundary", "device-evidence-v1",
        (
            msg("device_capability_evidence", "RETURN_DEVICE_CAPABILITY_EVIDENCE", ("lane_selection_authority", "enum:SIGNED_RELEASE_MANIFEST_ONLY"), ("manifest_selected_lane", "enum:SYNTHETIC_ADAPTER,PHYSICAL_DEVICE"), ("platform", "enum:ANDROID,IOS"), ("release_manifest_digest", "digest"), ("lane_binding_digest", "digest"), ("platform_version", "opaque"), ("app_binding_digest", "digest"), ("api_support_digest", "digest"), ("security_level", "opaque"), ("status", "enum:CURRENT,STALE,REVOKED,UNSUPPORTED"), ("fresh_until", "timestamp"), ("assurance", "enum:NONE,PHYSICAL_DEVICE_TEST_EVIDENCE_ONLY")),
            msg("device_key_operation", "EXECUTE_DEVICE_KEY_OPERATION", ("lane_selection_authority", "enum:SIGNED_RELEASE_MANIFEST_ONLY"), ("manifest_selected_lane", "enum:SYNTHETIC_ADAPTER,PHYSICAL_DEVICE"), ("platform", "enum:ANDROID,IOS"), ("release_manifest_digest", "digest"), ("lane_binding_digest", "digest"), ("key_handle", "id128"), ("key_purpose", "opaque"), ("request_digest", "digest"), ("result_digest", "digest")),
            msg("device_user_authorization", "AUTHORIZE_DEVICE_OPERATION", ("lane_selection_authority", "enum:SIGNED_RELEASE_MANIFEST_ONLY"), ("manifest_selected_lane", "enum:SYNTHETIC_ADAPTER,PHYSICAL_DEVICE"), ("platform", "enum:ANDROID,IOS"), ("release_manifest_digest", "digest"), ("lane_binding_digest", "digest"), ("challenge", "challenge256"), ("app_binding_digest", "digest"), ("key_binding_digest", "digest"), ("authorization_receipt_digest", "digest")),
            msg("reader_auth_operation", "EXECUTE_READER_AUTH_OPERATION", ("lane_selection_authority", "enum:SIGNED_RELEASE_MANIFEST_ONLY"), ("manifest_selected_lane", "enum:SYNTHETIC_ADAPTER,PHYSICAL_DEVICE"), ("platform", "enum:ANDROID,IOS"), ("release_manifest_digest", "digest"), ("lane_binding_digest", "digest"), ("reader_key_handle", "id128"), ("session_transcript_digest", "digest"), ("reader_auth_digest", "digest")),
        ),
        (sm("device_operation", ("CAPABILITY_VERIFIED", "AUTHORIZATION_PENDING", "AUTHORIZED", "EXECUTED", "REJECTED"), ("CAPABILITY_VERIFIED", "AUTHORIZATION_PENDING"), ("AUTHORIZATION_PENDING", "AUTHORIZED"), ("AUTHORIZED", "EXECUTED"), ("CAPABILITY_VERIFIED", "REJECTED"), ("AUTHORIZATION_PENDING", "REJECTED"))),
        ("DEVICE_CALLER_SELECTED_LANE", "DEVICE_API_UNSUPPORTED", "DEVICE_EVIDENCE_STALE", "DEVICE_APP_BINDING_FAILED", "DEVICE_KEY_BINDING_FAILED", "DEVICE_USER_CONTROL_FAILED", "DEVICE_STATUS_REVOKED", "DEVICE_FALLBACK_PROHIBITED"),
        ("DEVICE_LANE_IS_SELECTED_EXACTLY_ONCE_BY_SIGNED_RELEASE_MANIFEST_NEVER_CALLER_INPUT", "API_SUPPORT_PLATFORM_APP_KEY_CAPABILITY_SECURITY_STATUS_FRESHNESS_AND_ASSURANCE_ARE_EXACT", "KEY_SIGN_AUTHORIZATION_EVIDENCE_AND_READER_AUTH_ARE_DISTINCT_MESSAGES", "PRIVATE_KEYS_NEVER_CROSS_AND_NO_SOFTWARE_OR_CROSS_LANE_FALLBACK_EXISTS"),
    ),
    "CTR-044": spec(
        "synthetic_nonqualified_signing_ca", "synthetic-signing-ca-v1",
        (
            msg("certificate_challenge", "ISSUE_CERTIFICATE_CHALLENGE", ("request_id", "id128"), ("run_id", "id128"), ("profile_id", "opaque"), ("csr_sha256", "digest"), ("challenge", "challenge256"), ("issued_at", "timestamp"), ("expires_at", "timestamp"), ("replay_expires_at", "timestamp")),
            msg("certificate_issue", "ISSUE_SYNTHETIC_SIGNING_CERTIFICATE", ("request_id", "id128"), ("run_id", "id128"), ("profile_id", "opaque"), ("csr_sha256", "digest"), ("raw_csr_digest", "digest"), ("target_spki_digest", "digest"), ("compact_target_key_jws_digest", "digest"), ("challenge", "challenge256"), ("challenge_binding_digest", "digest"), ("issued_at", "timestamp"), ("not_after", "timestamp"), ("leaf_der_digest", "digest"), ("chain_digest", "digest"), ("revocation_reference_digest", "digest")),
            msg("certificate_renewal", "RENEW_WITH_FRESH_KEY_AND_CSR", ("old_certificate_digest", "digest"), ("new_request_id", "id128"), ("new_csr_digest", "digest"), ("new_spki_digest", "digest"), ("cutover_at", "timestamp")),
            msg("certificate_revocation", "REVOKE_SYNTHETIC_SIGNING_CERTIFICATE", ("certificate_digest", "digest"), ("reason_code", "opaque"), ("revoked_at", "timestamp"), ("outbox_event_digest", "digest")),
            msg("certificate_status", "PUBLISH_SIGNING_CA_CRL_AND_STATUS", ("crl_der_digest", "digest"), ("crl_sequence", "integer"), ("this_update", "timestamp"), ("next_update", "timestamp"), ("revocation_committed_at", "timestamp"), ("published_at", "timestamp"), ("status_digest", "digest")),
            msg("ca_teardown", "TEARDOWN_SYNTHETIC_SIGNING_CA", ("run_id", "id128"), ("root_key_destroyed_digest", "digest"), ("issued_state_deleted_digest", "digest"), ("replay_state_expiry", "timestamp")),
        ),
        (sm("certificate_request", ("CHALLENGE_ISSUED", "CSR_VERIFIED", "ISSUED", "CONFLICT_REJECTED", "EXPIRED"), ("CHALLENGE_ISSUED", "CSR_VERIFIED"), ("CSR_VERIFIED", "ISSUED"), ("CHALLENGE_ISSUED", "CONFLICT_REJECTED"), ("CHALLENGE_ISSUED", "EXPIRED")), sm("certificate_lifecycle", ("ISSUED", "REVOKED", "EXPIRED"), ("ISSUED", "REVOKED"), ("ISSUED", "EXPIRED")), sm("revocation_publication", ("OUTBOX_PENDING", "CRL_PUBLISHED", "STATUS_PUBLISHED"), ("OUTBOX_PENDING", "CRL_PUBLISHED"), ("CRL_PUBLISHED", "STATUS_PUBLISHED"))),
        ("SIGNING_CA_CHALLENGE_REPLAY", "SIGNING_CA_BINDING_CONFLICT", "SIGNING_CA_CSR_NONCANONICAL", "SIGNING_CA_POP_FAILED", "SIGNING_CA_SPKI_MISMATCH", "SIGNING_CA_QC_OR_PRODUCTION_CLAIM", "SIGNING_CA_STATUS_STALE", "SIGNING_CA_TEST_ROOT_ESCAPE"),
        ("CHALLENGE_IS_ONE_TIME_256_BITS_FIVE_MINUTES_AND_DOMAIN_SEPARATED_OVER_PROFILE_CSR_REQUEST_RUN_AND_CHALLENGE", "SAME_BINDING_REPLAY_RETURNS_BYTE_IDENTICAL_RESULT_CONFLICTING_BINDING_REJECTS", "COMPACT_JWS_IS_SIGNED_BY_TARGET_KEY_AND_RAW_CSR_SPKI_LEAF_CHAIN_REVOCATION_BIND_EXACTLY", "X509_PROFILE_IS_SYNTHETIC_NONQUALIFIED_WITH_NO_QC_OR_PRODUCTION_ESCAPE", "RENEWAL_REQUIRES_FRESH_KEY_CSR_AND_CHALLENGE", "ISSUE_RENEW_CUTOVER_REVOKE_OUTBOX_CRL_STATUS_AND_TEARDOWN_ARE_DISTINCT"),
    ),
}


if sorted(CONTRACT_SPECS) != [f"CTR-{number:03d}" for number in range(1, 45)]:
    raise RuntimeError("contract domain vocabulary must cover CTR-001..CTR-044 exactly")
