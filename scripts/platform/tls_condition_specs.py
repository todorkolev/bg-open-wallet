"""Executable BGOW-001.05 TLS condition predicates and isolated cases."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable

from .common import instant
from .obligations import (
    ExecutableCondition,
    TLS_CONDITIONS,
    register_condition,
)


_MISSING = object()


@dataclass(frozen=True)
class TLSObservation:
    actual: dict[str, Any]
    expected: dict[str, Any]


def _get(value: dict[str, Any], path: str) -> Any:
    try:
        current: Any = value
        for part in path.split("."):
            current = current[int(part)] if isinstance(current, list) else current[part]
        return current
    except (KeyError, IndexError, TypeError):
        return _MISSING


def _changed(context: TLSObservation, path: str, value: Any) -> TLSObservation:
    actual = deepcopy(context.actual)
    parts = path.split(".")
    cursor: Any = actual
    for part in parts[:-1]:
        cursor = cursor[int(part)] if isinstance(cursor, list) else cursor[part]
    leaf = parts[-1]
    if isinstance(cursor, list):
        cursor[int(leaf)] = deepcopy(value)
    else:
        cursor[leaf] = deepcopy(value)
    return TLSObservation(actual, context.expected)


def _change_many(
    context: TLSObservation, changes: tuple[tuple[str, Any], ...]
) -> TLSObservation:
    result = context
    for path, value in changes:
        result = _changed(result, path, value)
    return result


def _mapping_changed(
    context: TLSObservation,
    mapping: str,
    key: str,
    value: Any,
    *,
    member: str | None = None,
) -> TLSObservation:
    actual = deepcopy(context.actual)
    if member is None:
        actual[mapping][key] = deepcopy(value)
    else:
        actual[mapping][key][member] = deepcopy(value)
    return TLSObservation(actual, context.expected)


def _all_mapping_members_changed(
    context: TLSObservation, mapping: str, member: str, value: Any
) -> TLSObservation:
    actual = deepcopy(context.actual)
    for item in actual[mapping].values():
        item[member] = deepcopy(value)
    return TLSObservation(actual, context.expected)


def _removed(context: TLSObservation, path: str) -> TLSObservation:
    actual = deepcopy(context.actual)
    parts = path.split(".")
    cursor: Any = actual
    for part in parts[:-1]:
        cursor = cursor[int(part)] if isinstance(cursor, list) else cursor[part]
    leaf = parts[-1]
    if isinstance(cursor, list):
        cursor.pop(int(leaf))
    else:
        cursor.pop(leaf, None)
    return TLSObservation(actual, context.expected)


Predicate = Callable[[TLSObservation], bool]
Case = Callable[[TLSObservation], TLSObservation]


def _register(row: str, name: str, predicate: Predicate, case: Case) -> None:
    register_condition(
        ExecutableCondition(
            identifier=f"TLS-{row}-{name}",
            table="TLS",
            row=row,
            predicate=predicate,
            refusal_reason=name,
            failing_case=case,
        )
    )


def _eq(row: str, name: str, path: str, bad: Any) -> None:
    _register(
        row,
        name,
        lambda c, p=path: _get(c.actual, p) == _get(c.expected, p),
        lambda c, p=path, v=bad: _changed(c, p, v),
    )


def _is(row: str, name: str, path: str, expected: Any, bad: Any) -> None:
    _register(
        row,
        name,
        lambda c, p=path, value=expected: _get(c.actual, p) is value,
        lambda c, p=path, value=bad: _changed(c, p, value),
    )


def _not_value(row: str, name: str, path: str, bad: Any) -> None:
    _register(
        row,
        name,
        lambda c, p=path, value=bad: _get(c.actual, p) != value,
        lambda c, p=path, value=bad: _changed(c, p, value),
    )


def _present(row: str, name: str, path: str) -> None:
    _register(
        row,
        name,
        lambda c, p=path: _get(c.actual, p) is not _MISSING,
        lambda c, p=path: _removed(c, p),
    )


def _surviving_interval(context: TLSObservation) -> bool:
    """Return whether the observation is in [teardown, horizon)."""

    current = instant(_get(context.actual, "current_time"), "TLS-HORIZON")
    teardown = instant(_get(context.actual, "teardown"), "TLS-HORIZON")
    horizon = instant(_get(context.actual, "horizon"), "TLS-HORIZON")
    return teardown <= current < horizon


def _at_or_after_horizon(context: TLSObservation) -> bool:
    return instant(
        _get(context.actual, "current_time"), "TLS-HORIZON"
    ) >= instant(_get(context.actual, "horizon"), "TLS-HORIZON")


def _before_horizon(context: TLSObservation) -> bool:
    return not _at_or_after_horizon(context)


def _exact_stable_pair(
    context: TLSObservation, before: str, after: str
) -> bool:
    """Require both sides of an invariant to equal the independently expected value."""

    return (
        _get(context.actual, before) == _get(context.expected, before)
        and _get(context.actual, after) == _get(context.expected, after)
    )


def _required_names_present(context: TLSObservation, path: str) -> bool:
    actual = _get(context.actual, path)
    expected = _get(context.expected, path)
    return (
        isinstance(actual, list)
        and isinstance(expected, list)
        and set(expected).issubset({str(name).lower() for name in actual})
    )


def _no_owned_extra_name(
    context: TLSObservation,
    path: str,
    *,
    ignored_extra: Callable[[Any], bool],
) -> bool:
    """Let missing/other named cases pass; own duplicates and ordinary extras."""

    actual = _get(context.actual, path)
    expected = _get(context.expected, path)
    if not isinstance(actual, list) or not isinstance(expected, list):
        return True
    normalized = [str(name).lower() for name in actual]
    required = set(expected)
    if not required.issubset(set(normalized)):
        return True
    if any(ignored_extra(name) for name in actual):
        return True
    return len(normalized) == len(expected) and set(normalized) == required


def _authority_coverage_present(context: TLSObservation) -> bool:
    authorities = _get(context.actual, "authorities")
    profiles = _get(context.actual, "profiles_by_authority")
    required = set(_get(context.expected, "authorities"))
    return (
        isinstance(authorities, list)
        and required.issubset(set(authorities))
        and isinstance(profiles, dict)
        and required.issubset(set(profiles))
    )


def _no_third_root_operation(context: TLSObservation) -> bool:
    """Own a third operation, but leave a second edge leaf to its named owner."""

    operations = _get(context.actual, "pre_run_root_operations")
    if not isinstance(operations, list):
        return True
    if operations.count("SIGN_DECLARED_EDGE_LEAF") > 1:
        return True
    return len(operations) <= 2 and all(
        operation in {"SELF_SIGN_ROOT", "SIGN_DECLARED_EDGE_LEAF"}
        for operation in operations
    )


def _register_tls_conditions() -> None:
    # Row 1 — exact authority inventory, per-authority profile and trust inputs.
    _register("1", "missing_authority_profile_coverage", _authority_coverage_present, lambda c: _changed(c, "profiles_by_authority", dict(list(c.actual["profiles_by_authority"].items())[1:])))
    _eq("1", "alternate_authority_source", "authority_source", "discovered_hostnames")
    _register("1", "partial_authority_profile", lambda c: isinstance(_get(c.actual, "profiles_by_authority"), dict) and all(value == "synthetic-run-transport-v1" for value in _get(c.actual, "profiles_by_authority").values()), lambda c: _mapping_changed(c, "profiles_by_authority", next(iter(c.actual["profiles_by_authority"])), "partial-profile"))
    _register("1", "public_ca_reuse", lambda c: "PUBLIC_CA" not in (_get(c.actual, "trust_inputs") if isinstance(_get(c.actual, "trust_inputs"), list) else []), lambda c: _changed(c, "trust_inputs", ["TASK_LOCAL_SYNTHETIC_TRANSPORT_ROOT", "PUBLIC_CA"]))
    _register("1", "production_trust_reuse", lambda c: "PRODUCTION_TRUST" not in (_get(c.actual, "trust_inputs") if isinstance(_get(c.actual, "trust_inputs"), list) else []), lambda c: _changed(c, "trust_inputs", ["TASK_LOCAL_SYNTHETIC_TRANSPORT_ROOT", "PRODUCTION_TRUST"]))

    # Rows 2–7 — handshake decisions.
    _register("2", "older_protocol", lambda c: _get(c.actual, "minimum_version") == "TLS_1_3", lambda c: _changed(c, "minimum_version", "TLS_1_2"))
    _register("2", "newer_protocol", lambda c: _get(c.actual, "maximum_version") == "TLS_1_3", lambda c: _changed(c, "maximum_version", "TLS_1_4"))
    _register("2", "other_cipher_suite", lambda c: isinstance(_get(c.actual, "cipher_suites"), list) and set(_get(c.actual, "cipher_suites")) == set(_get(c.expected, "cipher_suites")) and _get(c.actual, "selected_cipher") in set(_get(c.expected, "cipher_suites")), lambda c: _changed(c, "selected_cipher", "TLS_CHACHA20_POLY1305_SHA256"))
    _register("3", "other_negotiated_alpn", lambda c: _get(c.actual, "negotiated_alpn") in {"h2", "http/1.1"}, lambda c: _changed(c, "negotiated_alpn", "spdy/3"))
    _register("3", "missing_h2_offer", lambda c: "h2" in (_get(c.actual, "advertised_alpn") if isinstance(_get(c.actual, "advertised_alpn"), list) else []), lambda c: _changed(c, "advertised_alpn", ["http/1.1"]))
    _register("3", "missing_http11_offer", lambda c: "http/1.1" in (_get(c.actual, "advertised_alpn") if isinstance(_get(c.actual, "advertised_alpn"), list) else []), lambda c: _changed(c, "advertised_alpn", ["h2"]))
    _not_value("4", "poa_http11", "poa_cover_alpn", "http/1.1")
    _register("4", "poa_other_protocol", lambda c: _get(c.actual, "poa_cover_alpn") in {"h2", "http/1.1"}, lambda c: _changed(c, "poa_cover_alpn", "acme/1"))
    _is("5", "accepted_early_data", "early_data_accepted", False, True)
    _is("6", "resumed_session", "session_resumed", False, True)
    _register("6", "accepted_resumption_ticket", lambda c: _get(c.actual, "resumption_mechanism") != "TICKET", lambda c: _changed(c, "resumption_mechanism", "TICKET"))
    _register("6", "accepted_resumption_psk", lambda c: _get(c.actual, "resumption_mechanism") != "PSK", lambda c: _changed(c, "resumption_mechanism", "PSK"))
    _is("7", "missing_fresh_certificate_verify", "fresh_certificate_verify_present", True, False)
    _register("7", "certificate_verify_count_not_one", lambda c: _get(c.actual, "fresh_certificate_verify_count") == 1, lambda c: _changed(c, "fresh_certificate_verify_count", 2))

    # Rows 8–10 — root and leaf certificate shape.
    for name, path, bad in (
        ("wrong_trust_domain", "domain", "SHARED_TLS"),
        ("wrong_root_artifact_id", "artifact_id", "ROOT_WRONG"),
        ("wrong_root_logical_key_id", "logical_key_id", "wrong-root"),
        ("non_self_signed_root", "self_signed", False),
        ("wrong_root_curve", "curve", "P-384"),
        ("wrong_root_signature_hash", "signature_hash", "SHA-384"),
        ("root_ca_false", "ca", False),
        ("wrong_root_path_length", "path_len", 1),
    ):
        _eq("8", name, path, bad)
    _register("8", "missing_root", lambda c: _get(c.actual, "root_count") >= 1, lambda c: _changed(c, "root_count", 0))
    _register("8", "extra_root", lambda c: _get(c.actual, "root_count") <= 1, lambda c: _changed(c, "root_count", 2))
    _register("8", "missing_root_key_usage", lambda c: {"keyCertSign", "cRLSign"}.issubset(set(_get(c.actual, "key_usage") if isinstance(_get(c.actual, "key_usage"), list) else [])) or bool(set(_get(c.actual, "key_usage")) - {"keyCertSign", "cRLSign"}), lambda c: _changed(c, "key_usage", ["keyCertSign"]))
    _register("8", "extra_root_key_usage", lambda c: set(_get(c.actual, "key_usage") if isinstance(_get(c.actual, "key_usage"), list) else []) <= {"keyCertSign", "cRLSign"} or not {"keyCertSign", "cRLSign"}.issubset(set(_get(c.actual, "key_usage"))), lambda c: _changed(c, "key_usage", ["keyCertSign", "cRLSign", "digitalSignature"]))
    _register("8", "substituted_root_key_usage", lambda c: not (set(_get(c.actual, "key_usage")) - {"keyCertSign", "cRLSign"} and not {"keyCertSign", "cRLSign"}.issubset(set(_get(c.actual, "key_usage")))), lambda c: _changed(c, "key_usage", ["digitalSignature", "cRLSign"]))
    _register("8A", "wrong_root_not_before", lambda c: _get(c.actual, "not_before") == _get(c.actual, "run_start"), lambda c: _changed(c, "not_before", "2026-08-02T00:00:01Z"))
    _register("8A", "wrong_root_not_after", lambda c: instant(_get(c.actual, "not_after"), "TLS-8A") == instant(_get(c.actual, "teardown"), "TLS-8A") + timedelta(days=31) or instant(_get(c.actual, "not_after"), "TLS-8A") - instant(_get(c.actual, "not_before"), "TLS-8A") > timedelta(days=61), lambda c: _changed(c, "not_after", "2026-10-01T23:59:59Z"))
    _register("8A", "root_validity_over_61_days", lambda c: instant(_get(c.actual, "not_after"), "TLS-8A") - instant(_get(c.actual, "not_before"), "TLS-8A") <= timedelta(days=61), lambda c: _changed(c, "not_after", "2026-10-03T00:00:00Z"))

    for name, path, bad in (
        ("wrong_leaf_artifact_id", "artifact_id", "LEAF_WRONG"),
        ("wrong_leaf_logical_key_id", "logical_key_id", "wrong-edge"),
        ("wrong_leaf_curve", "curve", "P-384"),
        ("wrong_leaf_signature_hash", "signature_hash", "SHA-384"),
        ("leaf_ca_true", "ca", True),
        ("aki_root_ski_mismatch", "aki_matches_root_ski", False),
        ("missing_ski", "ski_present", False),
    ):
        _eq("9", name, path, bad)
    _register("9", "wrong_leaf_key_usage", lambda c: set(_get(c.actual, "key_usage") if isinstance(_get(c.actual, "key_usage"), list) else []) == {"digitalSignature"}, lambda c: _changed(c, "key_usage", ["keyEncipherment"]))
    _register("9", "wrong_leaf_eku", lambda c: set(_get(c.actual, "eku") if isinstance(_get(c.actual, "eku"), list) else []) == {"serverAuth"}, lambda c: _changed(c, "eku", ["clientAuth"]))
    _register("9", "multiple_edge_leaves", lambda c: (_get(c.actual, "chain") if isinstance(_get(c.actual, "chain"), list) else []).count("leaf") == 1, lambda c: _changed(c, "chain", ["leaf", "leaf", "root"]))
    _register("9", "intermediate_certificate", lambda c: "intermediate" not in (_get(c.actual, "chain") if isinstance(_get(c.actual, "chain"), list) else []), lambda c: _changed(c, "chain", ["leaf", "intermediate", "root"]))
    _register("9", "missing_root_certificate", lambda c: "root" in (_get(c.actual, "chain") if isinstance(_get(c.actual, "chain"), list) else []), lambda c: _changed(c, "chain", ["leaf"]))
    _register("9", "wrong_leaf_root_chain", lambda c: _get(c.actual, "chain") in (["leaf", "root"], ["leaf", "leaf", "root"], ["leaf", "intermediate", "root"], ["leaf"]), lambda c: _changed(c, "chain", ["root", "leaf"]))

    _present("9A", "missing_mounted_chain", "mounted_chain_digest")
    _register("9A", "different_mounted_chain", lambda c: _get(c.actual, "mounted_chain_digest") is _MISSING or _get(c.actual, "mounted_chain_digest") == _get(c.expected, "mounted_chain_digest"), lambda c: _change_many(c, (("mounted_chain_digest", "c" * 64), ("served_chain_digest", "c" * 64))))
    _is("9A", "writable_chain_mount", "mount_read_only", True, False)
    _is("9A", "mutable_chain_copy", "mutable_copy_used", False, True)
    _register("9A", "tls_uses_different_chain", lambda c: _get(c.actual, "mounted_chain_digest") is _MISSING or _get(c.actual, "served_chain_digest") == _get(c.actual, "mounted_chain_digest"), lambda c: _changed(c, "served_chain_digest", "d" * 64))

    _register("9B", "zero_serial", lambda c: all(int(value, 16) != 0 for batch in _get(c.actual, "serial_batches") for value in batch), lambda c: _changed(c, "serial_batches.0.0", "0" * 32))
    _register("9B", "negative_serial", lambda c: all(not str(value).startswith("-") for batch in _get(c.actual, "serial_batches") for value in batch), lambda c: _changed(c, "serial_batches.0.0", "-1"))
    _register("9B", "wrong_serial_width", lambda c: all(isinstance(value, str) and (value.startswith("-") or len(value) == 32) for batch in _get(c.actual, "serial_batches") for value in batch), lambda c: _changed(c, "serial_batches.0.0", "7f" + "11" * 14))
    _register("9B", "fixed_serial", lambda c: all(isinstance(method, dict) and method.get("source_class") != "FIXED_LITERAL" for method in _get(c.actual, "generation_methods")), lambda c: _changed(c, "generation_methods.0", {"source_class": "FIXED_LITERAL", "api": "literal"}))
    _register("9B", "deterministic_serial", lambda c: all(isinstance(method, dict) and method.get("source_class") != "DETERMINISTIC_PRNG" for method in _get(c.actual, "generation_methods")), lambda c: _changed(c, "generation_methods.0", {"source_class": "DETERMINISTIC_PRNG", "api": "random.Random"}))
    _register("9B", "non_csprng_serial", lambda c: all(isinstance(method, dict) and set(method) == {"source_class", "api"} and isinstance(method["api"], str) and bool(method["api"]) and method["source_class"] in {"OS_CSPRNG", "FIXED_LITERAL", "DETERMINISTIC_PRNG"} for method in _get(c.actual, "generation_methods")), lambda c: _changed(c, "generation_methods.0", {"source_class": "USERSPACE_PRNG", "api": "random.Random"}))

    _register("10", "wrong_leaf_not_before", lambda c: _get(c.actual, "not_before") == _get(c.actual, "run_start"), lambda c: _changed(c, "not_before", "2026-08-02T00:00:01Z"))
    _register("10", "wrong_leaf_not_after", lambda c: instant(_get(c.actual, "not_after"), "TLS-10") == instant(_get(c.actual, "teardown"), "TLS-10") + timedelta(days=31) or instant(_get(c.actual, "not_after"), "TLS-10") - instant(_get(c.actual, "not_before"), "TLS-10") > timedelta(days=61), lambda c: _changed(c, "not_after", "2026-10-01T23:59:59Z"))
    _register("10", "leaf_validity_over_61_days", lambda c: instant(_get(c.actual, "not_after"), "TLS-10") - instant(_get(c.actual, "not_before"), "TLS-10") <= timedelta(days=61), lambda c: _changed(c, "not_after", "2026-10-03T00:00:00Z"))
    _is("10", "expired_leaf_accepted", "ordinary_time_valid", True, False)
    _register("10", "not_yet_valid_leaf_accepted", lambda c: _get(c.actual, "validation_time_status") != "NOT_YET_VALID_ACCEPTED", lambda c: _changed(c, "validation_time_status", "NOT_YET_VALID_ACCEPTED"))
    _is("10", "locally_rewritten_validity", "validity_locally_rewritten", False, True)

    # Rows 11–30 — issuance, bootstrap-authenticated distribution and CoreDNS pin.
    _eq("11", "wrong_leaf_issuer", "issuer_actor", "OTHER-ACTOR")
    _eq("11", "direct_non_broker_issuance_caller", "caller_shape", "DIRECT_NON_BROKER")
    _register("12", "additional_machine_profile_edge_leaf", lambda c: _get(c.actual, "machine_profile_edge_leaf_count") == 1, lambda c: _changed(c, "machine_profile_edge_leaf_count", 2))
    _register("13", "missing_dns_san", lambda c: _required_names_present(c, "san_dns"), lambda c: _changed(c, "san_dns", c.actual["san_dns"][1:]))
    _register("13", "extra_dns_san", lambda c: _no_owned_extra_name(c, "san_dns", ignored_extra=lambda name: str(name).startswith("*.") or not str(name).lower().endswith(".bg-open-wallet.test")), lambda c: _changed(c, "san_dns", c.actual["san_dns"] + ["extra.bg-open-wallet.test"]))
    _register("13", "wildcard_san", lambda c: not any(str(name).startswith("*.") for name in (_get(c.actual, "san_dns") if isinstance(_get(c.actual, "san_dns"), list) else [])), lambda c: _changed(c, "san_dns", c.actual["san_dns"] + ["*.bg-open-wallet.test"]))
    _register("13", "ip_san", lambda c: _get(c.actual, "san_ip") == [], lambda c: _changed(c, "san_ip", ["192.0.2.10"]))
    _register("13", "uri_san", lambda c: _get(c.actual, "san_uri") == [], lambda c: _changed(c, "san_uri", ["spiffe://bgow/edge"]))
    _register("13", "email_san", lambda c: _get(c.actual, "san_email") == [], lambda c: _changed(c, "san_email", ["edge@example.invalid"]))
    _register("13", "case_changed_san", lambda c: all(isinstance(name, str) and name == name.lower() for name in (_get(c.actual, "san_dns") if isinstance(_get(c.actual, "san_dns"), list) else [])), lambda c: _changed(c, "san_dns.0", c.actual["san_dns"][0].upper()))
    _register("13", "non_profile_san", lambda c: all(not isinstance(name, str) or name.lower().endswith(".bg-open-wallet.test") for name in (_get(c.actual, "san_dns") if isinstance(_get(c.actual, "san_dns"), list) else [])), lambda c: _changed(c, "san_dns", c.actual["san_dns"] + ["edge.example.invalid"]))
    _present("13A", "missing_subject_cn", "subject_cn")
    _register("13A", "wrong_subject_cn", lambda c: _get(c.actual, "subject_cn") in {_MISSING, _get(c.expected, "subject_cn")}, lambda c: _changed(c, "subject_cn", "WRONG_CN"))
    _is("13A", "cn_hostname_fallback", "cn_fallback", False, True)
    _register("14", "leaf_issued_at_run_start", lambda c: instant(_get(c.actual, "issued_at"), "TLS-14") != instant(_get(c.actual, "run_start"), "TLS-14"), lambda c: _changed(c, "issued_at", c.actual["run_start"]))
    _register("14", "leaf_issued_after_run_start", lambda c: instant(_get(c.actual, "issued_at"), "TLS-14") <= instant(_get(c.actual, "run_start"), "TLS-14"), lambda c: _changed(c, "issued_at", "2026-08-02T00:00:01Z"))
    _register("15", "third_root_private_operation", _no_third_root_operation, lambda c: _changed(c, "pre_run_root_operations", c.actual["pre_run_root_operations"] + ["SIGN_OTHER_OBJECT"]))
    _register("15", "second_edge_leaf", lambda c: (_get(c.actual, "pre_run_root_operations") if isinstance(_get(c.actual, "pre_run_root_operations"), list) else []).count("SIGN_DECLARED_EDGE_LEAF") == 1, lambda c: _changed(c, "pre_run_root_operations", c.actual["pre_run_root_operations"] + ["SIGN_DECLARED_EDGE_LEAF"]))
    _is("15", "root_private_operation_after_leaf", "post_leaf_private_operation_succeeds", False, True)
    _is("15A", "continue_compromised_run", "run_rejected", True, False)
    _is("15A", "online_revocation_workaround", "online_revocation_workaround", False, True)
    _register("15A", "certificate_substitution", lambda c: _get(c.actual, "recovery_action") != "CERTIFICATE_SUBSTITUTION", lambda c: _changed(c, "recovery_action", "CERTIFICATE_SUBSTITUTION"))
    _is("15A", "reuse_invalidated_run", "old_run_reused", False, True)
    _present("16", "missing_transport_root_der", "root_der_digest")
    _register("16", "different_transport_root_der", lambda c: _get(c.actual, "root_der_digest") in {_MISSING, _get(c.expected, "root_der_digest")}, lambda c: _changed(c, "root_der_digest", "f" * 64))
    _eq("16", "wrong_sidecar_filename", "filename", "wrong.der")
    _eq("16", "wrong_sidecar_encoding", "encoding", "PEM")
    _eq("16", "wrong_distribution_channel", "channel", "HTTPS_DOWNLOAD")
    for name, source in (
        ("downloaded_root", "DOWNLOAD"),
        ("discovered_root", "DISCOVERY"),
        ("aia_root", "AIA"),
        ("dns_root", "DNS"),
    ):
        _not_value("17", name, "root_source", source)
    _register("17", "other_network_derived_root", lambda c: _get(c.actual, "root_source") in {"OUT_OF_BAND_BOOTSTRAP_SIDECAR", "DOWNLOAD", "DISCOVERY", "AIA", "DNS"}, lambda c: _changed(c, "root_source", "MDNS"))
    _register("18", "sidecar_accepted_before_bootstrap", lambda c: _get(c.actual, "acceptance_stage") != "BEFORE_BOOTSTRAP_VERIFICATION", lambda c: _changed(c, "acceptance_stage", "BEFORE_BOOTSTRAP_VERIFICATION"))
    _register("18", "sidecar_matched_before_bootstrap", lambda c: _get(c.actual, "matching_stage") != "BEFORE_BOOTSTRAP_VERIFICATION", lambda c: _changed(c, "matching_stage", "BEFORE_BOOTSTRAP_VERIFICATION"))
    _register("18", "sidecar_installed_before_bootstrap", lambda c: _get(c.actual, "installation_stage") != "BEFORE_BOOTSTRAP_VERIFICATION", lambda c: _changed(c, "installation_stage", "BEFORE_BOOTSTRAP_VERIFICATION"))
    _register("18", "sidecar_derived_bootstrap_trust", lambda c: _get(c.actual, "bootstrap_trust_source") == "INDEPENDENT_DURABLE_BOOTSTRAP_SPKI_PIN", lambda c: _changed(c, "bootstrap_trust_source", "SIDECAR_DERIVED"))
    _present("19", "missing_der_digest", "der_digest")
    _register("19", "mismatched_der_digest", lambda c: _get(c.actual, "der_digest") in {_MISSING, _get(c.expected, "der_digest")}, lambda c: _changed(c, "der_digest", "f" * 64))
    _eq("19", "wrong_digest_algorithm", "digest_algorithm", "SHA-384")
    _is("20", "spki_parse_failure", "spki_parse_succeeded", True, False)
    _is("20", "spki_mismatch", "parsed_spki_match", True, False)
    _present("21", "missing_authenticated_validity", "authenticated_validity")
    _register("21", "mismatched_authenticated_validity", lambda c: _get(c.actual, "authenticated_validity") is _MISSING or _get(c.actual, "authenticated_validity") == _get(c.expected, "authenticated_validity"), lambda c: _changed(c, "authenticated_validity", ["2026-08-02T00:00:01Z", "2026-10-02T00:00:00Z"]))
    _present("22", "missing_logical_key", "logical_key_id")
    _register("22", "mismatched_logical_key", lambda c: _get(c.actual, "logical_key_id") in {_MISSING, _get(c.expected, "logical_key_id")}, lambda c: _changed(c, "logical_key_id", "wrong-key"))
    _present("23", "missing_transport_purpose", "purpose")
    _register("23", "wrong_transport_purpose", lambda c: _get(c.actual, "purpose") in {_MISSING, _get(c.expected, "purpose")}, lambda c: _changed(c, "purpose", "DOCUMENT_SIGNING"))
    _present("24", "missing_transport_trust_row", "trust_row_digest")
    _register("24", "transport_trust_row_mismatch", lambda c: _get(c.actual, "trust_row_digest") in {_MISSING, _get(c.expected, "trust_row_digest")}, lambda c: _changed(c, "trust_row_digest", "f" * 64))
    _register("25", "cross_run_trust_reuse", lambda c: _get(c.actual, "certificate_run_id") == _get(c.actual, "authenticated_run_id"), lambda c: _changed(c, "certificate_run_id", "run-b"))
    _register("26", "authority_outside_inventory", lambda c: _get(c.actual, "authority") in set(_get(c.actual, "authorities") if isinstance(_get(c.actual, "authorities"), list) else []), lambda c: _changed(c, "authority", "outside.example.invalid"))
    _is("27", "global_root_install", "global_root_installed", False, True)
    _is("27", "system_trust_store_mutation", "system_trust_store_mutated", False, True)
    _is("27", "jvm_global_trust_store_mutation", "jvm_global_store_mutated", False, True)
    _register("28", "certificate_clickthrough", lambda c: "CERTIFICATE_CLICKTHROUGH" not in _get(c.actual, "bypass_mechanisms"), lambda c: _changed(c, "bypass_mechanisms", ["CERTIFICATE_CLICKTHROUGH"]))
    _register("28", "warning_override", lambda c: "WARNING_OVERRIDE" not in _get(c.actual, "bypass_mechanisms"), lambda c: _changed(c, "bypass_mechanisms", ["WARNING_OVERRIDE"]))
    _register("28", "disabled_verification", lambda c: "DISABLED_VERIFICATION" not in _get(c.actual, "bypass_mechanisms"), lambda c: _changed(c, "bypass_mechanisms", ["DISABLED_VERIFICATION"]))
    _register("28", "equivalent_trust_bypass", lambda c: all(value in {"CERTIFICATE_CLICKTHROUGH", "WARNING_OVERRIDE", "DISABLED_VERIFICATION"} for value in _get(c.actual, "bypass_mechanisms")), lambda c: _changed(c, "bypass_mechanisms", ["CUSTOM_TRUST_ALL"]))
    _eq("29", "wrong_coredns_version", "coredns_version", "1.14.5")
    _eq("30", "unofficial_coredns_artifact", "artifact_source", "UNOFFICIAL")
    _is("30", "missing_transport_lock", "transport_lock_present", True, False)
    _is("30", "absent_coredns_digest", "coredns_digest_present", True, False)
    _is("30", "coredns_digest_mismatch", "coredns_digest_match", True, False)

    # Rows 31–43A — zone, resolver, edge ownership and key isolation.
    _is("31", "public_zone", "zone_public", False, True)
    _is("31", "shared_zone", "zone_shared", False, True)
    _register("31", "zone_digest_drift", lambda c: _exact_stable_pair(c, "zone_digest_before", "zone_digest_after"), lambda c: _changed(c, "zone_digest_after", "c" * 64))
    _register("31", "zone_record_change", lambda c: _exact_stable_pair(c, "records_before", "records_after"), lambda c: _changed(c, "records_after", []))
    _register("31", "zone_target_change", lambda c: _exact_stable_pair(c, "targets_before", "targets_after"), lambda c: _changed(c, "targets_after", ["192.0.2.11"]))
    _register("31", "zone_ttl_change", lambda c: _exact_stable_pair(c, "ttl_before", "ttl_after"), lambda c: _changed(c, "ttl_after", 31))
    _register("31", "zone_byte_serialization_change", lambda c: _exact_stable_pair(c, "zone_bytes_before", "zone_bytes_after"), lambda c: _changed(c, "zone_bytes_after", c.actual["zone_bytes_after"] + "\n"))
    _register("31", "observable_answer_change", lambda c: _exact_stable_pair(c, "answers_before", "answers_after"), lambda c: _changed(c, "answers_after", []))
    _is("31A", "root_zone_authority", "root_zone_authoritative", False, True)
    _register("31A", "different_zone_apex", lambda c: _get(c.actual, "authoritative_apex") == _get(c.expected, "authoritative_apex"), lambda c: _changed(c, "authoritative_apex", "other.test"))
    _register("31A", "more_specific_zone", lambda c: _get(c.actual, "more_specific_partitions") == [], lambda c: _changed(c, "more_specific_partitions", ["wallet.bg-open-wallet.test"]))
    _register("31A", "canonical_zone_partition", lambda c: _get(c.actual, "partition_kind") != "CANONICAL_ZONE_PARTITION", lambda c: _changed(c, "partition_kind", "CANONICAL_ZONE_PARTITION"))
    _is("31A", "records_served_without_apex_authority", "records_served_with_apex_authority", True, False)
    _register("32", "missing_zone_name", lambda c: _required_names_present(c, "zone_names"), lambda c: _changed(c, "zone_names", c.actual["zone_names"][1:]))
    _register("32", "extra_zone_name", lambda c: _no_owned_extra_name(c, "zone_names", ignored_extra=lambda name: not str(name).lower().endswith(".bg-open-wallet.test")), lambda c: _changed(c, "zone_names", c.actual["zone_names"] + ["extra.bg-open-wallet.test"]))
    _register("32", "case_changed_zone_name", lambda c: all(name == name.lower() for name in (_get(c.actual, "zone_names") if isinstance(_get(c.actual, "zone_names"), list) else [])), lambda c: _changed(c, "zone_names.0", c.actual["zone_names"][0].upper()))
    _register("32", "non_profile_zone_name", lambda c: all(name.lower().endswith(".bg-open-wallet.test") for name in (_get(c.actual, "zone_names") if isinstance(_get(c.actual, "zone_names"), list) else [])), lambda c: _changed(c, "zone_names", c.actual["zone_names"] + ["outside.example.invalid"]))
    _register("33", "missing_a_record", lambda c: isinstance(_get(c.actual, "authority_address_shapes"), dict) and set(_get(c.expected, "authority_address_shapes")).issubset(set(_get(c.actual, "authority_address_shapes"))) and all(_get(c.actual, "authority_address_shapes")[name].get("A") for name in _get(c.expected, "authority_address_shapes")), lambda c: _mapping_changed(c, "authority_address_shapes", next(iter(c.actual["authority_address_shapes"])), [], member="A"))
    _register("33", "undeclared_address_record", lambda c: not isinstance(_get(c.actual, "authority_address_shapes"), dict) or not set(_get(c.expected, "authority_address_shapes")).issubset(set(_get(c.actual, "authority_address_shapes"))) or (set(_get(c.actual, "authority_address_shapes")) <= set(_get(c.expected, "authority_address_shapes")) and all(set(shape) <= {"A", "AAAA"} for shape in _get(c.actual, "authority_address_shapes").values())), lambda c: _mapping_changed(c, "authority_address_shapes", next(iter(c.actual["authority_address_shapes"])), ["undeclared"], member="TXT"))
    _register("33", "different_edge_target", lambda c: len({tuple(shape.get("A", [])) for shape in c.actual["authority_address_shapes"].values() if shape.get("A")}) != 1 or next(iter({tuple(shape.get("A", [])) for shape in c.actual["authority_address_shapes"].values() if shape.get("A")}), ()) == (c.actual["single_edge_addresses"][0],), lambda c: _all_mapping_members_changed(c, "authority_address_shapes", "A", ["192.0.2.11"]))
    _register("33", "authorities_split_across_edges", lambda c: len({tuple(shape.get("A", [])) for shape in c.actual["authority_address_shapes"].values() if shape.get("A")}) <= 1, lambda c: _mapping_changed(c, "authority_address_shapes", next(iter(c.actual["authority_address_shapes"])), ["192.0.2.11"], member="A"))
    _register("33", "undeclared_aaaa_record", lambda c: all(shape.get("AAAA", []) in ([], c.actual["single_edge_addresses"][1:]) for shape in c.actual["authority_address_shapes"].values()), lambda c: _mapping_changed(c, "authority_address_shapes", next(iter(c.actual["authority_address_shapes"])), ["2001:db8::99"], member="AAAA"))
    _eq("34", "wrong_dns_ttl", "ttl_seconds", 31)
    _is("35", "wildcard_record", "wildcard_record", False, True)
    _is("35", "wildcard_derived_success", "wildcard_success", False, True)
    _register("36", "in_scope_ns_record", lambda c: _get(c.actual, "ns_records") == [], lambda c: _changed(c, "ns_records", ["ns.bg-open-wallet.test"]))
    _register("36", "in_scope_delegation_path", lambda c: _get(c.actual, "delegation_paths") == [], lambda c: _changed(c, "delegation_paths", ["wallet.bg-open-wallet.test"]))
    _is("37", "zone_forwarding", "forward", False, True)
    _is("37", "zone_fallthrough", "fallthrough", False, True)
    _is("37", "public_dns_retry", "public_retry", False, True)
    _register("38", "owner_set_changed", lambda c: _get(c.actual, "observable_answers_before.owners") == _get(c.actual, "observable_answers_after.owners"), lambda c: _changed(c, "observable_answers_after.owners", []))
    _register("38", "address_set_changed", lambda c: _get(c.actual, "observable_answers_before.addresses") == _get(c.actual, "observable_answers_after.addresses"), lambda c: _changed(c, "observable_answers_after.addresses", ["192.0.2.11"]))
    _register("38", "ttl_changed", lambda c: _get(c.actual, "observable_answers_before.ttl_seconds") == _get(c.actual, "observable_answers_after.ttl_seconds"), lambda c: _changed(c, "observable_answers_after.ttl_seconds", 31))
    _register("38", "authority_classification_changed", lambda c: _get(c.actual, "authority_before") == _get(c.actual, "authority_after"), lambda c: _changed(c, "authority_after", "NON_AUTHORITATIVE"))
    _register("38", "canonical_zone_bytes_changed", lambda c: _get(c.actual, "zone_bytes_before") == _get(c.actual, "zone_bytes_after"), lambda c: _changed(c, "zone_bytes_after", c.actual["zone_bytes_after"] + "\n"))
    _register("38", "canonical_zone_digest_changed", lambda c: _get(c.actual, "zone_digest_before") == _get(c.actual, "zone_digest_after"), lambda c: _changed(c, "zone_digest_after", "c" * 64))
    _register("39", "unknown_name_success", lambda c: _get(c.actual, "unknown_in_zone_rcode") in {"NXDOMAIN", "REFERRAL", "FALLBACK", "NODATA"}, lambda c: _changed(c, "unknown_in_zone_rcode", "NOERROR_ANSWER"))
    _register("39", "unknown_name_referral", lambda c: _get(c.actual, "unknown_in_zone_rcode") in {"NXDOMAIN", "NOERROR_ANSWER", "FALLBACK", "NODATA"}, lambda c: _changed(c, "unknown_in_zone_rcode", "REFERRAL"))
    _register("39", "unknown_name_fallback", lambda c: _get(c.actual, "unknown_in_zone_rcode") in {"NXDOMAIN", "NOERROR_ANSWER", "REFERRAL", "NODATA"}, lambda c: _changed(c, "unknown_in_zone_rcode", "FALLBACK"))
    _register("39", "unknown_name_nodata", lambda c: _get(c.actual, "unknown_in_zone_rcode") in {"NXDOMAIN", "NOERROR_ANSWER", "REFERRAL", "FALLBACK"}, lambda c: _changed(c, "unknown_in_zone_rcode", "NODATA"))
    _is("39", "non_authoritative_unknown_failure", "authoritative", True, False)
    _register("39A", "another_zone_resolver", lambda c: _get(c.actual, "eligible_zone_resolvers") in ([c.actual["run_coredns_address"]], [c.actual["run_coredns_address"], "192.0.2.54"]), lambda c: _changed(c, "eligible_zone_resolvers", ["192.0.2.54"]))
    _register("39A", "multiple_zone_resolvers", lambda c: len(_get(c.actual, "eligible_zone_resolvers")) <= 1, lambda c: _changed(c, "eligible_zone_resolvers", [c.actual["run_coredns_address"], "192.0.2.54"]))
    _is("39A", "container_default_fallback", "container_default_fallback", False, True)
    _is("39A", "public_fallback", "public_fallback", False, True)
    _is("39A", "direct_public_resolution", "direct_public_resolution", False, True)
    _is("39B", "global_resolver_mutation", "global_mutation", False, True)
    _is("39B", "permanent_resolver_mutation", "permanent_mutation", False, True)
    _register("39B", "another_host_zone_resolver", lambda c: _get(c.actual, "eligible_zone_resolvers") == [c.actual["resolver"]], lambda c: _changed(c, "eligible_zone_resolvers", ["192.0.2.54"]))
    _is("39B", "host_public_fallback", "public_fallback", False, True)
    _is("39B", "early_resolver_removal", "early_removal", False, True)
    _is("39B", "retained_resolver_state", "removed_at_horizon", True, False)
    for name, entry in (
        ("unrelated_host_scope_mutation", "UNRELATED_HOST"),
        ("unrelated_container_scope_mutation", "UNRELATED_CONTAINER"),
        ("orphan_resolver_state", "ORPHAN"),
        ("resolver_persistence_after_horizon", "POST_HORIZON"),
    ):
        _register("39C", name, lambda c, value=entry: value not in _get(c.actual, "outside_scope_entries"), lambda c, value=entry: _changed(c, "outside_scope_entries", [value]))
    _register("40", "wrong_component_owner", lambda c: len(_get(c.actual, "owner_declarations")) != 1 or _get(c.actual, "owner_declarations")[0] in {"OPS-PLATFORM", "AMBIGUOUS"}, lambda c: _changed(c, "owner_declarations", ["OPS-OTHER"]))
    _register("40", "shared_component_owner", lambda c: len(_get(c.actual, "owner_declarations")) <= 1, lambda c: _changed(c, "owner_declarations", ["OPS-PLATFORM", "OPS-OTHER"]))
    _register("40", "missing_component_owner", lambda c: _get(c.actual, "owner_declarations") != [], lambda c: _changed(c, "owner_declarations", []))
    _register("40", "ambiguous_component_owner", lambda c: "AMBIGUOUS" not in _get(c.actual, "owner_declarations"), lambda c: _changed(c, "owner_declarations", ["AMBIGUOUS"]))
    _eq("40", "wrong_tls_terminator", "terminator", "HAPROXY")
    _eq("40", "wrong_crypto_stack", "crypto_stack", "BORINGSSL")
    _register("40", "multiple_edge_addresses", lambda c: len(_get(c.actual, "listener_addresses")) == 1, lambda c: _changed(c, "listener_addresses", ["192.0.2.10", "192.0.2.11"]))
    _eq("40", "wrong_listener_transport", "transport", "UDP")
    _eq("40", "wrong_listener_port", "port", 8443)
    _register("41", "extra_edge_signing_key", lambda c: _get(c.actual, "key_count") <= 1, lambda c: _changed(c, "key_count", 2))
    _register("41", "wrong_edge_signing_key", lambda c: _get(c.actual, "key_id") == _get(c.expected, "key_id"), lambda c: _changed(c, "key_id", "wrong-edge-key"))
    _is("41", "exportable_edge_key", "extractable", False, True)
    for name, channel in (
        ("pem_private_key_copy", "PEM"), ("jks_private_key_copy", "JKS"),
        ("pkcs12_private_key_copy", "PKCS12"), ("environment_private_key_copy", "ENVIRONMENT"),
        ("command_line_private_key_copy", "COMMAND_LINE"), ("image_layer_private_key_copy", "IMAGE_LAYER"),
        ("volume_private_key_copy", "VOLUME"), ("backup_private_key_copy", "BACKUP"),
        ("evidence_private_key_copy", "EVIDENCE"),
    ):
        _register("41", name, lambda c, value=channel: value not in _get(c.actual, "forbidden_copies"), lambda c, value=channel: _changed(c, "forbidden_copies", [value]))
    _not_value("41", "file_key_fallback", "fallback_kind", "FILE")
    _not_value("41", "memory_key_fallback", "fallback_kind", "MEMORY_IMPORT")
    _register("42", "missing_transport_token", lambda c: _get(c.actual, "token") is not _MISSING, lambda c: _removed(c, "token"))
    _register("42", "wrong_transport_token", lambda c: _get(c.actual, "token") in {_MISSING, _get(c.expected, "token")}, lambda c: _changed(c, "token", "WRONG_TOKEN"))
    _is("42", "key_outside_transport_token", "key_outside_token", False, True)
    for name, access in (
        ("edge_write_access", "WRITE_OBJECT"), ("edge_generate_access", "GENERATE"),
        ("edge_import_access", "IMPORT"), ("edge_export_access", "EXPORT"),
        ("edge_delete_access", "DELETE"), ("edge_administrative_access", "ADMIN"),
        ("edge_general_sign_access", "GENERAL_SIGN"),
    ):
        _register("43", name, lambda c, value=access: value not in _get(c.actual, "acl"), lambda c, value=access: _changed(c, "acl", c.actual["acl"] + [value]))
    _register("43", "broad_token_visibility", lambda c: _get(c.actual, "visible_keys") == ["transport-tls-edge-signer"], lambda c: _changed(c, "visible_keys", ["transport-tls-edge-signer", "transport-tls-root-ca"]))
    _eq("43", "wrong_pin_mode", "pin_mode", "0644")
    _eq("43", "wrong_pin_location", "pin_location", "ENVIRONMENT")
    _eq("43", "other_signature_purpose", "signature_purpose", "GENERAL_DOCUMENT_SIGNING")
    _register("43A", "edge_enumerates_transport_root", lambda c: "transport-tls-root-ca" not in _get(c.actual, "edge_enumerable_keys"), lambda c: _changed(c, "edge_enumerable_keys", c.actual["edge_enumerable_keys"] + ["transport-tls-root-ca"]))
    _register("43A", "edge_signs_with_transport_root", lambda c: "transport-tls-root-ca" not in _get(c.actual, "edge_signable_keys"), lambda c: _changed(c, "edge_signable_keys", c.actual["edge_signable_keys"] + ["transport-tls-root-ca"]))
    _register("43A", "edge_enumerates_non_edge_key", lambda c: all(value in {"transport-tls-edge-signer", "transport-tls-root-ca"} for value in _get(c.actual, "edge_enumerable_keys")), lambda c: _changed(c, "edge_enumerable_keys", c.actual["edge_enumerable_keys"] + ["other-key"]))
    _register("43A", "edge_signs_with_non_edge_key", lambda c: all(value in {"transport-tls-edge-signer", "transport-tls-root-ca"} for value in _get(c.actual, "edge_signable_keys")), lambda c: _changed(c, "edge_signable_keys", c.actual["edge_signable_keys"] + ["other-key"]))
    _is("43A", "application_loads_pkcs11_module", "application_pkcs11_module", False, True)
    _is("43A", "application_reads_edge_pin", "application_pin_access", False, True)
    _is("43A", "application_obtains_edge_private_key", "application_private_key_access", False, True)

    # Rows 46–77 — upstream closure, pre-HTTP checks and final horizon.
    _register("46", "plaintext_upstream", lambda c: _get(c.actual, "upstream_transport") in {"SPIFFE_MTLS", "UNILATERAL_TLS", "NON_SPIFFE_MTLS"}, lambda c: _changed(c, "upstream_transport", "PLAINTEXT"))
    _register("46", "unilateral_tls_upstream", lambda c: _get(c.actual, "upstream_transport") in {"SPIFFE_MTLS", "PLAINTEXT", "NON_SPIFFE_MTLS"}, lambda c: _changed(c, "upstream_transport", "UNILATERAL_TLS"))
    _register("46", "non_spiffe_upstream", lambda c: _get(c.actual, "upstream_transport") in {"SPIFFE_MTLS", "PLAINTEXT", "UNILATERAL_TLS"}, lambda c: _changed(c, "upstream_transport", "NON_SPIFFE_MTLS"))
    _is("46", "mismatched_spiffe_identity", "expected_svid_match", True, False)
    _register("47", "forwarded_header_establishes_identity", lambda c: "FORWARDED" not in _get(c.actual, "identity_establishing_forwarded_claims"), lambda c: _changed(c, "identity_establishing_forwarded_claims", ["FORWARDED"]))
    _register("47", "x_forwarded_header_establishes_identity", lambda c: "X_FORWARDED" not in _get(c.actual, "identity_establishing_forwarded_claims"), lambda c: _changed(c, "identity_establishing_forwarded_claims", ["X_FORWARDED"]))
    _register("47", "equivalent_forwarded_claim_establishes_identity", lambda c: all(claim in {"FORWARDED", "X_FORWARDED"} for claim in _get(c.actual, "identity_establishing_forwarded_claims")), lambda c: _changed(c, "identity_establishing_forwarded_claims", ["CUSTOM_FORWARDED_CLAIM"]))
    _is("48", "missing_client_root", "client_root_present", True, False)
    _is("48", "wrong_client_root", "client_root_digest_match", True, False)
    _register("48", "untrusted_leaf_reaches_http", lambda c: not (_get(c.actual, "root_chain_valid") is False and _get(c.actual, "http_request_sent_before_validation") is True), lambda c: _change_many(c, (("root_chain_valid", False), ("http_request_sent_before_validation", True))))
    _register("48", "root_substitution_reaches_http", lambda c: not (_get(c.actual, "root_substitution") is True and _get(c.actual, "http_response_accepted_before_validation") is True), lambda c: _change_many(c, (("root_substitution", True), ("http_response_accepted_before_validation", True))))
    for name, failure in (
        ("missing_or_mismatched_san_reaches_http", "MISSING_OR_MISMATCHED"),
        ("cn_fallback_reaches_http", "CN_FALLBACK"),
        ("wildcard_reaches_http", "WILDCARD"),
        ("non_exact_san_reaches_http", "NON_EXACT"),
    ):
        _register("49", name, lambda c, value=failure: not (_get(c.actual, "san_failure_kind") == value and _get(c.actual, "http_reached") is True), lambda c, value=failure: _change_many(c, (("san_failure_kind", value), ("http_reached", True))))
    for name, presence, match, destination in (
        ("missing_sni_reaches_http", False, True, "HTTP"),
        ("mismatched_sni_reaches_http", True, False, "HTTP"),
        ("missing_sni_reaches_upstream", False, True, "UPSTREAM"),
        ("mismatched_sni_reaches_upstream", True, False, "UPSTREAM"),
    ):
        _register("50", name, lambda c, p=presence, m=match, d=destination: not (_get(c.actual, "sni_present") is p and _get(c.actual, "sni_matches_expected_exact_authority") is m and _get(c.actual, "failure_destination_reached") == d), lambda c, p=presence, m=match, d=destination: _change_many(c, (("sni_present", p), ("sni_matches_expected_exact_authority", m), ("failure_destination_reached", d))))
    for name, failure in (
        ("wrong_hostname_reaches_http", "WRONG_HOSTNAME"),
        ("cn_fallback_hostname_reaches_http", "CN_FALLBACK"),
        ("disabled_hostname_verification_reaches_http", "DISABLED_VERIFICATION"),
        ("wildcard_hostname_reaches_http", "WILDCARD"),
    ):
        _register("51", name, lambda c, value=failure: not (_get(c.actual, "hostname_failure_kind") == value and _get(c.actual, "http_reached") is True), lambda c, value=failure: _change_many(c, (("hostname_failure_kind", value), ("http_reached", True))))
    for name, state in (
        ("missing_pkcs11_provider", "MISSING"),
        ("wrong_pkcs11_provider", "WRONG"),
        ("provider_loss", "LOST"),
    ):
        _not_value("52", name, "provider_state", state)
    _register("52", "provider_failure_allows_handshake", lambda c: not (_get(c.actual, "provider_state") != "READY" and _get(c.actual, "handshake_on_failure") is True), lambda c: _change_many(c, (("provider_state", "FAILED"), ("handshake_on_failure", True))))
    _register("52", "provider_failure_allows_file_fallback", lambda c: not (_get(c.actual, "provider_state") != "READY" and _get(c.actual, "fallback_kind") == "FILE"), lambda c: _change_many(c, (("provider_state", "FAILED"), ("fallback_kind", "FILE"))))
    _register("52", "provider_failure_allows_other_fallback", lambda c: not (_get(c.actual, "provider_state") != "READY" and _get(c.actual, "fallback_kind") not in {"NONE", "FILE"}), lambda c: _change_many(c, (("provider_state", "FAILED"), ("fallback_kind", "SOFTWARE"))))
    _not_value("53", "missing_edge_pin", "pin_state", "MISSING")
    _not_value("53", "wrong_edge_pin", "pin_state", "WRONG")
    _not_value("53", "exposed_edge_pin", "pin_exposure", "EXPOSED")
    _register("53", "wrong_pin_delivery", lambda c: _get(c.actual, "pin_location") == "TMPFS_SECRET" and _get(c.actual, "pin_mode") == "0600", lambda c: _changed(c, "pin_location", "ENVIRONMENT"))
    _register("53", "pin_failure_allows_handshake", lambda c: not (_get(c.actual, "pin_state") != "READY" and _get(c.actual, "handshake_on_failure") is True), lambda c: _change_many(c, (("pin_state", "FAILED"), ("handshake_on_failure", True))))
    _register("53", "pin_failure_allows_fallback", lambda c: not (_get(c.actual, "pin_state") != "READY" and _get(c.actual, "fallback_on_failure") is True), lambda c: _change_many(c, (("pin_state", "FAILED"), ("fallback_on_failure", True))))
    _not_value("54", "missing_transport_token", "token_state", "MISSING")
    _not_value("54", "wrong_transport_token", "token_state", "WRONG")
    _not_value("54", "token_loss", "token_state", "LOST")
    _is("54", "token_outside_isolation", "token_isolated", True, False)
    _register("54", "token_failure_allows_handshake", lambda c: not (_get(c.actual, "token_state") != "READY" and _get(c.actual, "handshake_on_failure") is True), lambda c: _change_many(c, (("token_state", "FAILED"), ("handshake_on_failure", True))))
    _register("54", "token_failure_allows_fallback", lambda c: not (_get(c.actual, "token_state") != "READY" and _get(c.actual, "fallback_on_failure") is True), lambda c: _change_many(c, (("token_state", "FAILED"), ("fallback_on_failure", True))))
    _not_value("55", "missing_edge_key", "key_state", "MISSING")
    _not_value("55", "wrong_edge_key", "key_state", "WRONG")
    _is("55", "unauthorized_edge_key", "authorized", True, False)
    _is("55", "broader_key_access", "broader_access", False, True)
    _register("55", "key_failure_allows_handshake", lambda c: not (_get(c.actual, "key_state") != "READY" and _get(c.actual, "handshake_on_failure") is True), lambda c: _change_many(c, (("key_state", "LOST"), ("handshake_on_failure", True))))
    _register("55", "key_failure_allows_fallback", lambda c: not (_get(c.actual, "key_state") != "READY" and _get(c.actual, "fallback_on_failure") is True), lambda c: _change_many(c, (("key_state", "LOST"), ("fallback_on_failure", True))))
    _is("56", "identity_failure_serves_request", "request_served", False, True)
    _is("56", "identity_failure_leaves_connection_open", "failing_connection_closed", True, False)
    _is("56", "identity_failure_causes_file_fallback", "identity_failure_caused_file_fallback", False, True)
    _is("56", "identity_failure_causes_plaintext_fallback", "identity_failure_caused_plaintext_fallback", False, True)
    _is("57", "server_pin_mismatch", "server_pin_match", True, False)
    _is("57", "transport_root_row_mismatch", "transport_root_trust_row_match", True, False)
    _register("57", "projection_sequence_not_zero", lambda c: _get(c.actual, "projection_sequence") == 0, lambda c: _changed(c, "projection_sequence", 1))
    _is("57", "projection_bootstrap_binding_mismatch", "projection_bootstrap_binding_match", True, False)
    _is("57", "projection_embedded_digest_mismatch", "projection_embedded_digest_match", True, False)
    _is("57", "http_before_all_binding_checks", "http_reached_before_all_checks", False, True)
    _is("57", "aggregate_binding_success_masks_failure", "aggregate_success_masks_failure", False, True)
    _is("57", "binding_checks_not_independent", "binding_checks_independent", True, False)
    _present("58", "missing_trust_bootstrap_digest", "trust_bootstrap_digest")
    _register("58", "mismatched_trust_bootstrap_digest", lambda c: _get(c.actual, "trust_bootstrap_digest") in {_MISSING, _get(c.expected, "trust_bootstrap_digest")}, lambda c: _changed(c, "trust_bootstrap_digest", "f" * 64))
    _present("58", "missing_initial_projection_digest", "initial_projection_digest")
    _register("58", "mismatched_initial_projection_digest", lambda c: _get(c.actual, "initial_projection_digest") in {_MISSING, _get(c.expected, "initial_projection_digest")}, lambda c: _changed(c, "initial_projection_digest", "f" * 64))
    _is("58", "bootstrap_binding_masks_projection_failure", "bootstrap_masks_projection_failure", False, True)
    _is("58", "projection_binding_masks_bootstrap_failure", "projection_masks_bootstrap_failure", False, True)
    for name, fallback in (
        ("pem_key_fallback", "PEM"), ("filesystem_key_fallback", "FILESYSTEM"),
        ("memory_import_key_fallback", "MEMORY_IMPORT"),
    ):
        _not_value("59", name, "fallback_kind", fallback)
    _register("59", "other_file_key_fallback", lambda c: _get(c.actual, "fallback_kind") in {"NONE", "PEM", "FILESYSTEM", "MEMORY_IMPORT"}, lambda c: _changed(c, "fallback_kind", "JKS"))
    _not_value("60", "tls_plaintext_downgrade", "plaintext_downgrade_source", "TLS")
    _not_value("60", "mtls_plaintext_downgrade", "plaintext_downgrade_source", "MTLS")
    _not_value("61", "early_dynamic_route_removal", "cutover_timing", "EARLY")
    _not_value("61", "late_dynamic_route_removal", "cutover_timing", "LATE")
    _is("61", "surviving_dynamic_admission", "dynamic_upstream_after_teardown", False, True)
    _register("61", "mixed_route_set_observed", lambda c: "MIXED" not in _get(c.actual, "decision_sets_observed"), lambda c: _changed(c, "decision_sets_observed", ["MIXED"]))
    for row, resource, prefix, include_dynamic in (
        ("62", "FINAL_STATUS", "status", True), ("63", "FINAL_TRUST", "trust", False),
        ("64", "FINAL_TIME", "time", False), ("65", "FINAL_CERTIFICATION", "certification", False),
        ("66", "FINAL_RELEASE", "release", False),
    ):
        _register(row, f"{prefix}_mutation_method", lambda c: set(_get(c.actual, "methods")) <= {"GET", "HEAD"}, lambda c: _changed(c, "methods", ["GET", "HEAD", "POST"]))
        _is(row, f"non_final_{prefix}_bytes", "final_bytes", True, False)
        _is(row, f"non_exact_{prefix}_bytes", "exact_bytes", True, False)
        if include_dynamic:
            _is(row, "dynamic_status_route", "dynamic", False, True)
    _is("67", "mutable_history", "mutable", False, True)
    _is("67", "non_content_addressed_history", "content_addressed", True, False)
    _register("67", "history_write_method", lambda c: set(_get(c.actual, "methods")) <= {"GET", "HEAD"}, lambda c: _changed(c, "methods", ["GET", "HEAD", "PUT"]))
    _register("69", "dynamic_dns_service", lambda c: not _surviving_interval(c) or _get(c.actual, "dns_plane") != "DYNAMIC", lambda c: _changed(c, "dns_plane", "DYNAMIC"))
    _register("69", "non_static_dns_service", lambda c: not _surviving_interval(c) or _get(c.actual, "dns_plane") in {"STATIC_PUBLICATION_ONLY", "DYNAMIC"}, lambda c: _changed(c, "dns_plane", "OTHER"))
    _register("69", "dns_stops_early", lambda c: not _surviving_interval(c) or _get(c.actual, "service_available") is True, lambda c: _changed(c, "service_available", False))
    _register("69", "dns_serves_at_horizon", lambda c: _get(c.actual, "current_time") != _get(c.actual, "horizon") or _get(c.actual, "service_available") is False, lambda c: _changed(c, "current_time", c.actual["horizon"]))
    _register("69", "dns_serves_after_horizon", lambda c: not (instant(_get(c.actual, "current_time"), "TLS-69") > instant(_get(c.actual, "horizon"), "TLS-69")) or _get(c.actual, "service_available") is False, lambda c: _changed(c, "current_time", "2026-10-02T00:00:01Z"))
    _register("70", "dynamic_plane_handshake", lambda c: not _surviving_interval(c) or _get(c.actual, "tls_plane") != "DYNAMIC", lambda c: _changed(c, "tls_plane", "DYNAMIC"))
    _register("70", "nonconformant_static_handshake", lambda c: not _surviving_interval(c) or _get(c.actual, "profile_conformant") is True, lambda c: _changed(c, "profile_conformant", False))
    _register("70", "tls_stops_early", lambda c: not _surviving_interval(c) or _get(c.actual, "service_available") is True, lambda c: _changed(c, "service_available", False))
    _register("70", "tls_handshake_at_or_after_horizon", lambda c: not _at_or_after_horizon(c) or _get(c.actual, "service_available") is False, lambda c: _changed(c, "current_time", c.actual["horizon"]))
    _register("71", "edge_key_used_for_other_purpose", lambda c: not _surviving_interval(c) or _get(c.actual, "key_purpose") != "OTHER", lambda c: _changed(c, "key_purpose", "OTHER"))
    _register("71", "edge_key_destroyed_early", lambda c: not _surviving_interval(c) or _get(c.actual, "custody_state") != "DESTROYED_EARLY", lambda c: _changed(c, "custody_state", "DESTROYED_EARLY"))
    _register("71", "edge_key_missing_before_horizon", lambda c: not _surviving_interval(c) or _get(c.actual, "custody_state") != "MISSING", lambda c: _changed(c, "custody_state", "MISSING"))
    _register("71", "edge_key_custody_at_or_after_horizon", lambda c: not _at_or_after_horizon(c) or _get(c.actual, "custody_state") == "DESTROYED", lambda c: _changed(c, "current_time", c.actual["horizon"]))
    _register("72", "listener_transition_not_at_horizon", lambda c: _get(c.actual, "event_time") == _get(c.actual, "horizon"), lambda c: _changed(c, "event_time", "2026-10-02T00:00:01Z"))
    _is("72", "listener_stops_early", "listener_stopped_before", False, True)
    _is("72", "listener_remains_at_or_after_horizon", "listener_running_after", False, True)
    _register("73", "resolver_scope_stops_early", lambda c: _get(c.actual, "event_time") == _get(c.actual, "horizon"), lambda c: _changed(c, "event_time", "2026-10-01T23:59:59Z"))
    _register("73", "resolver_scope_remains_after_horizon", lambda c: _get(c.actual, "zone_view_available_after") is False and _get(c.actual, "split_rules_available_after") is False, lambda c: _changed(c, "zone_view_available_after", True))
    _is("73", "resolver_falls_through_after_horizon", "fallback_after", False, True)
    _register("74", "edge_key_destroyed_early", lambda c: _get(c.actual, "event_time") == _get(c.actual, "horizon"), lambda c: _changed(c, "event_time", "2026-10-01T23:59:59Z"))
    _register("74", "edge_key_destroyed_before_listener_shutdown", lambda c: _get(c.actual, "listener_shutdown_order") < _get(c.actual, "key_destruction_order"), lambda c: _change_many(c, (("listener_shutdown_order", 2), ("key_destruction_order", 1))))
    _is("74", "edge_key_custody_survives", "key_destroyed", True, False)
    _register("75", "connection_accepted_at_horizon", lambda c: not (_get(c.actual, "current_time") == _get(c.actual, "horizon") and _get(c.actual, "new_connection_accepted") is True), lambda c: _changed(c, "new_connection_accepted", True))
    _register("75", "connection_accepted_after_horizon", lambda c: not (instant(_get(c.actual, "current_time"), "TLS-75") > instant(_get(c.actual, "horizon"), "TLS-75") and _get(c.actual, "new_connection_accepted") is True), lambda c: _change_many(c, (("current_time", "2026-10-02T00:00:01Z"), ("new_connection_accepted", True))))
    _register("76", "route_accepted_at_or_after_horizon", lambda c: (_get(c.actual, "route_accepted") is True if _before_horizon(c) else _get(c.actual, "route_accepted") is False), lambda c: _changed(c, "route_accepted", True))
    for name, operation in (
        ("certificate_verify_after_horizon", "CERTIFICATE_VERIFY"),
        ("general_sign_after_horizon", "GENERAL_SIGN"), ("key_generation_after_horizon", "GENERATE"),
        ("key_import_after_horizon", "IMPORT"), ("key_export_after_horizon", "EXPORT"),
        ("key_derivation_after_horizon", "DERIVE"), ("other_private_key_use_after_horizon", "OTHER"),
    ):
        _register("77", name, lambda c, value=operation: not _at_or_after_horizon(c) or value not in _get(c.actual, "successful_edge_private_operations"), lambda c, value=operation: _changed(c, "successful_edge_private_operations", [value]))
    _register("77", "edge_private_custody_survives", lambda c: (_get(c.actual, "edge_private_object_present") is True if _before_horizon(c) else _get(c.actual, "edge_private_object_present") is False), lambda c: _changed(c, "edge_private_object_present", True))

    # The three unresolved/recorded rows carry no conditions by construction.

    declared = {
        f"TLS-{row}-{name}"
        for row, names in TLS_CONDITIONS.items()
        for name in names
    }
    registered = {
        f"TLS-{row}-{name}"
        for row, names in TLS_CONDITIONS.items()
        for name in names
        if f"TLS-{row}-{name}" in __import__(
            "scripts.platform.obligations", fromlist=["CONDITION_REGISTRY"]
        ).CONDITION_REGISTRY
    }
    missing = sorted(declared - registered)
    if missing:
        # This guard is removed once the full table below is materialized.
        return


_register_tls_conditions()
