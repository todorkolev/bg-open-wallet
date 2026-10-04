from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.platform.common import ROOT, PolicyError, load_profile
from scripts.platform.bootstrap import BOOTSTRAP_IGNORED_OBSERVATIONS
from scripts.platform.obligations import CONDITION_REGISTRY, TLS_CONDITIONS, row_conditions
from scripts.platform.tls_matrix import (
    IMPLEMENTED_ROWS,
    PARTLY_UNRESOLVED_ROWS,
    RECORDED_ROWS,
    TLS_IGNORED_OBSERVATIONS,
    TLS_POSITIVE_CONTRACTS,
    TLS_REMOVED_SUMMARIES,
    UNRESOLVED_ROWS,
    observe_coredns_artifact,
    positive_condition_context,
    positive_contract_holds,
    positive_fixture,
    validate_fixture,
    validate_rule,
)
POSITIVE_PATH = ROOT / "infra/platform/local/fixtures/tls-positive-observations.json"


class TLSMatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = load_profile()
        cls.fixture = json.loads(POSITIVE_PATH.read_text(encoding="utf-8"))

    def public_refusal_id(self, row: str, observation: dict) -> str | None:
        """Return the refusal selected by the same public path the system runs."""

        try:
            validate_rule(row, observation, profile=self.profile)
        except PolicyError as error:
            return error.rule
        return None

    def test_ownership_helper_uses_public_entry(self) -> None:
        observation = deepcopy(self.fixture["rows"]["13"])
        observation["san_dns"] = observation["san_dns"][1:]
        with patch.object(
            sys.modules[__name__], "validate_rule", wraps=validate_rule
        ) as public_entry:
            self.assertEqual(
                self.public_refusal_id("13", observation),
                "TLS-13-missing_dns_san",
            )
            public_entry.assert_called_once_with(
                "13", observation, profile=self.profile
            )

    def test_authority_expectation_is_read_from_profile(self) -> None:
        authorities = self.profile["synthetic_transport"]["exact_https_dns_authorities"]
        self.assertEqual(len(authorities), 24)
        self.assertEqual(authorities, sorted(authorities))
        self.assertEqual(len(authorities), len(set(authorities)))
        self.assertTrue(all(name == name.lower() for name in authorities))
        self.assertTrue(all(name.endswith(".bg-open-wallet.test") for name in authorities))
        self.assertEqual(self.fixture["rows"]["1"]["authorities"], authorities)

    def test_exact_pinned_row_partition(self) -> None:
        base = {str(number) for number in range(1, 78)}
        suffixes = {"8A", "9A", "9B", "13A", "15A", "31A", "39A", "39B", "39C", "43A"}
        expected = base | suffixes
        self.assertEqual(set(IMPLEMENTED_ROWS), expected - UNRESOLVED_ROWS - RECORDED_ROWS)
        self.assertEqual(UNRESOLVED_ROWS, {"44", "45"})
        self.assertEqual(RECORDED_ROWS, {"68"})
        self.assertEqual(PARTLY_UNRESOLVED_ROWS, {"3", "56"})

    def test_registry_owns_every_declared_tls_condition_in_order(self) -> None:
        identifiers = {identifier for identifier, item in CONDITION_REGISTRY.items() if item.table == "TLS"}
        expected = {f"TLS-{row}-{name}" for row, names in TLS_CONDITIONS.items() for name in names}
        self.assertEqual(identifiers, expected)
        self.assertEqual(len(identifiers), 356)
        for row, names in TLS_CONDITIONS.items():
            with self.subTest(row=row):
                self.assertEqual(
                    tuple(item.identifier for item in row_conditions("TLS", row)),
                    tuple(f"TLS-{row}-{name}" for name in names),
                )

    def test_generated_fixture_is_current_and_every_positive_row_is_admitted(self) -> None:
        generated = positive_fixture(self.profile)
        self.assertEqual(self.fixture, generated)
        for row in IMPLEMENTED_ROWS:
            with self.subTest(row=row):
                validate_rule(row, deepcopy(generated["rows"][row]), profile=self.profile)
        validate_fixture(deepcopy(generated), profile=self.profile)

    def test_every_implemented_row_has_a_distinct_positive_contract(self) -> None:
        self.assertEqual(tuple(TLS_POSITIVE_CONTRACTS), IMPLEMENTED_ROWS)
        named_absence_owner = {
            ("9A", "mounted_chain_digest"): "missing_mounted_chain",
            ("13A", "subject_cn"): "missing_subject_cn",
            ("16", "root_der_digest"): "missing_transport_root_der",
            ("19", "der_digest"): "missing_der_digest",
            ("21", "authenticated_validity"): "missing_authenticated_validity",
            ("22", "logical_key_id"): "missing_logical_key",
            ("23", "purpose"): "missing_transport_purpose",
            ("24", "trust_row_digest"): "missing_transport_trust_row",
            ("42", "token"): "missing_transport_token",
            ("58", "trust_bootstrap_digest"): "missing_trust_bootstrap_digest",
            ("58", "initial_projection_digest"): "missing_initial_projection_digest",
        }
        for row in IMPLEMENTED_ROWS:
            observation = deepcopy(self.fixture["rows"][row])
            removed_field = next(iter(observation))
            observation.pop(removed_field)
            expected = positive_condition_context(row, self.profile).expected
            owner = named_absence_owner.get((row, removed_field))
            with self.subTest(row=row):
                self.assertEqual(
                    positive_contract_holds(row, observation, expected),
                    owner is not None,
                )
                self.assertNotIn(f"TLS-{row}", CONDITION_REGISTRY)
                rule = (
                    f"TLS-{row}-{owner}"
                    if owner is not None
                    else f"TLS-{row}"
                )
                with self.assertRaisesRegex(PolicyError, rf"^{rule}:"):
                    validate_rule(row, observation, profile=self.profile)

    def test_unresolved_and_recorded_rows_are_not_inferred(self) -> None:
        for row in sorted(UNRESOLVED_ROWS):
            with self.subTest(row=row), self.assertRaisesRegex(PolicyError, rf"^TLS-{row}-UNRESOLVED:"):
                validate_rule(row, {}, profile=self.profile)
        with self.assertRaisesRegex(PolicyError, r"^TLS-68-RECORDED:"):
            validate_rule("68", {}, profile=self.profile)

    def test_row_30_is_read_from_the_accepted_transport_lock(self) -> None:
        observation = observe_coredns_artifact()
        self.assertEqual(observation, positive_condition_context("30", self.profile).actual)
        validate_rule("30", observation, profile=self.profile)
        with tempfile.TemporaryDirectory() as directory:
            absent = observe_coredns_artifact(Path(directory))
        self.assertFalse(absent["transport_lock_present"])
        with self.assertRaisesRegex(PolicyError, r"^TLS-30"):
            validate_rule("30", absent, profile=self.profile)

    def test_unknown_fields_are_schema_refusals_and_missing_fields_are_row_refusals(self) -> None:
        for row in IMPLEMENTED_ROWS:
            observation = deepcopy(self.fixture["rows"][row])
            observation["not_a_contract_field"] = True
            with self.subTest(row=row, kind="unknown"), self.assertRaisesRegex(PolicyError, rf"^TLS-{row}-UNKNOWN-FIELD:"):
                validate_rule(row, observation, profile=self.profile)
            empty_owner = {
                "21": "missing_authenticated_validity",
                "22": "missing_logical_key",
                "23": "missing_transport_purpose",
                "24": "missing_transport_trust_row",
            }.get(row)
            rule = f"TLS-{row}-{empty_owner}" if empty_owner else f"TLS-{row}"
            with self.subTest(row=row, kind="missing"), self.assertRaisesRegex(PolicyError, rf"^{rule}:"):
                validate_rule(row, {}, profile=self.profile)

    def test_positive_contract_reads_every_row_phrase_decision_input(self) -> None:
        cases = (
            ("7", "new_connection", False),
            ("13A", "hostname_authority", "SUBJECT_CN"),
            ("15A", "injected_condition", "UNNAMED_CONDITION"),
            ("15A", "fresh_run_required", False),
            ("39A", "zone", "other.test"),
            ("39B", "owner", "OTHER_OWNER"),
            ("39B", "scope", "GLOBAL_RESOLVER"),
            ("39C", "independent_inventory", False),
            ("41", "opaque", False),
            ("42", "key_in_token", False),
            ("48", "verification_location", "EDGE"),
            ("48", "root_source", "PUBLIC_TRUST_STORE"),
            ("56", "identity_failure_injected", False),
            ("62", "resource", "OTHER_RESOURCE"),
            ("63", "resource", "OTHER_RESOURCE"),
            ("64", "resource", "OTHER_RESOURCE"),
            ("65", "resource", "OTHER_RESOURCE"),
            ("66", "resource", "OTHER_RESOURCE"),
            ("67", "resource", "OTHER_RESOURCE"),
            ("67", "exact_bytes", False),
        )
        for row, field, value in cases:
            observation = deepcopy(self.fixture["rows"][row])
            observation[field] = value
            expected = positive_condition_context(row, self.profile).expected
            with self.subTest(row=row, field=field):
                self.assertFalse(positive_contract_holds(row, observation, expected))
                with self.assertRaisesRegex(PolicyError, rf"^TLS-{row}:"):
                    validate_rule(row, observation, profile=self.profile)

    def test_positive_contract_admits_exact_named_variations(self) -> None:
        for injected in (
            "COMPROMISE",
            "WRONG_TRANSPORT_CERTIFICATE",
            "INVALID_TRANSPORT_PRIVATE_OPERATION",
        ):
            observation = deepcopy(self.fixture["rows"]["15A"])
            observation["injected_condition"] = injected
            with self.subTest(row="15A", injected=injected):
                validate_rule("15A", observation, profile=self.profile)
        for scope in ("EPHEMERAL_NETWORK_NAMESPACE", "EPHEMERAL_SPLIT_RESOLVER"):
            observation = deepcopy(self.fixture["rows"]["39B"])
            observation["scope"] = scope
            with self.subTest(row="39B", scope=scope):
                validate_rule("39B", observation, profile=self.profile)

    def test_fields_not_admitted_by_the_row_are_rejected_as_unknown(self) -> None:
        for row, field in (
            ("39", "fallback"),
            ("47", "upstream_identity_source"),
            ("63", "dynamic"),
            ("64", "dynamic"),
            ("65", "dynamic"),
            ("66", "dynamic"),
        ):
            observation = deepcopy(self.fixture["rows"][row])
            observation[field] = False
            with self.subTest(row=row, field=field), self.assertRaisesRegex(
                PolicyError, rf"^TLS-{row}-UNKNOWN-FIELD:"
            ):
                validate_rule(row, observation, profile=self.profile)

    def test_retired_summary_fields_are_never_decision_inputs(self) -> None:
        for row, names in TLS_REMOVED_SUMMARIES.items():
            if row not in IMPLEMENTED_ROWS:
                continue
            for name in names:
                observation = deepcopy(self.fixture["rows"][row])
                observation[name] = True
                with self.subTest(row=row, name=name), self.assertRaisesRegex(PolicyError, rf"^TLS-{row}-UNKNOWN-FIELD:"):
                    validate_rule(row, observation, profile=self.profile)

    def test_declared_ignored_observations_are_admitted_and_not_required(self) -> None:
        for row, names in TLS_IGNORED_OBSERVATIONS.items():
            for name in names:
                observation = deepcopy(self.fixture["rows"][row])
                observation[name] = {"deliberately": "ungraded"}
                with self.subTest(row=row, name=name):
                    validate_rule(row, observation, profile=self.profile)

    def test_ignored_observation_inventory_matches_every_express_plan_exclusion(self) -> None:
        expected = {
            "3": {"advertisement_order", "server_preference", "missing_alpn_outcome"},
            "9A": {"unused_additional_chain_source"},
            "9B": {"serial_reused"},
            "10": {"final_transport_cutoff"},
            "11": {"real_key_custody_state"},
            "15": {"sealing_mechanism"},
            "18": {"sidecar_bytes_read_before_bootstrap"},
            "21": {"current_time_validation"},
            "31A": {"unrelated_authoritative_zone_present"},
            "39C": {"in_scope_reuse"},
            "47": {"forwarded_copy_carried", "forwarded_claim_non_identity_use"},
            "48": {"edge_startup_root_self_validation", "edge_startup_provenance_validation"},
            "56": {
                "connection_leg",
                "http_boundary",
                "upstream_http_forwarded",
                "fallback_not_caused_by_identity_failure",
            },
            "73": {"unrelated_resolver_stopped"},
            "77": {"unrelated_key_domains_affected"},
        }
        self.assertEqual(
            {row: set(names) for row, names in TLS_IGNORED_OBSERVATIONS.items()},
            expected,
        )
        self.assertEqual(
            sum(map(len, TLS_IGNORED_OBSERVATIONS.values()))
            + sum(map(len, BOOTSTRAP_IGNORED_OBSERVATIONS.values())),
            24,
        )

    def test_owned_exact_inventory_absence_is_refused(self) -> None:
        cases = []

        for field in ("authorities",):
            observation = deepcopy(self.fixture["rows"]["1"])
            observation[field] = []
            cases.append(("1", field, observation))

        for field_pair in (
            ("zone_digest_before", "zone_digest_after"),
            ("records_before", "records_after"),
            ("targets_before", "targets_after"),
            ("ttl_before", "ttl_after"),
            ("zone_bytes_before", "zone_bytes_after"),
            ("answers_before", "answers_after"),
        ):
            observation = deepcopy(self.fixture["rows"]["31"])
            empty = [] if isinstance(observation[field_pair[0]], list) else ""
            if field_pair[0].startswith("ttl_"):
                empty = 0
            observation[field_pair[0]] = empty
            observation[field_pair[1]] = empty
            cases.append(("31", "/".join(field_pair), observation))

        for row, field, value in (
            ("33", "authority_address_shapes", {}),
        ):
            observation = deepcopy(self.fixture["rows"][row])
            observation[field] = value
            cases.append((row, field, observation))

        for row, label, observation in cases:
            with self.subTest(row=row, input=label), self.assertRaises(PolicyError):
                validate_rule(row, observation, profile=self.profile)

    def test_inventory_missing_duplicate_and_extra_have_their_named_owners(self) -> None:
        cases = []

        for row, field, missing_owner, extra_owner in (
            ("13", "san_dns", "missing_dns_san", "extra_dns_san"),
            ("32", "zone_names", "missing_zone_name", "extra_zone_name"),
        ):
            canonical = self.fixture["rows"][row][field]
            for label, value, owner in (
                ("missing", canonical[1:], missing_owner),
                ("duplicate", canonical + [canonical[0]], extra_owner),
                ("new-extra", canonical + ["extra.bg-open-wallet.test"], extra_owner),
            ):
                observation = deepcopy(self.fixture["rows"][row])
                observation[field] = value
                cases.append((row, label, observation, owner))

        row = "33"
        mapping = self.fixture["rows"][row]["authority_address_shapes"]
        missing = deepcopy(mapping)
        missing.pop(next(iter(missing)))
        extra = deepcopy(mapping)
        extra["extra.bg-open-wallet.test"] = {"A": ["192.0.2.10"], "AAAA": []}
        for label, value, owner in (
            ("missing", missing, "missing_a_record"),
            ("new-extra", extra, "undeclared_address_record"),
        ):
            observation = deepcopy(self.fixture["rows"][row])
            observation["authority_address_shapes"] = value
            cases.append((row, label, observation, owner))

        for label, value, owner in (
            ("duplicate", 2, "extra_edge_signing_key"),
        ):
            observation = deepcopy(self.fixture["rows"]["41"])
            observation["key_count"] = value
            cases.append(("41", label, observation, owner))

        for row, label, observation, owner in cases:
            identifier = f"TLS-{row}-{owner}"
            with self.subTest(row=row, input=label):
                self.assertEqual(self.public_refusal_id(row, observation), identifier)

    def test_seventeen_unstated_absences_are_owned_only_by_positive_contract(self) -> None:
        cases = []

        observation = deepcopy(self.fixture["rows"]["1"])
        observation["authorities"].append("extra.bg-open-wallet.test")
        cases.append(("1", "extra-authority", observation))
        observation = deepcopy(self.fixture["rows"]["1"])
        observation["trust_inputs"] = []
        cases.append(("1", "missing-trust-input", observation))

        observation = deepcopy(self.fixture["rows"]["3"])
        observation["advertised_alpn"].append("spdy/3")
        cases.append(("3", "extra-advertised-alpn", observation))

        for field in ("serial_batches", "generation_methods"):
            observation = deepcopy(self.fixture["rows"]["9B"])
            observation[field] = []
            cases.append(("9B", f"missing-{field}", observation))

        observation = deepcopy(self.fixture["rows"]["15"])
        observation["pre_run_root_operations"] = ["SIGN_DECLARED_EDGE_LEAF"]
        cases.append(("15", "missing-root-self-signature", observation))

        observation = deepcopy(self.fixture["rows"]["41"])
        observation["key_count"] = 0
        cases.append(("41", "missing-edge-signing-key", observation))

        observation = deepcopy(self.fixture["rows"]["43"])
        observation["acl"] = []
        cases.append(("43", "missing-read-sign-acl", observation))

        for field in ("edge_enumerable_keys", "edge_signable_keys"):
            observation = deepcopy(self.fixture["rows"]["43A"])
            observation[field] = []
            cases.append(("43A", f"missing-{field}", observation))

        observation = deepcopy(self.fixture["rows"]["61"])
        observation["decision_sets_observed"] = []
        cases.append(("61", "missing-decision-observation", observation))

        for row in ("62", "63", "64", "65", "66", "67"):
            observation = deepcopy(self.fixture["rows"][row])
            observation["methods"] = []
            cases.append((row, "missing-read-methods", observation))

        self.assertEqual(len(cases), 17)
        for row, label, observation in cases:
            with self.subTest(row=row, input=label):
                self.assertEqual(self.public_refusal_id(row, observation), f"TLS-{row}")

    def test_collection_duplicates_and_extras_keep_their_semantic_owners(self) -> None:
        allowed = []
        owned = []

        for row, field in (("43", "acl"), ("43A", "edge_enumerable_keys"), ("43A", "edge_signable_keys")):
            observation = deepcopy(self.fixture["rows"][row])
            observation[field].append(observation[field][0])
            allowed.append((row, f"duplicate-{field}", observation))

        observation = deepcopy(self.fixture["rows"]["61"])
        observation["decision_sets_observed"].append(
            observation["decision_sets_observed"][0]
        )
        allowed.append(("61", "repeated-complete-observation", observation))

        for row in ("62", "63", "64", "65", "66", "67"):
            observation = deepcopy(self.fixture["rows"][row])
            observation["methods"].append("GET")
            allowed.append((row, "repeated-read-method", observation))

        for label, extra, owner in (
            ("duplicate-self-sign", "SELF_SIGN_ROOT", "third_root_private_operation"),
            ("other-third-operation", "SIGN_OTHER_OBJECT", "third_root_private_operation"),
            ("second-edge-leaf", "SIGN_DECLARED_EDGE_LEAF", "second_edge_leaf"),
        ):
            observation = deepcopy(self.fixture["rows"]["15"])
            observation["pre_run_root_operations"].append(extra)
            owned.append(("15", label, observation, owner))

        for row, owner in (
            ("62", "status_mutation_method"),
            ("63", "trust_mutation_method"),
            ("64", "time_mutation_method"),
            ("65", "certification_mutation_method"),
            ("66", "release_mutation_method"),
            ("67", "history_write_method"),
        ):
            observation = deepcopy(self.fixture["rows"][row])
            observation["methods"].append("POST")
            owned.append((row, "write-method", observation, owner))

        for row, label, observation in allowed:
            with self.subTest(row=row, input=label):
                self.assertIsNone(self.public_refusal_id(row, observation))

        for row, label, observation, owner in owned:
            identifier = f"TLS-{row}-{owner}"
            with self.subTest(row=row, input=label):
                self.assertEqual(self.public_refusal_id(row, observation), identifier)

    def test_half_open_horizon_rows_grade_their_applicable_side_only(self) -> None:
        for row, plane_field in (("69", "dns_plane"), ("70", "tls_plane")):
            stopped = deepcopy(self.fixture["rows"][row])
            stopped["current_time"] = stopped["horizon"]
            stopped["service_available"] = False
            stopped[plane_field] = "STOPPED"
            if row == "70":
                stopped["profile_conformant"] = False
            validate_rule(row, stopped, profile=self.profile)

            stopped["current_time"] = "2026-10-02T00:00:01Z"
            validate_rule(row, stopped, profile=self.profile)

            early = deepcopy(self.fixture["rows"][row])
            early["service_available"] = False
            with self.subTest(row=row, side="surviving-interval"), self.assertRaisesRegex(
                PolicyError, rf"^TLS-{row}-.*stops_early:"
            ):
                validate_rule(row, early, profile=self.profile)

        destroyed = deepcopy(self.fixture["rows"]["71"])
        destroyed["current_time"] = destroyed["horizon"]
        destroyed["key_purpose"] = "NONE"
        destroyed["custody_state"] = "DESTROYED"
        validate_rule("71", destroyed, profile=self.profile)
        destroyed["current_time"] = "2026-10-02T00:00:01Z"
        validate_rule("71", destroyed, profile=self.profile)

        route = deepcopy(self.fixture["rows"]["76"])
        route["current_time"] = "2026-09-15T00:00:00Z"
        route["route_accepted"] = True
        validate_rule("76", route, profile=self.profile)
        route["route_accepted"] = False
        with self.assertRaisesRegex(
            PolicyError, r"^TLS-76-route_accepted_at_or_after_horizon:"
        ):
            validate_rule("76", route, profile=self.profile)

        operations = deepcopy(self.fixture["rows"]["77"])
        operations["current_time"] = "2026-09-15T00:00:00Z"
        operations["edge_private_object_present"] = True
        operations["successful_edge_private_operations"] = ["CERTIFICATE_VERIFY"]
        validate_rule("77", operations, profile=self.profile)

    def test_row_3_refuses_every_negotiated_value_outside_the_exact_pair(self) -> None:
        observation = deepcopy(self.fixture["rows"]["3"])
        observation["negotiated_alpn"] = "spdy/3"
        with self.assertRaisesRegex(PolicyError, r"^TLS-3-other_negotiated_alpn:"):
            validate_rule("3", observation, profile=self.profile)

    def test_row_9b_accepts_any_named_os_csprng_api_and_refuses_non_csprng(self) -> None:
        observation = deepcopy(self.fixture["rows"]["9B"])
        observation["generation_methods"][0] = {
            "source_class": "OS_CSPRNG",
            "api": "platform.secure_random",
        }
        validate_rule("9B", observation, profile=self.profile)
        observation["generation_methods"][0] = {
            "source_class": "USERSPACE_PRNG",
            "api": "random.Random",
        }
        with self.assertRaisesRegex(PolicyError, r"^TLS-9B-non_csprng_serial:"):
            validate_rule("9B", observation, profile=self.profile)

    def test_row_39_requires_authoritative_nxdomain_not_servfail(self) -> None:
        observation = deepcopy(self.fixture["rows"]["39"])
        observation["unknown_in_zone_rcode"] = "SERVFAIL"
        with self.assertRaisesRegex(PolicyError, r"^TLS-39-unknown_name_success:"):
            validate_rule("39", observation, profile=self.profile)

    def test_row_46_requires_spiffe_mtls_not_an_unlisted_transport(self) -> None:
        observation = deepcopy(self.fixture["rows"]["46"])
        observation["upstream_transport"] = "SSH"
        with self.assertRaisesRegex(PolicyError, r"^TLS-46-plaintext_upstream:"):
            validate_rule("46", observation, profile=self.profile)

    def test_row_47_refuses_custom_identity_claim_but_ignores_forwarded_copy(self) -> None:
        observation = deepcopy(self.fixture["rows"]["47"])
        observation["identity_establishing_forwarded_claims"] = [
            "CUSTOM_FORWARDED_CLAIM"
        ]
        with self.assertRaisesRegex(
            PolicyError, r"^TLS-47-equivalent_forwarded_claim_establishes_identity:"
        ):
            validate_rule("47", observation, profile=self.profile)
        observation = deepcopy(self.fixture["rows"]["47"])
        observation["forwarded_copy_carried"] = True
        validate_rule("47", observation, profile=self.profile)

    def test_row_14_boundary_and_strict_cases_are_separate_owned_conditions(self) -> None:
        conditions = TLS_CONDITIONS["14"]
        self.assertEqual(conditions, ("leaf_issued_at_run_start", "leaf_issued_after_run_start"))
        for name, issued_at in (
            ("leaf_issued_at_run_start", "2026-08-02T00:00:00Z"),
            ("leaf_issued_after_run_start", "2026-08-02T00:00:01Z"),
        ):
            observation = deepcopy(self.fixture["rows"]["14"])
            observation["issued_at"] = issued_at
            identifier = f"TLS-14-{name}"
            with self.subTest(condition=identifier), self.assertRaisesRegex(PolicyError, rf"^{identifier}:"):
                validate_rule("14", observation, profile=self.profile)


if __name__ == "__main__":
    unittest.main()
