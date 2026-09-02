from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import shutil
import sys
import unittest
from unittest.mock import patch

IAM_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(IAM_ROOT))

from fixture_contract.artifacts import (
    SCRATCH_ROOT,
    SOURCES,
    materializer_import_errors,
    mutate_condition,
    parser_value_source_errors,
    published_schema_for,
    remove_materialisation,
    template_image,
    validate_compose_with_cli,
    validate_jwks_with_openssl,
    validate_keycloak_with_consumer,
    validate_tuf_keys_with_openssl,
    write_image,
)
from fixture_contract.catalog import DECLARED_COUNTS, RANGES
from fixture_contract.harness import (
    Case,
    build_boundary_cases,
    build_cases,
    build_deferral_cases,
    build_pin_cases,
    case_passes,
    deferral_case_passes,
    identical_bytes_errors,
    pin_case_passes,
    run_deferred_proof,
    run_exhaustive_proof,
    run_uncounted_enforcement_proof,
)
from fixture_contract.policy import (
    BOUNDARY_ENFORCEMENT_IDS,
    CONDITION_REGISTRY,
    Decision,
    admit_keycloak_admin_roles,
    admit_active_runtime,
    caller_assertion_errors,
    canonical_iam_pin_status,
    deferral_errors,
    deferral_owner_is_open,
    evaluate,
    evaluate_component_definitions,
    registry_observation_errors,
    registry_literal_errors,
    registry_phrase_errors,
)


def tearDownModule() -> None:
    case_root = SCRATCH_ROOT / "iam-attempt-15-cases"
    if case_root.exists():
        shutil.rmtree(case_root)


class ExternalConsumerFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = SCRATCH_ROOT / "iam-attempt-15-control"
        write_image(template_image(), cls.root)

    @classmethod
    def tearDownClass(cls) -> None:
        remove_materialisation(cls.root)

    def test_fixture_emits_no_false_audit_signature_or_private_key(self) -> None:
        self.assertEqual(
            set(template_image().files),
            {
                "keycloak-realm.json",
                "spire-entries.json",
                "witness-jwks.json",
                "witness-root.json",
                "privileged-audit.jsonl",
                "fixture-svid.pem",
                "upstream-ca.pem",
                "witness-cose-key.cbor",
                "rendered-compose.yaml",
            },
        )
        self.assertFalse(any(b"PRIVATE KEY" in payload for payload in template_image().files.values()))

    def test_each_range_accepts_control_plus_named_deferrals(self) -> None:
        for definition in RANGES:
            with self.subTest(range=definition.range_id):
                self.assertTrue(evaluate(definition.range_id, self.root).accepted)

    def test_only_published_schema_paths_are_observed(self) -> None:
        observed = {identifier for identifier, row in CONDITION_REGISTRY.items() if row.status == "OBSERVED"}
        self.assertEqual(len(observed), 20)
        self.assertEqual(
            {SOURCES[identifier].parser for identifier in observed},
            {"keycloak_realm_export", "rfc7517_jwks", "rfc9052_cose_key"},
        )
        self.assertTrue(all(published_schema_for(identifier) for identifier in observed))
        self.assertEqual(parser_value_source_errors(self.root), ())
        source = SOURCES["IAM-9-all_admin_roles_distinct"]
        self.assertEqual(source.status, "DEFERRED")
        self.assertEqual(source.disposition, "SETTLED_BY_GOVERNANCE")
        self.assertEqual(source.artefact, "privileged-governance-settlement.jcs.json")

    def test_keycloak_consumer_accepts_full_realm_representation_surface(self) -> None:
        validate_keycloak_with_consumer(self.root / "keycloak-realm.json")
        image = template_image()
        realm = json.loads(image.files["keycloak-realm.json"])
        realm["clients"][0]["protocolMappers"].append({
            "name": "audience",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": "ops-privileged-administration"},
        })
        image.files["keycloak-realm.json"] = (json.dumps(realm) + "\n").encode()
        root = SCRATCH_ROOT / "iam-attempt-15-keycloak-surface"
        try:
            write_image(image, root)
            validate_keycloak_with_consumer(root / "keycloak-realm.json")
        finally:
            remove_materialisation(root)

    def test_live_keycloak_import_refuses_duplicate_admin_role(self) -> None:
        image = template_image()
        control_root = SCRATCH_ROOT / "iam-attempt-56-keycloak-distinct-control"
        try:
            write_image(image, control_root)
            self.assertTrue(admit_keycloak_admin_roles(control_root / "keycloak-realm.json").accepted)
        finally:
            remove_materialisation(control_root)
        realm = json.loads(image.files["keycloak-realm.json"])
        roles = realm["roles"]["realm"]
        self.assertEqual(sum(row["name"] == "WITNESS_RELEASE_OPERATOR_ADMIN" for row in roles), 1)
        next(row for row in roles if row["name"] == "WITNESS_AUDIT_ADMIN")["name"] = "WITNESS_RELEASE_OPERATOR_ADMIN"
        self.assertEqual(sum(row["name"] == "WITNESS_RELEASE_OPERATOR_ADMIN" for row in roles), 2)
        image.files["keycloak-realm.json"] = (json.dumps(realm) + "\n").encode()
        root = SCRATCH_ROOT / "iam-attempt-56-keycloak-duplicate-role"
        try:
            write_image(image, root)
            decision = admit_keycloak_admin_roles(root / "keycloak-realm.json")
            self.assertFalse(decision.accepted)
            self.assertEqual(decision.refusal_id, "IAM-9-all_admin_roles_distinct")
            self.assertRegex(decision.reason, r"Keycloak 26\.6\.2 importer refused the realm with exit [1-9][0-9]*")
        finally:
            remove_materialisation(root)

    def test_format_consumers_remain_on_the_public_decision_path(self) -> None:
        validate_compose_with_cli(self.root / "rendered-compose.yaml")
        validate_jwks_with_openssl(self.root / "witness-jwks.json")
        validate_tuf_keys_with_openssl(self.root / "witness-root.json")
        self.assertEqual(parser_value_source_errors(self.root), ())

    def test_off_curve_jwk_is_a_format_boundary_not_a_condition_claim(self) -> None:
        image = template_image()
        jwks = json.loads(image.files["witness-jwks.json"])
        jwks["keys"][0]["x"] = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        jwks["keys"][0]["y"] = "ISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhISE"
        image.files["witness-jwks.json"] = (json.dumps(jwks) + "\n").encode()
        root = SCRATCH_ROOT / "iam-attempt-15-off-curve-jwk"
        try:
            write_image(image, root)
            with self.assertRaises(Exception):
                validate_jwks_with_openssl(root / "witness-jwks.json")
            self.assertEqual(evaluate("9", root).refusal_id, "IAM-9-SCHEMA-TYPE")
        finally:
            remove_materialisation(root)

    def test_spire_project_dialect_is_not_an_observation_surface(self) -> None:
        dialect_ids = {
            "IAM-9-audit_workload",
            "IAM-9-independent_review_workload",
            "IAM-9-log_workload_spiffe_id",
            "IAM-9-release_operator_workload",
        }
        self.assertTrue(all(SOURCES[identifier].status == "DEFERRED" for identifier in dialect_ids))
        self.assertTrue(all(SOURCES[identifier].owner == "BGOW-001.45" for identifier in dialect_ids))
        self.assertTrue(all(SOURCES[identifier].disposition == "OPEN" for identifier in dialect_ids))
        self.assertTrue(all(SOURCES[identifier].settlement_oracle is None for identifier in dialect_ids))
        self.assertTrue(all(SOURCES[identifier].parser is None for identifier in dialect_ids))

    def test_criterion_4_claims_have_exact_executed_or_unresolved_settlements(self) -> None:
        settled = {
            identifier for identifier, source in SOURCES.items()
            if source.disposition == "SETTLED_BY_GOVERNANCE"
        }
        inherited = {
            "IAM-13-admin_authenticated_through_pam",
            "IAM-13-approval_narrowly_scoped",
            "IAM-13-audit_binds_exact_change",
            "IAM-13-break_glass_audited",
            "IAM-13-break_glass_expiry_present",
            "IAM-13-break_glass_not_expired",
            "IAM-13-evidence_binds_exact_change",
            "IAM-13-four_eyes_action",
            "IAM-13-immutable_audit_present",
            "IAM-13-immutable_evidence_present",
            "IAM-13-least_privilege_action",
            "IAM-13-no_mutable_audit",
            "IAM-13-no_mutable_evidence",
            "IAM-13-no_unaudited_privileged_action",
            "IAM-13-privileged_action_exact_scope",
            "IAM-13-retrospective_review_present",
            "IAM-13-secondary_approver_distinct",
            "IAM-13-secondary_approver_present",
            "IAM-13-tamper_evident_action",
            "IAM-6-append_only_security_audit",
            "IAM-6-immutable_audit_continuity",
            "IAM-6-pam_separate",
            "IAM-6-privileged_four_eyes",
            "IAM-9-all_admin_roles_distinct",
        }
        self.assertEqual(settled, inherited)
        self.assertEqual(len(settled), 24)
        settlement = json.loads((IAM_ROOT / "fixtures/materialized/privileged-governance-settlement.jcs.json").read_text())
        self.assertEqual({row["condition"] for row in settlement["conditions"]}, inherited)
        self.assertEqual(sum(row["external_consumer_disposition"] == "EXECUTED" for row in settlement["conditions"]), 1)
        self.assertEqual(sum(row["external_consumer_disposition"].startswith("UNRESOLVED:") for row in settlement["conditions"]), 23)
        self.assertFalse((IAM_ROOT / "external").exists())
        self.assertFalse((IAM_ROOT / "fixtures/materialized/audit-chain.jws").exists())

    def test_universal_privilege_is_rejected_by_transitive_grants(self) -> None:
        case = next(case for case in build_boundary_cases() if case.identifier == "IAM-UNIVERSAL-PRIVILEGE-ABSENT")
        self.assertEqual(case_passes(build_cases()[0]), (True, ""))
        from fixture_contract.harness import boundary_case_passes
        self.assertEqual(boundary_case_passes(case), (True, ""))

    def test_component_pins_and_active_runtime_boundary(self) -> None:
        self.assertEqual(canonical_iam_pin_status(), "PENDING")
        self.assertTrue(evaluate_component_definitions(self.root).accepted)
        for case in build_pin_cases():
            self.assertEqual(pin_case_passes(case), (True, ""))
        for decision in (admit_active_runtime(), admit_active_runtime(object())):
            self.assertFalse(decision.accepted)
            self.assertEqual(decision.refusal_id, "IAM-ACTIVE-OPS-KEYS-ABSENT")


class ConditionAndDeferralLedgerTest(unittest.TestCase):
    def test_all_510_conditions_preserve_the_inherited_observed_or_deferred_counts(self) -> None:
        self.assertEqual(len(CONDITION_REGISTRY), 510)
        self.assertEqual(sum(row.status == "OBSERVED" for row in CONDITION_REGISTRY.values()), 20)
        self.assertEqual(sum(row.status == "DEFERRED" for row in CONDITION_REGISTRY.values()), 490)
        self.assertEqual(
            {
                range_id: (
                    sum(row.status == "OBSERVED" for row in CONDITION_REGISTRY.values() if row.range_id == range_id),
                    sum(row.status == "DEFERRED" for row in CONDITION_REGISTRY.values() if row.range_id == range_id),
                )
                for range_id in DECLARED_COUNTS
            },
            {
                "1": (0, 28), "2": (7, 28), "3": (0, 22), "4": (0, 147),
                "5": (0, 28), "6": (0, 50), "7": (0, 9), "8": (0, 7),
                "9": (11, 44), "10": (0, 46), "11": (0, 2), "12": (2, 47),
                "13": (0, 32),
            },
        )

    def test_registry_has_no_withdrawn_justification_fields(self) -> None:
        self.assertEqual(registry_observation_errors(), ())
        raw = json.loads((IAM_ROOT / "fixtures/materialized/observation-index.json").read_text())
        forbidden = {"tier", "tier_reason", "specification", "authority", "consumer_exit_status"}
        self.assertFalse(any(forbidden & set(row) for row in raw.values()))

    def test_consumer_refusal_admission_mechanism_is_absent(self) -> None:
        import fixture_contract.artifacts as artifacts
        import fixture_contract.harness as harness
        import fixture_contract.policy as policy

        forbidden = {
            artifacts: ("execute_observed_consumer", "validate_observed_condition"),
            harness: ("recorded_consumer_refusal_statuses", "run_consumer_refusal_proof", "_consumer_refusal_status"),
            policy: ("_consumer_refusal_observed", "_recorded_consumer_exit_statuses"),
        }
        self.assertEqual(
            [(module.__name__, name) for module, names in forbidden.items() for name in names if hasattr(module, name)],
            [],
        )

    def test_every_condition_has_an_exact_current_canon_phrase(self) -> None:
        self.assertEqual(registry_phrase_errors(), ())
        self.assertEqual(registry_literal_errors(), ())
        first_id, first = next(iter(CONDITION_REGISTRY.items()))
        self.assertEqual(registry_phrase_errors({first_id: replace(first, canon_phrase="")}), (first_id,))

    def test_ten_reviewed_semantic_anchors_match_canon(self) -> None:
        expected = {
            "IAM-9-log_keys_distinct": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 8912),
            "IAM-9-log_private_objects_distinct": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 8912),
            "IAM-1-no_institutional_actor_claim": ("baseline/conformance-profile.md", 64),
            "IAM-1-non_deployable_fixture_only": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 7489),
            "IAM-1-production_admission_rejects": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 7527),
            "IAM-5-no_composed_runtime_readiness_claim": ("docs/requirements/services.md", 51),
            "IAM-12-cka_extractable_false": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 7523),
            "IAM-12-backup_prohibited": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 7525),
            "IAM-12-fallback_prohibited": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 7526),
            "IAM-9-all_admin_roles_distinct": ("baseline/test-profiles/onboarding-synthetic-v1.yaml", 8920),
        }
        for identifier, anchor in expected.items():
            row = CONDITION_REGISTRY[identifier]
            self.assertEqual((row.canon_file, row.canon_line), anchor)

    def test_caller_values_have_no_public_input(self) -> None:
        self.assertEqual(caller_assertion_errors(), ())
        self.assertEqual(evaluate("1", {"value": "PENDING"}).refusal_id, "IAM-1-SCHEMA-TYPE")  # type: ignore[arg-type]

    def test_all_490_conditions_have_honest_open_or_settled_dispositions(self) -> None:
        self.assertEqual(deferral_errors(), ())
        rows = json.loads((IAM_ROOT / "fixtures/materialized/deferred-conditions.json").read_text())["conditions"]
        self.assertEqual(len(rows), 490)
        self.assertEqual(sum(row["moved_from_attempt_7"] for row in rows), 247)
        grouped = {
            disposition: [row for row in rows if row["disposition"] == disposition]
            for disposition in {row["disposition"] for row in rows}
        }
        self.assertEqual({name: len(values) for name, values in grouped.items()}, {
            "OPEN": 456,
            "SETTLED_BY_UNRESOLVED_REFERENCE": 10,
            "SETTLED_BY_GOVERNANCE": 24,
        })
        self.assertFalse(any(row["artefact_needed"].startswith("release candidate verification of ") for row in rows))
        self.assertEqual({row["owner"] for row in grouped["OPEN"]}, {"BGOW-001.45", "BGOW-001.47"})
        self.assertEqual(
            {
                owner: sum(row["owner"] == owner for row in grouped["OPEN"])
                for owner in {"BGOW-001.45", "BGOW-001.47"}
            },
            {"BGOW-001.45": 447, "BGOW-001.47": 9},
        )
        self.assertEqual(sum(
            row["artefact_needed"] == "signed release admission fixture and component provenance report"
            for row in grouped["OPEN"]
        ), 8)
        self.assertEqual(
            {
                ledger: sum(row["settlement_ledger"] == ledger for row in grouped["SETTLED_BY_UNRESOLVED_REFERENCE"])
                for ledger in {
                    "infra/platform/release/unresolved-qualification.tsv",
                    "infra/platform/local/client-qualification/unresolved-qualification.tsv",
                    "integration/mobile/android-qualification/unresolved-qualification.tsv",
                    "integration/mobile/ios-qualification/unresolved-qualification.tsv",
                }
            },
            {
                "infra/platform/release/unresolved-qualification.tsv": 0,
                "infra/platform/local/client-qualification/unresolved-qualification.tsv": 0,
                "integration/mobile/android-qualification/unresolved-qualification.tsv": 4,
                "integration/mobile/ios-qualification/unresolved-qualification.tsv": 6,
            },
        )
        self.assertTrue(all("owner" not in row for row in grouped["SETTLED_BY_UNRESOLVED_REFERENCE"]))
        self.assertTrue(all("owner" not in row for row in grouped["SETTLED_BY_GOVERNANCE"]))
        deferred_sources = [source for source in SOURCES.values() if source.status == "DEFERRED"]
        self.assertEqual(len(deferred_sources), 490)
        self.assertTrue(all(deferral_owner_is_open(row["owner"]) for row in grouped["OPEN"]))
        done_tasks = {
            "BGOW-001.01", "BGOW-001.02", "BGOW-001.03", "BGOW-001.04",
            "BGOW-001.05", "BGOW-001.08", "BGOW-001.09", "BGOW-001.22",
            "BGOW-001.44", "BGOW-001.48", "BGOW-001.49", "BGOW-001.51", "BGOW-001.55",
        }
        self.assertEqual({owner for owner in done_tasks if deferral_owner_is_open(owner)}, set())
        done_owner = json.loads(json.dumps(rows))
        open_row = next(row for row in done_owner if row["disposition"] == "OPEN")
        open_row["owner"] = "BGOW-001.03"
        self.assertEqual(deferral_errors(done_owner), (open_row["condition"],))

    def test_nonexistent_settlement_oracle_is_rejected(self) -> None:
        identifier = "IAM-10-android_hardware_backed"
        rows = json.loads((IAM_ROOT / "fixtures/materialized/deferred-conditions.json").read_text())["conditions"]
        mutated = json.loads(json.dumps(rows))
        row = next(item for item in mutated if item["condition"] == identifier)
        row["settlement_oracle"] = "BROKEN_REFERENCE"
        condition = replace(CONDITION_REGISTRY[identifier], settlement_oracle="BROKEN_REFERENCE")
        with patch.dict(CONDITION_REGISTRY, {identifier: condition}):
            self.assertIn(identifier, deferral_errors(mutated))
            with patch("fixture_contract.policy._settlement_reference_valid", return_value=True):
                self.assertNotIn(identifier, deferral_errors(mutated))

    def test_related_but_noncorresponding_settlement_oracle_is_rejected(self) -> None:
        identifier = "IAM-10-android_hardware_backed"
        rows = json.loads((IAM_ROOT / "fixtures/materialized/deferred-conditions.json").read_text())["conditions"]
        mutated = json.loads(json.dumps(rows))
        row = next(item for item in mutated if item["condition"] == identifier)
        row["settlement_oracle"] = "RUNNER"
        condition = replace(CONDITION_REGISTRY[identifier], settlement_oracle="RUNNER")
        with patch.dict(CONDITION_REGISTRY, {identifier: condition}):
            self.assertIn(identifier, deferral_errors(mutated))
            with patch("fixture_contract.policy._settlement_reference_valid", return_value=True):
                self.assertNotIn(identifier, deferral_errors(mutated))

    def test_attempt_13_demotions_are_grouped_by_exact_review_reason(self) -> None:
        rows = json.loads((IAM_ROOT / "fixtures/materialized/deferred-conditions.json").read_text())["conditions"]
        grouped: dict[str, set[str]] = {}
        for row in rows:
            for reason in row.get("demotion_reasons", []):
                grouped.setdefault(reason, set()).add(row["condition"])
        self.assertEqual(len(grouped["project_invented_schema"]), 73)
        self.assertEqual(grouped["synthesized_expected"], {
                "IAM-2-synthetic_human_role_cardinality",
                "IAM-2-witness_role_cardinality",
                "IAM-2-inventory_field_cardinality",
                "IAM-3-spiffe_certificate_max_24_hours",
                "IAM-4-seal_secret_mode_0600",
                "IAM-4-edge_pin_mode_0600",
                "IAM-13-admin_authenticated_through_pam",
                "IAM-13-retrospective_review_present",
            },
        )
        self.assertEqual(
            grouped["relational_or_behavioral"],
            {
                "IAM-2-synthetic_human_role_cardinality",
                "IAM-2-witness_role_cardinality",
                "IAM-2-inventory_field_cardinality",
                "IAM-2-workload_svid_max_24_hours",
                "IAM-3-spiffe_certificate_max_24_hours",
                "IAM-11-project_external_signer_mapping_distinct",
                "IAM-13-admin_authenticated_through_pam",
                "IAM-13-retrospective_review_present",
            },
        )
        self.assertEqual(
            grouped["spire_project_dialect"],
            {
                "IAM-9-log_workload_spiffe_id",
                "IAM-9-release_operator_workload",
                "IAM-9-independent_review_workload",
                "IAM-9-audit_workload",
            },
        )
        self.assertEqual(len(set().union(*grouped.values())), 85)

    def test_every_counted_deferral_has_a_negative_case(self) -> None:
        cases = build_deferral_cases()
        self.assertEqual(len(cases), 490)
        self.assertEqual([case.identifier for case in cases if not deferral_case_passes(case)[0]], [])
        self.assertEqual([item for item in run_deferred_proof() if item.result != "PROVED"], [])


class ObligationAndMutationProofTest(unittest.TestCase):
    @staticmethod
    def _pinned_counts() -> dict[str, int]:
        root = IAM_ROOT.parents[1]
        task = next((root / "backlog/tasks").glob("bgow-001.06 - *.md"))
        plan = task.read_text(encoding="utf-8").split("## Pinned obligation counts", 1)[1]
        return {
            range_id: int(count)
            for range_id, count in re.findall(r"^\|\s*(\d+)\s*\|.*?\|\s*(\d+)\s*\|$", plan, re.MULTILINE)
        }

    def test_range_counts_equal_manager_owned_plan(self) -> None:
        self.assertEqual(DECLARED_COUNTS, self._pinned_counts())

    def test_observed_case_changes_external_artefact_bytes(self) -> None:
        self.assertEqual(identical_bytes_errors(), ())
        first = build_cases()[0]
        inert = Case(first.identifier, first.range_id, first.control, first.control.clone())
        self.assertEqual(identical_bytes_errors((inert,)), (first.identifier,))

    def test_observed_conditions_have_isolated_canon_literals(self) -> None:
        self.assertEqual([case.identifier for case in build_cases() if not case_passes(case)[0]], [])

    def test_observed_condition_has_disable_restore_proof(self) -> None:
        outcomes = run_exhaustive_proof()
        self.assertEqual([item for item in outcomes if item.result != "PROVED"], [])

    def test_neutralised_public_entry_is_detected(self) -> None:
        def neutralised(_range_id: str, _root: Path) -> Decision:
            return Decision(True)

        outcomes = run_exhaustive_proof(build_cases(), decision_entry=neutralised)
        self.assertEqual(outcomes[0].result, "UNPROVEN_MUTATION_SURVIVED")

    def test_all_declared_boundary_enforcements_have_negative_cases(self) -> None:
        cases = build_boundary_cases()
        self.assertEqual(len(cases), 33)
        self.assertEqual({case.identifier for case in cases}, set(BOUNDARY_ENFORCEMENT_IDS))

    def test_uncounted_enforcements_have_negative_and_mutation_proof(self) -> None:
        self.assertEqual([item for item in run_uncounted_enforcement_proof() if item.result != "PROVED"], [])

    def test_ownership_proof_uses_public_entry(self) -> None:
        import fixture_contract.harness as harness

        with patch.object(harness, "evaluate", wraps=harness.evaluate) as public:
            self.assertTrue(case_passes(build_cases()[0])[0])
            self.assertEqual(public.call_count, 2)

    def test_materializer_cannot_import_catalogue_or_policy(self) -> None:
        self.assertEqual(materializer_import_errors(), ())
        self.assertEqual(materializer_import_errors("from .catalog import RANGES\n"), ("fixture_contract.catalog",))


if __name__ == "__main__":
    unittest.main()
