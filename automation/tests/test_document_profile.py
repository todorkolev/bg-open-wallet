from __future__ import annotations

import copy
import runpy
import tempfile
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECK_DOCS = runpy.run_path(str(ROOT / "scripts/check-docs"))


class ControlledProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile_path = (
            ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
        )
        self.profile_text = self.profile_path.read_text(encoding="utf-8")
        with (ROOT / "baseline/versions.lock").open("rb") as handle:
            self.lock = tomllib.load(handle)

    def validate_mutated_profile(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "onboarding-synthetic-v1.yaml"
            path.write_text(text, encoding="utf-8")
            validator = CHECK_DOCS["validate_synthetic_implementation_profile"]
            validator_globals = validator.__globals__
            old_path = validator_globals["SYNTHETIC_TEST_PROFILE"]
            validator_globals["SYNTHETIC_TEST_PROFILE"] = path
            try:
                errors: list[str] = []
                validator(copy.deepcopy(self.lock), errors)
                return errors
            finally:
                validator_globals["SYNTHETIC_TEST_PROFILE"] = old_path

    def test_parser_rejects_duplicate_mapping_keys(self) -> None:
        with self.assertRaisesRegex(
            CHECK_DOCS["ControlledYamlError"], "duplicate mapping key"
        ):
            CHECK_DOCS["parse_controlled_yaml"]("profile_id: one\nprofile_id: two\n")

    def test_parser_preserves_decimal_type(self) -> None:
        parsed = CHECK_DOCS["parse_controlled_yaml"]("value: 4.5\n")
        self.assertEqual(parsed, {"value": 4.5})
        self.assertIs(type(parsed["value"]), float)

    def test_unknown_top_level_and_admission_fields_fail_closed(self) -> None:
        mutated = self.profile_text.replace(
            "  runtime_simulator_fallback: PROHIBITED\n",
            "  runtime_simulator_fallback: PROHIBITED\n"
            "  unexpected_admission_field: PROHIBITED\n",
            1,
        )
        mutated += "unexpected_profile_key: true\n"
        errors = self.validate_mutated_profile(mutated)
        joined = "\n".join(errors)
        self.assertIn("unexpected_profile_key", joined)
        self.assertIn("admission has unexpected or missing fields", joined)

    def test_exact_section_drift_is_rejected(self) -> None:
        mutated = self.profile_text.replace(
            "container_engine: DOCKER_ENGINE_29_6_2_DIND",
            "container_engine: UNREVIEWED_RUNTIME",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(any("runtime must match" in error for error in errors))

        mutated = self.profile_text.replace(
            "  activation_scope: ATOMIC_PID_PAIR\n",
            "  activation_scope: ATOMIC_PID_PAIR\n  unreviewed_pid_field: true\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(any("pid differs" in error for error in errors))

    def test_pid_rulebook_wire_semantics_are_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "mdoc: place_of_birth:cbor-map-country-region-locality-tstr-at-least-one",
            "mdoc: birth_place:tstr",
            1,
        ).replace(
            "sd_jwt_vc: picture:data-url-image-jpeg-base64-string",
            "sd_jwt_vc: portrait:base64url-string",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        joined = "\n".join(errors)
        self.assertIn("PID birth_place mapping", joined)
        self.assertIn("PID portrait mapping", joined)

    def test_dpop_ath_and_endpoint_semantics_are_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "        ath_claim: REQUIRED\n",
            "        ath_claim: ABSENT\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("DPoP endpoint, key, nonce and ath semantics" in error for error in errors)
        )

    def test_signed_status_list_ttl_claim_is_enforced(self) -> None:
        mutated = self.profile_text.replace("      - ttl\n", "", 1)
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(any("status-list ttl refresh" in error for error in errors))

    def test_project_jcs_jws_and_digest_encoding_is_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "    value_encoding: LOWERCASE_HEX_64_NO_PREFIX\n",
            "    value_encoding: BASE64URL_NO_PADDING\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("project_wire_formats.sha256.value_encoding" in error
                for error in errors)
        )

        mutated = self.profile_text.replace(
            "      payload_digest_formula: "
            "SHA256_CANONICAL_JSON_PAYLOAD_MEMBER_LOWERCASE_HEX\n",
            "      payload_digest_formula: SHA256_EXACT_WIRE_OCTETS\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("signed projection envelope" in error for error in errors)
        )

    def test_project_artifact_key_binding_is_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "      artifact_id: RELEASE_SIGNED_MANIFEST\n"
            "      key_id: release-manifest-signer\n"
            "      typ: application/vnd.bg-open-wallet.release-manifest.v1+jws\n",
            "      artifact_id: RELEASE_SIGNED_MANIFEST\n"
            "      key_id: trust-projection-signer\n"
            "      typ: application/vnd.bg-open-wallet.release-manifest.v1+jws\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("exact existing artefact-to-key catalogue bindings" in error
                for error in errors)
        )

        evidence_start = self.profile_text.index("    evidence_result:\n")
        evidence_end = self.profile_text.index(
            "    operational_audit_batch:\n", evidence_start
        )
        evidence_block = self.profile_text[evidence_start:evidence_end]
        mutated_evidence_block = evidence_block.replace(
            "      subject_digest_input_value: EXACT_RAW_SUBJECT_OCTETS\n",
            "      subject_digest_input_value: PRODUCER_SELECTED\n",
            1,
        )
        self.assertNotEqual(evidence_block, mutated_evidence_block)
        mutated = (
            self.profile_text[:evidence_start]
            + mutated_evidence_block
            + self.profile_text[evidence_end:]
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("evidence DSSE payload schema" in error for error in errors)
        )

    def test_abca_association_reference_encoding_is_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "      output_encoding: "
            "BASE64URL_NO_PADDING_EXACTLY_32_OCTETS\n",
            "      output_encoding: LOWERCASE_HEX_64_NO_PREFIX\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("ABCA association reference" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "      key_id: pid-provider-abca-mac\n"
            "      algorithm: HMAC_SHA_256\n",
            "      key_id: audit-dsse-signer\n"
            "      algorithm: HMAC_SHA_256\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("artefact-to-key catalogue bindings" in error
                for error in errors)
        )

    def test_evidence_index_digest_graph_is_acyclic(self) -> None:
        mutated = self.profile_text.replace(
            "    release_manifest_reference_to_index_or_binding: PROHIBITED\n",
            "    release_manifest_reference_to_index_or_binding: REQUIRED\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("exact acyclic digest graph" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "    index_generating_candidate_commit_in_payload: PROHIBITED\n",
            "    index_generating_candidate_commit_in_payload: REQUIRED\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("exact acyclic digest graph" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "    release_binding_source_commit_semantics: "
            "EXACT_RELEASE_MANIFEST_SOURCE_COMMIT_EQUALS_INDEX_"
            "RELEASE_CANDIDATE_COMMIT\n",
            "    release_binding_source_commit_semantics: "
            "BINDING_GENERATING_CANDIDATE_COMMIT\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("exact acyclic digest graph" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "    - artefact_id: RELEASE_EVIDENCE_INDEX_BINDING_DSSE\n"
            "      artefact_category: RELEASE\n"
            "      key_id: release-provenance-signer\n",
            "    - artefact_id: RELEASE_EVIDENCE_INDEX_BINDING_DSSE\n"
            "      artefact_category: RELEASE\n"
            "      key_id: release-manifest-signer\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("artefact-to-key binding map" in error for error in errors)
        )

    def test_device_challenge_and_pid_aggregate_bindings_are_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "        - certificate_challenge\n",
            "",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("device certificate challenge proof" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "      credential_order:\n"
            "        - PID_MDOC\n"
            "        - PID_SD_JWT_VC\n",
            "      credential_order:\n"
            "        - PID_SD_JWT_VC\n"
            "        - PID_MDOC\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("PID activation JCS/JWS" in error for error in errors)
        )

    def test_artefact_key_bindings_and_release_history_are_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "    - artefact_id: STATUS_WIA_TOKEN_STATUS_LIST_JWT\n"
            "      artefact_category: STATUS\n"
            "      key_id: wia-status-signer\n",
            "    - artefact_id: STATUS_WIA_TOKEN_STATUS_LIST_JWT\n"
            "      artefact_category: STATUS\n"
            "      key_id: ka-status-signer\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("artefact-to-key binding map" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "    - artefact_id: RELEASE_SIGNED_MANIFEST\n"
            "      artefact_category: RELEASE\n"
            "      key_id: release-manifest-signer\n"
            "      operation: SIGN\n"
            "      verification_material_retention: INDEFINITE_RELEASE_HISTORY\n",
            "    - artefact_id: RELEASE_SIGNED_MANIFEST\n"
            "      artefact_category: RELEASE\n"
            "      key_id: release-manifest-signer\n"
            "      operation: SIGN\n"
            "      verification_material_retention: "
            "THROUGH_MAX_REFERENCED_ARTEFACT_EXPIRY\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any(
                "release artefact verification material must be retained indefinitely"
                in error
                for error in errors
            )
        )

    def test_witness_authorization_boundaries_are_distinct(self) -> None:
        mutated = self.profile_text.replace(
            "workload_identity: "
            "spiffe://bg-open-wallet.test/witness/independent-review",
            "workload_identity: "
            "spiffe://bg-open-wallet.test/witness/release-operator",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("witness authorization boundaries must use three distinct" in error
                for error in errors)
        )

    def test_key_catalogue_references_and_inventory_projection_are_enforced(
        self,
    ) -> None:
        mutated = self.profile_text.replace(
            "      key_class: synthetic_ca_p256\n",
            "      key_class: unknown_ca_profile\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("key_class must reference a declared class" in error for error in errors)
        )

        mutated = self.profile_text.replace(
            "    - key_id: wp-wua-root-ca\n"
            "      purpose: WIA_AND_KA_SYNTHETIC_TRUST_ROOT\n"
            "      key_class: synthetic_ca_p256\n"
            "      service_owner: SVC-WP\n"
            "      domain: wallet-provider\n",
            "    - key_id: wp-wua-root-ca\n"
            "      purpose: WIA_AND_KA_SYNTHETIC_TRUST_ROOT\n"
            "      key_class: synthetic_ca_p256\n"
            "      service_owner: SVC-PID\n"
            "      domain: pid-issuer\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("static key class, owner or domain binding" in error
                for error in errors)
        )

        mutated = self.profile_text.replace(
            "    - service_owner\n    - domain\n    - boundary\n",
            "    - owner_role\n    - domain\n    - boundary\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("runtime inventory must be an exact derivable projection" in error
                for error in errors)
        )

    def test_key_cutover_and_decrypt_override_precedence_are_enforced(self) -> None:
        mutated = self.profile_text.replace(
            "    replacement_public_key_prepublication_hours: 24\n",
            "    replacement_public_key_prepublication_hours: 12\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("signing cutover and verification retention" in error
                for error in errors)
        )

        mutated = self.profile_text.replace(
            "      decrypt_overlap_minutes: 60\n",
            "      decrypt_overlap_minutes: 60\n"
            "      decrypt_overlap_hours: 1\n",
            1,
        )
        errors = self.validate_mutated_profile(mutated)
        self.assertTrue(
            any("ambiguous decrypt-overlap overrides" in error for error in errors)
        )

    def test_source_versions_and_all_source_gitlinks_are_controlled(self) -> None:
        mutated_lock = copy.deepcopy(self.lock)
        source = mutated_lock["implementation_source_baseline"]
        source["ts3_version"] = "unreviewed"
        errors: list[str] = []
        CHECK_DOCS["validate_synthetic_implementation_profile"](
            mutated_lock, errors
        )
        self.assertTrue(any("ts3_version" in error for error in errors))

        paths = CHECK_DOCS["IMPLEMENTATION_SOURCE_GITLINKS"]
        gitlinks = {path: source[field] for field, path in paths.items()}
        age_path = paths["age_verification_specification_commit"]
        gitlinks[age_path] = "0" * 40
        errors = []
        CHECK_DOCS["validate_implementation_source_gitlinks"](
            source, gitlinks, errors
        )
        self.assertTrue(
            any("age_verification_specification_commit" in error for error in errors)
        )

        mutated_lock = copy.deepcopy(self.lock)
        rfc9449 = next(
            row for row in mutated_lock["standard"] if row["id"] == "rfc9449"
        )
        rfc9449["artifact_checksum"] = "sha256:" + "0" * 64
        errors = []
        CHECK_DOCS["validate_synthetic_implementation_profile"](
            mutated_lock, errors
        )
        self.assertTrue(any("rfc9449.artifact_checksum" in error for error in errors))

    def test_cap055_project_suite_is_enabled_not_conditionally_gated(self) -> None:
        profile = CHECK_DOCS["parse_controlled_yaml"](self.profile_text)
        self.assertNotIn("CAP-055", profile["conditional_capabilities"])
        gated_ids = {
            item["capability_id"] for item in profile["inactive_capability_gates"]
        }
        self.assertNotIn("CAP-055", gated_ids)
        self.assertEqual(
            profile["conformance"]["project_portable_positive_negative_suite"],
            "REQUIRED",
        )


if __name__ == "__main__":
    unittest.main()
