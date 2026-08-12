#!/usr/bin/env python3
"""Independent unittest entry point for the G1 foundation generator."""

from __future__ import annotations

import ast
import errno
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("foundation.py")
SPEC = importlib.util.spec_from_file_location("bgow_foundation", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
foundation = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = foundation
SPEC.loader.exec_module(foundation)
REPO = foundation._repo_from(Path.cwd())
READY_PATH = "packages/contracts/readiness/synthetic-e2e-v1.json"
VECTOR_PATH = "packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json"
REPORT_PATH = "packages/testkit/onboarding/reference-traces/contract-readiness-candidate-results-v1.json"


def _rebind_vectors_report_and_readiness(
    outputs: dict[str, bytes],
    vectors: dict[str, object],
    report: dict[str, object],
    readiness: dict[str, object],
) -> None:
    vector_rows = vectors["vectors"]
    result_rows = report["results"]
    readiness_rows = readiness["contracts"]
    assert isinstance(vector_rows, list) and isinstance(result_rows, list) and isinstance(readiness_rows, list)
    vectors_by_id = {row["contract_id"]: row for row in vector_rows}
    results_by_id = {row["contract_id"]: row for row in result_rows}
    for contract_id, result in results_by_id.items():
        vector = vectors_by_id[contract_id]
        if contract_id == "CTR-020":
            result["definition_results_sha256"] = foundation._sha256(
                foundation._jcs(vector["definitions"])
            )
            result["implementation_evidence_count"] = 0
            result["implementation_execution_count"] = 0
            result["implementation_states"] = {"NOT_EXECUTED_G1": 146}
            result["validated_plan_row_count"] = len(vector["definitions"])
        else:
            result["case_results_sha256"] = foundation._sha256(
                foundation._jcs(vector["cases"])
            )
            result["executed_case_count"] = len(vector["cases"])
            result["rejection_case_count"] = sum(
                case["observed_validation"] == "REJECT"
                for case in vector["cases"]
            )
        result["vector_sha256"] = foundation._sha256(foundation._jcs(vector))
    report_bytes = foundation._jcs(report)
    report_sha = foundation._sha256(report_bytes)
    for row in readiness_rows:
        vector = vectors_by_id[row["contract_id"]]
        result = results_by_id[row["contract_id"]]
        evidence = row["portable_test_evidence"]
        evidence["immutable_fixture_sha256"] = vector["fixture_bundle_sha256"]
        evidence["immutable_report_sha256"] = report_sha
        evidence["immutable_result_row_sha256"] = foundation._sha256(foundation._jcs(result))
        evidence["immutable_vector_sha256"] = foundation._sha256(
            foundation._jcs(vector)
        )
    outputs[VECTOR_PATH] = foundation._jcs(vectors)
    outputs[REPORT_PATH] = report_bytes
    outputs[READY_PATH] = foundation._jcs(readiness)


class FoundationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.outputs = foundation.build_outputs(REPO)
        cls.policy_models = foundation._policy_models(
            REPO, foundation.PROFILE_SHA256
        )

    def _materialize_installed_policy_set(
        self, installed_repo: Path
    ) -> tuple[bytes, dict[str, object]]:
        manifest_bytes = self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
        manifest = json.loads(manifest_bytes)
        for member in manifest["members"]:
            path = installed_repo / member["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.outputs[member["path"]])
        return manifest_bytes, manifest

    def _load_installed_policy_set(
        self,
        installed_repo: Path,
        manifest_bytes: bytes,
        *,
        trusted_digest: str | None = None,
    ) -> dict[str, bytes]:
        with patch.object(
            foundation, "_policy_models", return_value=self.policy_models
        ):
            return foundation.load_installed_policy_set_members(
                manifest_bytes,
                repo=installed_repo,
                trusted_policy_set_manifest_sha256=(
                    trusted_digest or foundation._sha256(manifest_bytes)
                ),
            )

    def _assert_installed_policy_set_rejected(
        self,
        installed_repo: Path,
        manifest_bytes: bytes,
        expected_error: str,
        *,
        trusted_digest: str | None = None,
    ) -> None:
        with self.assertRaises(foundation.FoundationError) as raised:
            self._load_installed_policy_set(
                installed_repo,
                manifest_bytes,
                trusted_digest=trusted_digest,
            )
        self.assertEqual(expected_error, str(raised.exception))

    def test_exact_regeneration_and_validation(self) -> None:
        foundation.validate(REPO, self.outputs)

    def test_committed_generated_artifact_drift_fails_by_name(self) -> None:
        target = "packages/contracts/identity-proofing-result/v1/contract.schema.json"
        anchored_read = foundation._anchored_read

        def read_with_target_drift(repo_fd: int, relative: str) -> bytes:
            committed = anchored_read(repo_fd, relative)
            return committed + b"\n" if relative == target else committed

        with (
            patch.object(
                foundation, "_anchored_read", side_effect=read_with_target_drift
            ),
            self.assertRaises(foundation.FoundationError) as raised,
        ):
            foundation._validate_foundation_outputs_against_canonical(
                REPO, self.outputs
            )
        self.assertEqual(f"generated output drift: {target}", str(raised.exception))

    def test_command_test_uses_one_frozen_canonical_build(self) -> None:
        frozen = {"sentinel": b"canonical"}
        with (
            patch.object(
                foundation, "build_outputs", return_value=frozen
            ) as build,
            patch.object(
                foundation,
                "_validate_foundation_outputs_against_canonical",
            ) as validate_outputs,
            patch.object(foundation, "negative_self_test") as negatives,
            patch("builtins.print"),
        ):
            foundation.command_test(REPO)
        build.assert_called_once_with(REPO)
        validate_outputs.assert_called_once_with(REPO, frozen, frozen)
        negatives.assert_called_once_with(REPO, frozen)

    def test_canonical_snapshot_is_exact(self) -> None:
        descriptor, digest = foundation._canonical_snapshot(REPO)
        self.assertEqual(252, len(descriptor["records"]))
        self.assertEqual("bc88a3f97c20083158240a909a8e53f570ceb11c7c91b381645d6444273e1078", digest)
        self.assertEqual(115, sum(row["kind"] == "upstream_gitlink" for row in descriptor["records"]))

    def test_uncommitted_canonical_change_cannot_change_generation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bgow-foundation-source-lock-") as temp:
            copy = Path(temp) / "repo"
            subprocess.run(
                ["git", "clone", "--quiet", "--no-hardlinks", str(REPO), str(copy)],
                check=True,
            )
            profile = copy / foundation.PROFILE_PATH
            profile.write_text("uncommitted-profile-substitution\n", encoding="utf-8")
            self.assertEqual(self.outputs, foundation.build_outputs(copy))

    def test_control_plan_bijection(self) -> None:
        plan = json.loads(self.outputs["packages/testkit/control-plans/synthetic-e2e-v1.json"])
        ids = [row["control_id"] for row in plan["controls"]]
        self.assertEqual(146, len(ids))
        self.assertEqual(sorted(set(ids)), ids)
        self.assertTrue(all(row["acceptance_ids"] for row in plan["controls"]))

    def test_control_dispositions_are_the_exact_profile_audit(self) -> None:
        plan = json.loads(self.outputs["packages/testkit/control-plans/synthetic-e2e-v1.json"])
        observed = {
            disposition: {
                row["control_id"] for row in plan["controls"] if row["disposition"] == disposition
            }
            for disposition in foundation.DISPOSITIONS
        }
        self.assertEqual(foundation.CONTROL_PROFILE_AUDIT, observed)
        self.assertEqual(
            {"IMPLEMENT": 88, "DISABLED_GATE": 15, "PROMOTION_BLOCKED": 43},
            {name: len(values) for name, values in observed.items()},
        )
        for control_id in ["SRV-010-C05", "SRV-026-C02", "SRV-028-C02", "SRV-029-C03", "WAL-024-C02"]:
            self.assertIn(control_id, observed["IMPLEMENT"])
        for control_id in ["DAT-001-C02", "SRV-026-C04", "WAL-007-C01", "WAL-007-C02", "WAL-013-C03"]:
            self.assertIn(control_id, observed["PROMOTION_BLOCKED"])

    def test_contract_registry_and_disabled_gates(self) -> None:
        readiness = json.loads(self.outputs["packages/contracts/readiness/synthetic-e2e-v1.json"])
        self.assertEqual([f"CTR-{number:03d}" for number in range(1, 45)], [row["contract_id"] for row in readiness["contracts"]])
        self.assertEqual(34, sum(row["execution_disposition"] == "READY" for row in readiness["contracts"]))
        self.assertEqual(10, sum(row["execution_disposition"] == "DISABLED_GATE" for row in readiness["contracts"]))
        self.assertTrue(all(row["active_profile_invoked"] == (row["execution_disposition"] == "READY") for row in readiness["contracts"]))

    def test_every_repository_schema_is_closed_and_executable(self) -> None:
        schema_paths = sorted(
            path for path in self.outputs
            if path.endswith(".schema.json") or path.endswith("/schema.json")
        )
        self.assertGreaterEqual(len(schema_paths), 50)
        for path in schema_paths:
            with self.subTest(path=path):
                foundation._validate_schema_definition(json.loads(self.outputs[path]), path)
        openapi = json.loads(self.outputs["packages/contracts/meta/v1/shared-components.openapi.json"])
        asyncapi = json.loads(self.outputs["packages/contracts/meta/v1/privacy-events.asyncapi.json"])
        foundation._validate_schema_definition(
            openapi["components"]["schemas"]["ContractAdmissionFailure"], "openapi.ContractAdmissionFailure"
        )
        foundation._validate_schema_definition(
            asyncapi["components"]["messages"]["PrivacyMinimisedEvent"]["payload"],
            "asyncapi.PrivacyMinimisedEvent.payload",
        )

    def test_contract_vectors_are_real_executed_schema_cases(self) -> None:
        vectors = json.loads(self.outputs[VECTOR_PATH])["vectors"]
        report = json.loads(self.outputs[REPORT_PATH])["results"]
        self.assertEqual(44, len(vectors))
        self.assertEqual(44, len(report))
        report_by_id = {row["contract_id"]: row for row in report}
        common = {
            "SUCCESS", "MALFORMED", "REPLAY", "DOWNGRADE", "AUTHORIZATION",
            "PRIVACY", "OUTAGE", "CRASH", "FAILURE", "CROSS_PROFILE",
            "SCHEMA_VERSION_DRIFT", "STALE_CANONICAL_BINDING", "UNEXPECTED_CLAIM",
            "PRODUCTION_OVERCLAIM",
        }
        disabled_mutations = {"ENABLE_EXTERNAL_CALL", "ENABLE_DURABLE_STATE", "ENABLE_QUEUE_OR_RETRY"}
        for vector in vectors:
            with self.subTest(contract_id=vector["contract_id"]):
                result = report_by_id[vector["contract_id"]]
                if vector["contract_id"] == "CTR-020":
                    self.assertEqual(
                        "BGOW_CONTROL_DEFINITION_VALIDATOR_V1",
                        vector["validation_engine"],
                    )
                    self.assertEqual(
                        "contract/CTR-020/validated-control-plan-definitions",
                        vector["selector"],
                    )
                    definitions = vector["definitions"]
                    self.assertEqual(146, len(definitions))
                    self.assertEqual(
                        146,
                        len({row["control_id"] for row in definitions}),
                    )
                    self.assertTrue(
                        all(
                            row["definition_state"] == "VALIDATED_G1"
                            and row["implementation_evidence_state"]
                            == "NOT_EXECUTED_G1"
                            for row in definitions
                        )
                    )
                    self.assertEqual(0, result["implementation_evidence_count"])
                    self.assertEqual(0, result["implementation_execution_count"])
                    self.assertEqual(
                        {"NOT_EXECUTED_G1": 146},
                        result["implementation_states"],
                    )
                    self.assertEqual(146, result["validated_plan_row_count"])
                    self.assertEqual(
                        "READINESS_VALIDATED", result["outcome"]
                    )
                    self.assertEqual(
                        foundation._sha256(foundation._jcs(definitions)),
                        result["definition_results_sha256"],
                    )
                    self.assertEqual(
                        foundation._sha256(foundation._jcs(vector)),
                        result["vector_sha256"],
                    )
                    continue
                cases = vector["cases"]
                categories = {row["category"] for row in cases}
                self.assertTrue(common.issubset(categories))
                self.assertTrue(all(row["expected_validation"] == row["observed_validation"] for row in cases))
                self.assertEqual(
                    "ACCEPT",
                    next(row for row in cases if row["category"] == "SUCCESS")[
                        "observed_validation"
                    ],
                )
                self.assertTrue(all(
                    row["observed_validation"] == "REJECT"
                    for row in cases if row["expected_validation"] == "REJECT"
                ))
                if vector["disposition"] == "DISABLED_GATE":
                    self.assertTrue(disabled_mutations.issubset(categories))
                self.assertEqual(len(cases), result["executed_case_count"])
                self.assertEqual(
                    sum(row["observed_validation"] == "REJECT" for row in cases),
                    result["rejection_case_count"],
                )
                self.assertEqual(foundation._sha256(foundation._jcs(cases)), result["case_results_sha256"])
                self.assertEqual(foundation._sha256(foundation._jcs(vector)), result["vector_sha256"])

    def test_contract_vector_schema_capacity_includes_ctr002_396_cases(self) -> None:
        vector = next(
            row
            for row in json.loads(self.outputs[VECTOR_PATH])["vectors"]
            if row["contract_id"] == "CTR-002"
        )
        result = next(
            row
            for row in json.loads(self.outputs[REPORT_PATH])["results"]
            if row["contract_id"] == "CTR-002"
        )
        self.assertEqual(396, len(vector["cases"]))
        vector_schema = foundation._contract_vectors_schema(
            foundation.PROFILE_SHA256
        )
        self.assertGreaterEqual(
            vector_schema["properties"]["vectors"]["items"]["oneOf"][0][
                "properties"
            ]["cases"]["maxItems"],
            396,
        )
        foundation._validate_schema_instance(
            vector,
            vector_schema["properties"]["vectors"]["items"],
        )
        foundation._validate_schema_instance(
            result,
            foundation._candidate_results_schema(foundation.PROFILE_SHA256)[
                "properties"
            ]["results"]["items"],
        )

    def test_ctr001_ctr002_vectors_target_every_stable_error(self) -> None:
        vectors = {
            row["contract_id"]: row
            for row in json.loads(self.outputs[VECTOR_PATH])["vectors"]
        }
        for contract_id, expected_case_count in (
            ("CTR-001", 185),
            ("CTR-002", 396),
        ):
            with self.subTest(contract_id=contract_id):
                cases = vectors[contract_id]["cases"]
                negatives = [
                    row
                    for row in cases
                    if row["category"] == "SEMANTIC_NEGATIVE"
                ]
                stable_errors = set(
                    foundation.CONTRACT_SPECS[contract_id]["errors"]
                )
                self.assertEqual(expected_case_count, len(cases))
                self.assertEqual(
                    stable_errors,
                    {row["expected_error_code"] for row in negatives},
                )
                self.assertTrue(
                    all(
                        row["expected_error_code"]
                        == row["observed_error_code"]
                        and row["observed_rejection_layer"]
                        == row["expected_rejection_layer"]
                        for row in negatives
                    )
                )

    def test_ctr002_raw_credentials_and_padded_grant_are_verified(self) -> None:
        source = next(
            row
            for row in foundation._contract_sources(REPO)
            if row.contract_id == "CTR-002"
        )
        spec = foundation._contract_spec(source)

        def fixture(message_name: str) -> dict[str, object]:
            index = next(
                index
                for index, row in enumerate(spec["messages"])
                if row["name"] == message_name
            )
            value = foundation._contract_wire_fixture(
                source, foundation.PROFILE_SHA256, index
            )
            foundation._validate_contract_semantics(
                source, foundation.PROFILE_SHA256, "WIRE", value
            )
            return value

        mdoc = fixture("pid_mdoc_credential_exchange")
        sd_jwt = fixture("pid_sd_jwt_vc_credential_exchange")
        mdoc_payload = mdoc["payload"]
        sd_jwt_payload = sd_jwt["payload"]
        assert isinstance(mdoc_payload, dict) and isinstance(sd_jwt_payload, dict)

        def returned_credential(payload: dict[str, object]) -> str:
            response = json.loads(
                foundation._base64url_raw(
                    payload["credential_response_jcs"],
                    "TEST_CREDENTIAL_RESPONSE",
                )
            )
            return response["credentials"][0]["credential"]

        mdoc_credential = returned_credential(mdoc_payload)
        mdoc_digest, mdoc_status_digest = (
            foundation._validate_mdoc_credential_wire(
                mdoc_credential,
                mdoc_payload["target_public_jwk"],
                mdoc_payload["run_id"],
            )
        )
        self.assertEqual(mdoc_payload["credential_digest"], mdoc_digest)
        self.assertEqual(
            mdoc_payload["status_reference_digest"], mdoc_status_digest
        )
        issuer_signed = foundation._cbor_decode(
            foundation._base64url_raw(
                mdoc_credential, "TEST_PID_MDOC_CREDENTIAL"
            )
        )
        tagged_mso = foundation._cbor_decode(
            issuer_signed["issuerAuth"].value[2]
        )
        mso = foundation._cbor_decode(tagged_mso.value)
        self.assertEqual(
            foundation.PID_MDOC_DOCUMENT_SIGNER_ACTIVATED_AT,
            mdoc_payload["mdoc_document_signer_activated_at"],
        )
        self.assertEqual(
            {
                "signed": foundation._CborTag(
                    0, foundation.PID_MDOC_DOCUMENT_SIGNER_ACTIVATED_AT
                ),
                "validFrom": foundation._CborTag(
                    0, foundation.PID_MDOC_DOCUMENT_SIGNER_ACTIVATED_AT
                ),
                "validUntil": foundation._CborTag(
                    0, foundation.PID_MDOC_VALID_UNTIL
                ),
            },
            mso["validityInfo"],
        )
        self.assertNotEqual(
            "2026-07-22T00:00:00Z",
            mso["validityInfo"]["signed"].value,
        )
        self.assertNotEqual(
            foundation.PID_MDOC_CREDENTIAL_ISSUED_AT,
            mso["validityInfo"]["signed"].value,
        )
        self.assertNotIn("expectedUpdate", mso["validityInfo"])

        sd_digest, sd_status_digest, disclosure_count = (
            foundation._validate_sd_jwt_credential_wire(
                returned_credential(sd_jwt_payload),
                sd_jwt_payload["target_public_jwk"],
                sd_jwt_payload["run_id"],
            )
        )
        self.assertEqual(sd_jwt_payload["credential_digest"], sd_digest)
        self.assertEqual(
            sd_jwt_payload["status_reference_digest"], sd_status_digest
        )
        self.assertEqual(9, disclosure_count)

        substituted = deepcopy(mdoc)
        substituted["payload"]["credential_response_jcs"] = sd_jwt_payload[
            "credential_response_jcs"
        ]
        with self.assertRaisesRegex(
            foundation.FoundationError, "^PID_BINDING_MISMATCH$"
        ):
            foundation._validate_contract_semantics(
                source, foundation.PROFILE_SHA256, "WIRE", substituted
            )

        grant = fixture("issue_poa_grant")
        grant_payload = grant["payload"]
        assert isinstance(grant_payload, dict)
        padded_request = foundation._base64url_raw(
            grant_payload["grant_padded_request"], "TEST_GRANT_REQUEST"
        )
        padded_response = foundation._base64url_raw(
            grant_payload["grant_padded_response"], "TEST_GRANT_RESPONSE"
        )
        self.assertEqual(16_384, len(padded_request))
        self.assertEqual(16_384, len(padded_response))
        request = json.loads(
            foundation._decode_bgow_pad_v1(
                grant_payload["grant_padded_request"], 16_384
            )
        )
        self.assertEqual(
            {
                "profile_id",
                "run_id",
                "issuance_request_id",
                "wia_compact_jwt",
                "ka_compact_jwt",
                "ordered_target_public_keys",
            },
            set(request),
        )
        self.assertNotIn("derivation_reference", request)
        self.assertEqual(
            grant_payload["grant_padded_request_sha256"],
            foundation._sha256(padded_request),
        )
        self.assertEqual(
            grant_payload["grant_padded_response_sha256"],
            foundation._sha256(padded_response),
        )

        bad_magic = deepcopy(grant)
        raw = bytearray(padded_request)
        raw[0] = 0
        bad_magic["payload"]["grant_padded_request"] = (
            foundation.base64.urlsafe_b64encode(raw)
            .rstrip(b"=")
            .decode("ascii")
        )
        with self.assertRaisesRegex(
            foundation.FoundationError, "^POA_GRANT_CONFLICT$"
        ):
            foundation._validate_contract_semantics(
                source, foundation.PROFILE_SHA256, "WIRE", bad_magic
            )

    def test_ctr002_x509_and_crl_parse_with_openssl(self) -> None:
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("OpenSSL is unavailable")
        with tempfile.TemporaryDirectory(prefix="bgow-ctr002-x509-") as temp:
            directory = Path(temp)
            pairs = (
                (
                    "mdoc",
                    foundation.PID_MDOC_IACA_DER,
                    foundation.PID_MDOC_DOCUMENT_SIGNER_DER,
                ),
                (
                    "sd-jwt",
                    foundation.PID_SD_JWT_ROOT_DER,
                    foundation.PID_SD_JWT_SIGNER_DER,
                ),
            )
            for label, root_der, leaf_der in pairs:
                with self.subTest(label=label):
                    root_path = directory / f"{label}-root.der"
                    leaf_path = directory / f"{label}-leaf.der"
                    root_pem = directory / f"{label}-root.pem"
                    leaf_pem = directory / f"{label}-leaf.pem"
                    root_path.write_bytes(root_der)
                    leaf_path.write_bytes(leaf_der)
                    root_text = subprocess.run(
                        [
                            openssl,
                            "x509",
                            "-inform",
                            "DER",
                            "-in",
                            str(root_path),
                            "-noout",
                            "-text",
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout
                    leaf_text = subprocess.run(
                        [
                            openssl,
                            "x509",
                            "-inform",
                            "DER",
                            "-in",
                            str(leaf_path),
                            "-noout",
                            "-text",
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout
                    self.assertIn("CA:TRUE, pathlen:0", root_text)
                    self.assertIn("Certificate Sign", root_text)
                    self.assertIn("CRL Sign", root_text)
                    self.assertIn("Subject Key Identifier", root_text)
                    self.assertIn("CA:FALSE", leaf_text)
                    self.assertIn("Digital Signature", leaf_text)
                    self.assertIn("Subject Key Identifier", leaf_text)
                    self.assertIn("Authority Key Identifier", leaf_text)
                    for input_path, output_path in (
                        (root_path, root_pem),
                        (leaf_path, leaf_pem),
                    ):
                        subprocess.run(
                            [
                                openssl,
                                "x509",
                                "-inform",
                                "DER",
                                "-in",
                                str(input_path),
                                "-out",
                                str(output_path),
                            ],
                            check=True,
                            capture_output=True,
                        )
                    verified = subprocess.run(
                        [
                            openssl,
                            "verify",
                            "-CAfile",
                            str(root_pem),
                            str(leaf_pem),
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout
                    self.assertIn("OK", verified)

            crl_path = directory / "pid-mdoc.crl"
            crl_path.write_bytes(foundation.PID_MDOC_CRL_DER)
            crl_text = subprocess.run(
                [
                    openssl,
                    "crl",
                    "-inform",
                    "DER",
                    "-in",
                    str(crl_path),
                    "-noout",
                    "-text",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertIn("X509v3 Authority Key Identifier", crl_text)
            self.assertIn("No Revoked Certificates", crl_text)
            subprocess.run(
                [
                    openssl,
                    "crl",
                    "-inform",
                    "DER",
                    "-in",
                    str(crl_path),
                    "-CAfile",
                    str(directory / "mdoc-root.pem"),
                    "-noout",
                    "-verify",
                ],
                check=True,
                capture_output=True,
            )

    def test_ctr020_readiness_executes_only_the_exact_control_plan(self) -> None:
        plan_path = "packages/testkit/control-plans/synthetic-e2e-v1.json"
        plan_schema_path = (
            "packages/contracts/evidence/implementation-control-plan/v1/schema.json"
        )
        plan_bytes = self.outputs[plan_path]
        plan_schema_bytes = self.outputs[plan_schema_path]
        plan_sha256 = foundation._sha256(plan_bytes)
        plan_schema_sha256 = foundation._sha256(plan_schema_bytes)
        vector = next(
            row
            for row in json.loads(self.outputs[VECTOR_PATH])["vectors"]
            if row["contract_id"] == "CTR-020"
        )
        result = next(
            row
            for row in json.loads(self.outputs[REPORT_PATH])["results"]
            if row["contract_id"] == "CTR-020"
        )
        readiness = next(
            row
            for row in json.loads(self.outputs[READY_PATH])["contracts"]
            if row["contract_id"] == "CTR-020"
        )
        schema_set = next(
            row
            for row in json.loads(
                self.outputs[
                    "packages/testkit/onboarding/manifests/contract-schema-set-v1.json"
                ]
            )["contracts"]
            if row["contract_id"] == "CTR-020"
        )
        self.assertEqual(plan_sha256, vector["control_plan_sha256"])
        self.assertEqual(plan_sha256, vector["fixture_bundle_sha256"])
        self.assertEqual(plan_sha256, result["control_plan_sha256"])
        self.assertEqual(plan_schema_sha256, vector["control_plan_schema_sha256"])
        self.assertEqual(plan_schema_sha256, result["control_plan_schema_sha256"])
        self.assertEqual(plan_schema_sha256, schema_set["schema_sha256"])
        self.assertEqual(f"repo:{plan_path}", readiness["artifact_uri"])
        self.assertEqual(plan_sha256, readiness["artifact_sha256"])
        self.assertEqual(
            f"repo:{plan_schema_path}", readiness["artifact_schema_uri"]
        )
        self.assertEqual(
            plan_schema_sha256, readiness["artifact_schema_sha256"]
        )
        self.assertEqual(
            plan_sha256,
            readiness["portable_test_evidence"]["immutable_fixture_sha256"],
        )

        source = next(
            row
            for row in foundation._contract_sources(REPO)
            if row.contract_id == "CTR-020"
        )
        companion_base = foundation._contract_artifact_dir(source)
        companion_profile = self.outputs[
            f"{companion_base}/contract-profile.json"
        ]
        companion_schema = self.outputs[f"{companion_base}/contract.schema.json"]
        attacks = (
            (
                "companion-contract-material",
                companion_profile,
                companion_schema,
            ),
            (
                "missing-control",
                foundation._jcs(
                    {
                        **json.loads(plan_bytes),
                        "controls": json.loads(plan_bytes)["controls"][:-1],
                    }
                ),
                plan_schema_bytes,
            ),
            (
                "cross-control-oracle",
                self._ctr020_cross_control_plan(plan_bytes),
                plan_schema_bytes,
            ),
            (
                "substituted-schema",
                plan_bytes,
                foundation._pretty(
                    {
                        **json.loads(plan_schema_bytes),
                        "title": "substituted control-plan schema",
                    }
                ),
            ),
        )
        for name, candidate_plan, candidate_schema in attacks:
            with self.subTest(name=name), self.assertRaises(
                foundation.FoundationError
            ):
                foundation._execute_ctr020_control_plan(
                    REPO,
                    source,
                    foundation.PROFILE_SHA256,
                    candidate_plan,
                    candidate_schema,
                )

    def test_control_oracle_rejects_invalid_reorder_operand_after_rebinding(self) -> None:
        spec = deepcopy(foundation.CONTROL_DOMAIN_SPECS["SRV-028-C01"])
        old_patch_sha256 = spec["mutation"]["patch_sha256"]
        spec["mutation"]["canonical_patch"][0]["value"] = "2,1,3"
        patch_document = {
            "operations": spec["mutation"]["canonical_patch"],
            "target_selector": spec["mutation"]["target_selector"],
            "target_source": spec["mutation"]["target_source"],
        }
        new_patch_sha256 = foundation._sha256(foundation._jcs(patch_document))
        spec["mutation"]["patch_sha256"] = new_patch_sha256

        def rebind(node: dict[str, object]) -> None:
            if node.get("patch_sha256") == old_patch_sha256:
                node["patch_sha256"] = new_patch_sha256
            if node.get("op") == "JSON_VALUE_EQUALS" and (
                node.get("source"), node.get("pointer"), node.get("value")
            ) == ("BASE_EVIDENCE", "/events", [2, 1, 3]):
                node["value"] = "2,1,3"
            for child in node.get("args", []):
                rebind(child)
            child = node.get("arg")
            if isinstance(child, dict):
                rebind(child)

        rebind(spec["precondition"])
        rebind(spec["predicate"])
        with self.assertRaisesRegex(RuntimeError, "canonical reorder patch is invalid"):
            foundation._validate_control_domain_spec("SRV-028-C01", spec)

    def test_control_oracle_requires_exact_event_sequence_and_one_transition(self) -> None:
        def event_chain(rows: list[dict[str, object]]) -> list[dict[str, object]]:
            previous = "0" * 64
            events: list[dict[str, object]] = []
            for sequence, fields in enumerate(rows, 1):
                event = {
                    **deepcopy(fields),
                    "previous_event_sha256": previous,
                    "sequence": sequence,
                }
                event["event_sha256"] = foundation._sha256(
                    foundation._jcs(event)
                )
                previous = event["event_sha256"]
                events.append(event)
            return events

        event_spec = foundation.CONTROL_DOMAIN_SPECS["SRV-028-C01"]
        event_sources = foundation.build_definition_self_test_sources(
            event_spec, satisfied=True
        )
        base_evidence = json.loads(event_sources["BASE_EVIDENCE"])
        base_evidence["events"] = event_chain(
            [{"event_type": "INCIDENT_OPENED"} for _ in range(4)]
        )
        mutated_evidence = deepcopy(base_evidence)
        original_events = mutated_evidence["events"]
        mutated_evidence["events"] = [
            original_events[1],
            original_events[0],
            original_events[2],
            original_events[3],
        ]
        del mutated_evidence["events"][3]
        event_sources["BASE_EVIDENCE"] = foundation._jcs(base_evidence)
        event_sources["MUTATED_EVIDENCE"] = foundation._jcs(mutated_evidence)
        event_result = foundation.evaluate_control_sources(
            event_spec, event_sources
        )
        self.assertEqual("FAIL", event_result["derived_outcome"])
        self.assertFalse(event_result["predicate_satisfied"])

        transition_spec = foundation.CONTROL_DOMAIN_SPECS["WAL-001-C01"]
        transition_sources = foundation.build_definition_self_test_sources(
            transition_spec, satisfied=True
        )
        transition_sources["STATE_JOURNAL"] = foundation._jcs(
            {
                "transitions": event_chain(
                    [
                        {
                            "event_type": "STATE_TRANSITION",
                            "from_state": "INSTALLED",
                            "requested_to_state": "ACTIVATION_REJECTED",
                            "to_state": "ACTIVATION_REJECTED",
                        },
                        {
                            "event_type": "STATE_TRANSITION",
                            "from_state": "ACTIVATION_REJECTED",
                            "requested_to_state": "OPERATIONAL",
                            "to_state": "INSTALLED",
                        },
                    ]
                )
            }
        )
        transition_result = foundation.evaluate_control_sources(
            transition_spec, transition_sources
        )
        self.assertEqual("FAIL", transition_result["derived_outcome"])
        self.assertFalse(transition_result["predicate_satisfied"])

    def test_control_oracle_rejects_unknown_effect_kind(self) -> None:
        spec = foundation.CONTROL_DOMAIN_SPECS["WAL-001-C01"]
        sources = foundation.build_definition_self_test_sources(
            spec, satisfied=True
        )
        event = {
            "effect_kind": "ATTACKER_DEFINED_EFFECT",
            "event_type": "SELF_TEST_EVENT",
            "fields": {},
            "previous_event_sha256": "0" * 64,
            "sequence": 1,
        }
        event["event_sha256"] = foundation._sha256(foundation._jcs(event))
        sources["EFFECT_JOURNAL"] = foundation._jcs({"events": [event]})
        result = foundation.evaluate_control_sources(spec, sources)
        self.assertEqual("FAIL", result["derived_outcome"])
        self.assertFalse(result["effect_constraints_satisfied"])

    @staticmethod
    def _ctr020_cross_control_plan(plan_bytes: bytes) -> bytes:
        plan = json.loads(plan_bytes)
        plan["controls"][0]["executable_oracle"] = deepcopy(
            plan["controls"][1]["executable_oracle"]
        )
        return foundation._jcs(plan)

    def test_ctr007_side_effects_and_ctr001_production_claim_are_rejected(self) -> None:
        sources = {row.contract_id: row for row in foundation._contract_sources(REPO)}
        cases = {
            "CTR-001": ["PRODUCTION_OVERCLAIM"],
            "CTR-007": ["ENABLE_EXTERNAL_CALL", "ENABLE_DURABLE_STATE"],
        }
        for contract_id, mutations in cases.items():
            source = sources[contract_id]
            schema = json.loads(
                self.outputs[
                    f"{foundation._contract_artifact_dir(source)}/admission.schema.json"
                ]
            )
            fixture = foundation._contract_admission_fixture(source, foundation.PROFILE_SHA256)
            for mutation in mutations:
                with self.subTest(contract_id=contract_id, mutation=mutation):
                    changed = foundation._mutate_contract_fixture(fixture, mutation, contract_id)
                    with self.assertRaises(foundation.FoundationError):
                        foundation._validate_schema_instance(changed, schema)

    def test_policy_is_minimised_and_never_promotes_itself(self) -> None:
        policy = json.loads(self.outputs["packages/policy-model/onboarding/v1/policy.json"])
        age = next(row for row in policy["relying_party_policies"] if row["use_case_id"] == "RP-SYN-AGE-CHECK")
        self.assertEqual(["age_over_18"], age["allowed_attributes"])
        self.assertEqual("PROHIBITED", policy["admission"]["production_use"])
        self.assertEqual("PROHIBITED", policy["admission"]["compliance_claim"])

    def test_negative_mutations_are_detectable(self) -> None:
        plan = json.loads(self.outputs["packages/testkit/control-plans/synthetic-e2e-v1.json"])
        duplicate = deepcopy(plan)
        duplicate["controls"][-1] = duplicate["controls"][0]
        self.assertNotEqual(146, len({row["control_id"] for row in duplicate["controls"]}))
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_control_plan_semantics(REPO, duplicate)
        missing = deepcopy(plan)
        missing["controls"].pop()
        self.assertNotEqual(146, len(missing["controls"]))
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_control_plan_semantics(REPO, missing)
        stale = deepcopy(plan)
        stale["controls"][0]["canonical_input_set_digest"] = "0" * 64
        self.assertNotEqual(plan["canonical_input_set_digest"], stale["controls"][0]["canonical_input_set_digest"])
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_control_plan_semantics(REPO, stale)

    def test_cross_profile_and_production_overclaim_are_detectable(self) -> None:
        readiness = json.loads(self.outputs["packages/contracts/readiness/synthetic-e2e-v1.json"])
        readiness["profile_id"] = "cross-profile"
        self.assertNotEqual(foundation.PROFILE_ID, readiness["profile_id"])
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, readiness, self.outputs, self.outputs
            )
        policy = json.loads(self.outputs["packages/policy-model/onboarding/v1/policy.json"])
        policy["admission"]["production_use"] = "ALLOWED"
        self.assertNotEqual("PROHIBITED", policy["admission"]["production_use"])
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_policy_semantics(REPO, policy)

    def test_synthetic_assurance_labels_do_not_create_real_assurance_claims(self) -> None:
        for value in ("NONE", "PROHIBITED", "SYNTHETIC_ONLY"):
            with self.subTest(value=value):
                foundation._reject_synthetic_overclaims(
                    {"payload": {"assurance_claim": value}}
                )
        for value in ("LOA_HIGH", "CERTIFIED", "ALLOWED"):
            with self.subTest(value=value):
                with self.assertRaises(foundation.FoundationError):
                    foundation._reject_synthetic_overclaims(
                        {"payload": {"assurance_claim": value}}
                    )

    def test_nested_extras_and_all_readiness_model_drift_are_rejected(self) -> None:
        readiness = json.loads(self.outputs[READY_PATH])
        nested = deepcopy(readiness)
        nested["contracts"][0]["portable_test_evidence"]["unapproved_claim"] = "ALLOWED"
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, nested, self.outputs, self.outputs
            )
        for field, value in [
            ("schema_version", "1.0.1"),
            ("execution_overlay", "OTHER_OVERLAY"),
            ("source_base_commit", "f" * 40),
            ("profile_id", "other-profile"),
            ("profile_sha256", "f" * 64),
            ("canonical_input_set_digest", "f" * 64),
        ]:
            with self.subTest(field=field):
                drift = deepcopy(readiness)
                drift[field] = value
                with self.assertRaises(foundation.FoundationError):
                    foundation._validate_readiness_semantics_against_canonical(
                        REPO, drift, self.outputs, self.outputs
                    )

    def test_duplicate_missing_and_unknown_contract_ids_are_rejected_everywhere(self) -> None:
        readiness = json.loads(self.outputs[READY_PATH])
        for collection_path, collection_key in [
            (READY_PATH, "contracts"),
            (VECTOR_PATH, "vectors"),
            (REPORT_PATH, "results"),
        ]:
            for mutation in ("duplicate", "missing", "unknown"):
                with self.subTest(collection=collection_key, mutation=mutation):
                    changed_outputs = dict(self.outputs)
                    collection = json.loads(changed_outputs[collection_path])
                    rows = collection[collection_key]
                    if mutation == "duplicate":
                        rows[1]["contract_id"] = rows[0]["contract_id"]
                    elif mutation == "missing":
                        rows.pop()
                    else:
                        rows[0]["contract_id"] = "CTR-999"
                    if collection_path == READY_PATH:
                        candidate_readiness = collection
                    else:
                        candidate_readiness = readiness
                        changed_outputs[collection_path] = foundation._jcs(collection)
                    with self.assertRaises(foundation.FoundationError):
                        foundation._validate_readiness_semantics_against_canonical(
                            REPO, candidate_readiness, self.outputs, changed_outputs
                        )

    def test_cross_run_and_placeholder_are_semantically_rejected(self) -> None:
        traces = json.loads(self.outputs["packages/testkit/onboarding/reference-traces/deterministic-run-vectors-v1.json"])
        traces["traces"][0]["linked_object_run_ids"][1] = traces["traces"][1]["run_id"]
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_run_trace_semantics(traces)
        readiness = json.loads(self.outputs["packages/contracts/readiness/synthetic-e2e-v1.json"])
        readiness["contracts"][0]["artifact_sha256"] = "PENDING"
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, readiness, self.outputs, self.outputs
            )
        with self.assertRaises(foundation.FoundationError):
            foundation._reject_placeholder_digests(readiness)

    def test_placeholder_zero_and_non_lowercase_digests_are_rejected(self) -> None:
        for value in ["PENDING", "pending", "TODO", "todo", "TBD", "tbd", "0" * 64, "A" * 64]:
            with self.subTest(value=value[:12]):
                with self.assertRaises(foundation.FoundationError):
                    foundation._reject_placeholder_digests({"artifact_sha256": value})

    def test_duplicate_run_ids_and_extra_claims_are_rejected(self) -> None:
        traces = json.loads(
            self.outputs["packages/testkit/onboarding/reference-traces/deterministic-run-vectors-v1.json"]
        )
        duplicate = deepcopy(traces)
        duplicate["traces"][1]["run_id"] = duplicate["traces"][0]["run_id"]
        duplicate["traces"][1]["linked_object_run_ids"] = [duplicate["traces"][0]["run_id"]] * 2
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_run_trace_semantics(duplicate)
        extra = deepcopy(traces)
        extra["traces"][0]["production_claim"] = True
        with self.assertRaises(foundation.FoundationError):
            foundation.validate_run_trace_semantics(extra)
        with self.assertRaises(foundation.FoundationError):
            foundation._reject_synthetic_overclaims(
                {"outer": {"inner": {"qualified_service_claim": "ALLOWED"}}}
            )

    def test_coherent_vector_oracle_substitution_is_rejected(self) -> None:
        changed_outputs = dict(self.outputs)
        vectors = json.loads(changed_outputs[VECTOR_PATH])
        report = json.loads(changed_outputs[REPORT_PATH])
        readiness = json.loads(changed_outputs[READY_PATH])
        vector = next(row for row in vectors["vectors"] if row["contract_id"] == "CTR-001")
        case = next(
            row for row in vector["cases"]
            if row["category"] == "PRODUCTION_OVERCLAIM"
        )
        case["expected_validation"] = "ACCEPT"
        case["observed_validation"] = "ACCEPT"
        _rebind_vectors_report_and_readiness(changed_outputs, vectors, report, readiness)
        result = next(row for row in report["results"] if row["contract_id"] == "CTR-001")
        evidence = next(row for row in readiness["contracts"] if row["contract_id"] == "CTR-001")[
            "portable_test_evidence"
        ]
        self.assertEqual(foundation._sha256(foundation._jcs(vector)), result["vector_sha256"])
        self.assertEqual(result["vector_sha256"], evidence["immutable_vector_sha256"])
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, readiness, self.outputs, changed_outputs
            )

    def test_coherent_weakened_schema_and_adjacent_digests_are_rejected(self) -> None:
        changed_outputs = dict(self.outputs)
        vectors = json.loads(changed_outputs[VECTOR_PATH])
        report = json.loads(changed_outputs[REPORT_PATH])
        readiness = json.loads(changed_outputs[READY_PATH])
        vector = next(row for row in vectors["vectors"] if row["contract_id"] == "CTR-001")
        result = next(row for row in report["results"] if row["contract_id"] == "CTR-001")
        ready_row = next(row for row in readiness["contracts"] if row["contract_id"] == "CTR-001")
        profile_path = ready_row["artifact_uri"].removeprefix("repo:")
        profile = json.loads(changed_outputs[profile_path])
        schema_path = profile["artifacts"]["wire_schema"]["path"]
        schema = json.loads(changed_outputs[schema_path])
        schema["properties"]["production_claim"] = {"type": "boolean"}
        for branch in schema["oneOf"]:
            branch["properties"]["production_claim"] = {"type": "boolean"}
        foundation._validate_schema_definition(schema)
        source = next(
            row for row in foundation._contract_sources(REPO)
            if row.contract_id == "CTR-001"
        )
        admitted_overclaim = foundation._contract_wire_fixture(
            source, foundation.PROFILE_SHA256
        )
        admitted_overclaim["production_claim"] = True
        foundation._validate_schema_instance(admitted_overclaim, schema)
        schema_bytes = foundation._pretty(schema)
        schema_sha = foundation._sha256(schema_bytes)
        changed_outputs[schema_path] = schema_bytes
        profile["artifacts"]["wire_schema"]["sha256"] = schema_sha
        profile_bytes = foundation._jcs(profile)
        profile_sha = foundation._sha256(profile_bytes)
        changed_outputs[profile_path] = profile_bytes
        vector["wire_schema_sha256"] = schema_sha
        vector["profile_binding_sha256"] = profile_sha
        case = next(
            row for row in vector["cases"]
            if row["category"] == "PRODUCTION_OVERCLAIM"
        )
        case["expected_validation"] = "ACCEPT"
        case["observed_validation"] = "ACCEPT"
        result["wire_schema_sha256"] = schema_sha
        result["profile_binding_sha256"] = profile_sha
        ready_row["artifact_sha256"] = profile_sha
        schema_set_path = (
            "packages/testkit/onboarding/manifests/contract-schema-set-v1.json"
        )
        schema_set = json.loads(changed_outputs[schema_set_path])
        schema_set_row = next(
            row for row in schema_set["contracts"] if row["contract_id"] == "CTR-001"
        )
        schema_set_row["schema_sha256"] = schema_sha
        changed_outputs[schema_set_path] = foundation._jcs(schema_set)
        _rebind_vectors_report_and_readiness(changed_outputs, vectors, report, readiness)
        self.assertEqual(schema_sha, profile["artifacts"]["wire_schema"]["sha256"])
        self.assertEqual(schema_sha, vector["wire_schema_sha256"])
        self.assertEqual(schema_sha, result["wire_schema_sha256"])
        self.assertEqual(profile_sha, vector["profile_binding_sha256"])
        self.assertEqual(profile_sha, ready_row["artifact_sha256"])
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, readiness, self.outputs, changed_outputs
            )

    def test_report_vector_mismatch_is_rejected_after_report_rebinding(self) -> None:
        changed_outputs = dict(self.outputs)
        report = json.loads(changed_outputs[REPORT_PATH])
        readiness = json.loads(changed_outputs[READY_PATH])
        report["results"][0]["vector_sha256"] = "f" * 64
        report_bytes = foundation._jcs(report)
        report_sha = foundation._sha256(report_bytes)
        results_by_id = {row["contract_id"]: row for row in report["results"]}
        for row in readiness["contracts"]:
            evidence = row["portable_test_evidence"]
            evidence["immutable_report_sha256"] = report_sha
            evidence["immutable_result_row_sha256"] = foundation._sha256(
                foundation._jcs(results_by_id[row["contract_id"]])
            )
        changed_outputs[REPORT_PATH] = report_bytes
        changed_outputs[READY_PATH] = foundation._jcs(readiness)
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_readiness_semantics_against_canonical(
                REPO, readiness, self.outputs, changed_outputs
            )

    def test_caller_supplied_output_map_cannot_replace_the_canonical_oracle(self) -> None:
        mutations: list[tuple[str, object]] = []

        policy_schema_path = "packages/policy-model/onboarding/v1/policy.schema.json"
        policy_schema = json.loads(self.outputs[policy_schema_path])
        policy_schema["properties"]["admission"]["properties"]["production_use"] = {"type": "string"}
        mutations.append((policy_schema_path, foundation._pretty(policy_schema)))

        readiness_schema_path = "packages/contracts/readiness/contract-readiness/v1/schema.json"
        readiness_schema = json.loads(self.outputs[readiness_schema_path])
        readiness_schema["properties"]["profile_id"] = {"type": "string"}
        mutations.append((readiness_schema_path, foundation._pretty(readiness_schema)))

        control_vectors_path = "packages/testkit/onboarding/reference-traces/control-plan-vectors-v1.json"
        control_vectors = json.loads(self.outputs[control_vectors_path])
        control_vectors["vectors"][0]["positive"] = "SUBSTITUTED_BUT_SCHEMA_VALID"
        mutations.append((control_vectors_path, foundation._jcs(control_vectors)))

        reproducibility_path = "packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json"
        reproducibility = json.loads(self.outputs[reproducibility_path])
        reproducibility["outputs"][0]["sha256"] = "f" * 64
        mutations.append((reproducibility_path, foundation._jcs(reproducibility)))

        schema_set_path = "packages/testkit/onboarding/manifests/contract-schema-set-v1.json"
        schema_set = json.loads(self.outputs[schema_set_path])
        schema_set["contracts"][1]["contract_id"] = schema_set["contracts"][0]["contract_id"]
        mutations.append((schema_set_path, foundation._jcs(schema_set)))

        for path, data in mutations:
            with self.subTest(path=path):
                changed = dict(self.outputs)
                changed[path] = data
                with self.assertRaises(foundation.FoundationError):
                    foundation._validate_foundation_outputs_against_canonical(
                        REPO, self.outputs, changed
                    )

    def test_candidate_contract_results_are_immutable_and_complete(self) -> None:
        report_path = "packages/testkit/onboarding/reference-traces/contract-readiness-candidate-results-v1.json"
        report = json.loads(self.outputs[report_path])
        self.assertEqual([f"CTR-{number:03d}" for number in range(1, 45)], [row["contract_id"] for row in report["results"]])
        self.assertTrue(
            all(
                row["outcome"]
                == (
                    "READINESS_VALIDATED"
                    if row["contract_id"] == "CTR-020"
                    else "PASS"
                )
                for row in report["results"]
            )
        )

    def test_identifier_and_challenge_boundaries_are_executable(self) -> None:
        source = next(
            row for row in foundation._contract_sources(REPO)
            if row.contract_id == "CTR-001"
        )
        spec = foundation._contract_spec(source)
        message_index = next(
            index for index, row in enumerate(spec["messages"])
            if row["name"] == "activate_unit"
        )
        schema = foundation._contract_schema(source, foundation.PROFILE_SHA256)
        fixture = foundation._contract_wire_fixture(
            source, foundation.PROFILE_SHA256, message_index
        )
        foundation._validate_schema_instance(fixture, schema)
        foundation._validate_contract_semantics(
            source, foundation.PROFILE_SHA256, "WIRE", fixture
        )
        for bad_identifier in ["A" * 21, "A" * 23, "A" * 21 + "=", "B" * 22]:
            with self.subTest(identifier=bad_identifier):
                changed = deepcopy(fixture)
                changed["binding"]["request_id"] = bad_identifier
                with self.assertRaises(foundation.FoundationError):
                    foundation._validate_schema_instance(changed, schema)
                    foundation._validate_contract_semantics(
                        source, foundation.PROFILE_SHA256, "WIRE", changed
                    )
        collision = deepcopy(fixture)
        collision["message_id"] = collision["binding"]["request_id"]
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_contract_semantics(
                source, foundation.PROFILE_SHA256, "WIRE", collision
            )
        for bad_challenge in ["A" * 42, "A" * 44, "A" * 42 + "=", "A" * 42 + "B"]:
            with self.subTest(challenge=bad_challenge):
                changed = deepcopy(fixture)
                changed["payload"]["user_control_challenge"] = bad_challenge
                with self.assertRaises(foundation.FoundationError):
                    foundation._validate_schema_instance(changed, schema)
                    foundation._validate_contract_semantics(
                        source, foundation.PROFILE_SHA256, "WIRE", changed
                    )

    def test_active_local_profile_closes_fifteen_physical_resources(self) -> None:
        resource_path = (
            "packages/testkit/onboarding/manifests/"
            "active-local-profile-reference-resource-set-v1.json"
        )
        manifest_path = (
            "packages/testkit/onboarding/manifests/active-local-profile-reference-v1.json"
        )
        graph_path = (
            "packages/testkit/onboarding/manifests/"
            "active-local-profile-reference-dependency-graph-v1.json"
        )
        regression_path = (
            "packages/testkit/onboarding/reference-traces/"
            "active-local-profile-reference-regression-v1.json"
        )
        resources = json.loads(self.outputs[resource_path])
        manifest = json.loads(self.outputs[manifest_path])
        graph = json.loads(self.outputs[graph_path])
        regression = json.loads(self.outputs[regression_path])
        rows = resources["resources"]
        self.assertEqual(15, len(rows))
        self.assertEqual(15, len({row["artifact_id"] for row in rows}))
        self.assertEqual(15, len({row["resource_path"] for row in rows}))
        self.assertNotIn("content_base64", json.dumps(resources, sort_keys=True))
        self.assertEqual(
            {
                "GENERATED_G1_CANDIDATE": 7,
                "G1_REFERENCE_RELEASE_INPUT_FIXTURE": 7,
                "STATIC_G1_CANDIDATE": 1,
            },
            {
                role: sum(row["byte_role"] == role for row in rows)
                for role in {row["byte_role"] for row in rows}
            },
        )
        for row in rows:
            self.assertIn(row["resource_path"], self.outputs)
            self.assertEqual(
                foundation._sha256(self.outputs[row["resource_path"]]),
                row["sha256"],
            )
        foundation._validate_active_local_profile_manifest(manifest)
        foundation._validate_active_local_profile_resource_set(
            REPO,
            resources,
            manifest,
            self.outputs,
            foundation.PROFILE_SHA256,
        )
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "ACTIVE_LOCAL_PROFILE_RELEASE_ADMISSION_REFERENCE_RESOURCE",
        ):
            foundation._validate_active_local_profile_resource_set(
                REPO,
                resources,
                manifest,
                self.outputs,
                foundation.PROFILE_SHA256,
                release_admission=True,
            )
        foundation._validate_active_local_profile_dependency_graph(graph)
        self.assertEqual(35, len(regression["cases"]))
        self.assertEqual(16, len({row["category"] for row in regression["cases"]}))
        self.assertTrue(all(row["result"] == "PASS" for row in regression["cases"]))
        self.assertTrue(
            all(
                row["expected_error"] == row["observed_error"]
                for row in regression["cases"]
            )
        )

    def test_active_local_profile_is_derived_from_canonical_yaml(self) -> None:
        canonical = foundation._read(REPO, foundation.PROFILE_PATH)
        projection = foundation._active_local_profile_source_projection(canonical)
        foundation._validate_active_local_profile_source_projection(projection)

        source_drift = canonical.replace(
            "Person identification data — synthetic test".encode(),
            "Coherently substituted display text".encode(),
            1,
        )
        self.assertNotEqual(canonical, source_drift)
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "ACTIVE_LOCAL_PROFILE_CANONICAL_CREDENTIAL_MISMATCH",
        ):
            foundation._validate_active_local_profile_source_projection(
                foundation._active_local_profile_source_projection(source_drift)
            )

        substituted_credentials = deepcopy(
            foundation.ACTIVE_LOCAL_PROFILE_CREDENTIALS
        )
        substituted_credentials[0]["display_name_en"] = (
            "Coherently substituted display text"
        )
        with patch.object(
            foundation,
            "ACTIVE_LOCAL_PROFILE_CREDENTIALS",
            substituted_credentials,
        ):
            with self.assertRaisesRegex(
                foundation.FoundationError,
                "ACTIVE_LOCAL_PROFILE_CANONICAL_CREDENTIAL_MISMATCH",
            ):
                foundation._assert_active_local_profile_source_projection(REPO)

        parent_drift = canonical.replace(
            b"project_wire_formats:\n", b"wrong_wire_formats:\n", 1
        )
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "ACTIVE_LOCAL_PROFILE_CANONICAL_KEY_CARDINALITY",
        ):
            foundation._active_local_profile_source_projection(parent_drift)

        digest_source_drift = canonical.replace(
            b"EXACT_EMBEDDED_44_CONTRACT_SCHEMA_SET_BYTES",
            b"EXACT_FAKE_BYTES",
            1,
        )
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "ACTIVE_LOCAL_PROFILE_CANONICAL_ARTIFACT_MISMATCH",
        ):
            foundation._validate_active_local_profile_source_projection(
                foundation._active_local_profile_source_projection(
                    digest_source_drift
                )
            )

        rp_schema_drift = canonical.replace(
            b"      - use_case_id\n      - rp_id\n",
            b"      - use_case_id\n      - substituted_rp_id\n",
            1,
        )
        self.assertNotEqual(canonical, rp_schema_drift)
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "ACTIVE_LOCAL_PROFILE_CANONICAL_RP_MISMATCH",
        ):
            foundation._validate_active_local_profile_source_projection(
                foundation._active_local_profile_source_projection(rp_schema_drift)
            )

    def test_active_contract_schema_set_is_exact_canonical_projection(self) -> None:
        path = "packages/testkit/onboarding/manifests/contract-schema-set-v1.json"
        schema_set = json.loads(self.outputs[path])
        self.assertEqual(
            {"schema_version", "profile_id", "execution_overlay", "contracts"},
            set(schema_set),
        )
        self.assertEqual(
            [f"CTR-{number:03d}" for number in range(1, 45)],
            [row["contract_id"] for row in schema_set["contracts"]],
        )
        for row in schema_set["contracts"]:
            self.assertEqual(
                {
                    "contract_id", "active_profile_invoked", "schema_media_type",
                    "schema_sha256",
                },
                set(row),
            )
        foundation._validate_contract_schema_set(
            schema_set, foundation._contract_sources(REPO), self.outputs
        )

    def test_installed_policy_loader_accepts_exact_trusted_members(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-success-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            loaded = self._load_installed_policy_set(
                installed_repo, manifest_bytes
            )
        expected = {
            member["path"]: self.outputs[member["path"]]
            for member in manifest["members"]
        }
        self.assertEqual(expected, loaded)

    def test_installed_policy_loader_rejects_malformed_bytes_and_shape(
        self,
    ) -> None:
        attacks = (
            (
                "malformed-utf8",
                b"\xff",
                "POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID",
            ),
            (
                "malformed-json",
                b"{",
                "POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID",
            ),
            (
                "non-object-shape",
                foundation._jcs([]),
                "POLICY_SET_MANIFEST_STRUCTURE_INVALID",
            ),
        )
        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-malformed-"
        ) as temp:
            installed_repo = Path(temp)
            for name, manifest_bytes, expected_error in attacks:
                with self.subTest(name=name):
                    self._assert_installed_policy_set_rejected(
                        installed_repo,
                        manifest_bytes,
                        expected_error,
                    )

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-invalid-root-"
        ) as temp:
            missing_repo = Path(temp) / "missing"
            manifest_bytes = self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
            with patch.object(
                foundation,
                "_policy_models",
                side_effect=AssertionError("repo accessed before root validation"),
            ):
                with self.assertRaises(foundation.FoundationError) as raised:
                    foundation.load_installed_policy_set_members(
                        manifest_bytes,
                        repo=missing_repo,
                        trusted_policy_set_manifest_sha256=foundation._sha256(
                            manifest_bytes
                        ),
                    )
            self.assertEqual(
                "POLICY_SET_REPOSITORY_ROOT_INVALID", str(raised.exception)
            )

    def test_installed_policy_loader_rejects_manifest_path_and_identity_attacks(
        self,
    ) -> None:
        canonical = json.loads(
            self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
        )
        attacks: list[tuple[str, dict[str, object]]] = []

        absolute_path = deepcopy(canonical)
        absolute_path["members"][0]["path"] = "/tmp/escaped-policy-member.json"
        attacks.append(("absolute-path", absolute_path))

        traversal_path = deepcopy(canonical)
        traversal_path["members"][0]["path"] = "../escaped-policy-member.json"
        attacks.append(("traversal-path", traversal_path))

        duplicate_identity = deepcopy(canonical)
        duplicate_identity["members"][1] = deepcopy(
            duplicate_identity["members"][0]
        )
        attacks.append(("duplicate-member-identity", duplicate_identity))

        missing_identity = deepcopy(canonical)
        missing_identity["members"].pop()
        attacks.append(("missing-member-identity", missing_identity))

        substituted_identity = deepcopy(canonical)
        substituted_identity["members"][0]["member_id"] = (
            "ATTACKER_SUBSTITUTED_MEMBER"
        )
        attacks.append(("substituted-member-identity", substituted_identity))

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-manifest-attack-"
        ) as temp:
            installed_repo = Path(temp)
            for name, manifest in attacks:
                with self.subTest(name=name):
                    self._assert_installed_policy_set_rejected(
                        installed_repo,
                        foundation._jcs(manifest),
                        "POLICY_SET_MANIFEST_STRUCTURE_INVALID",
                    )

    def test_installed_policy_loader_rejects_digest_and_file_substitution(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-digest-"
        ) as temp:
            installed_repo = Path(temp)
            _, manifest = self._materialize_installed_policy_set(installed_repo)
            manifest["members"][0]["sha256"] = "0" * 64
            self._assert_installed_policy_set_rejected(
                installed_repo,
                foundation._jcs(manifest),
                "POLICY_SET_MEMBER_DIGEST_MISMATCH",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-file-substitution-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            first_path = installed_repo / manifest["members"][0]["path"]
            first_path.write_bytes(b"attacker-substituted-policy-member")
            self._assert_installed_policy_set_rejected(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_DIGEST_MISMATCH",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-missing-file-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            (installed_repo / manifest["members"][0]["path"]).unlink()
            self._assert_installed_policy_set_rejected(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_FILE_MISSING",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-trust-anchor-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes = self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
            self._assert_installed_policy_set_rejected(
                installed_repo,
                manifest_bytes,
                "POLICY_COMPATIBILITY_TRUST_ANCHOR_MISMATCH",
                trusted_digest="0" * 64,
            )

    def test_installed_policy_loader_rejects_symlink_and_escape(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-direct-symlink-"
        ) as temp:
            base = Path(temp)
            installed_repo = base / "installed"
            installed_repo.mkdir()
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            member_path = installed_repo / manifest["members"][0]["path"]
            outside_member = base / "outside-member"
            outside_member.write_bytes(member_path.read_bytes())
            member_path.unlink()
            member_path.symlink_to(outside_member)
            self._assert_installed_policy_set_rejected(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_FILE_IDENTITY_MISMATCH",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-installed-policy-ancestor-symlink-"
        ) as temp:
            base = Path(temp)
            outside_repo = base / "outside"
            outside_repo.mkdir()
            manifest_bytes, _ = self._materialize_installed_policy_set(
                outside_repo
            )
            installed_repo = base / "installed"
            installed_repo.mkdir()
            (installed_repo / "packages").symlink_to(
                outside_repo / "packages", target_is_directory=True
            )
            self._assert_installed_policy_set_rejected(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_FILE_IDENTITY_MISMATCH",
            )

    def test_compiled_policy_resources_are_manifest_bound_and_not_resolved(self) -> None:
        policy = json.loads(
            self.outputs["packages/policy-model/onboarding/v1/policy.json"]
        )
        policy_set_manifest = json.loads(
            self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
        )
        manifest_by_id = {row["model_id"]: row for row in policy["model_manifest"]}
        self.assertEqual(len(policy_set_manifest["members"]), len(manifest_by_id))
        self.assertEqual(
            foundation._sha256(self.outputs[foundation.POLICY_SET_MANIFEST_PATH]),
            policy["model_manifest_digest"],
        )
        for artifact_id, path in foundation.ACTIVE_LOCAL_PROFILE_COMPILED_PATHS.items():
            with self.subTest(artifact_id=artifact_id):
                compiled = json.loads(self.outputs[path])
                self.assertEqual("PROHIBITED", compiled["runtime_resolution"])
                row = manifest_by_id[f"COMPILED_{artifact_id}"]
                self.assertEqual(path, row["path"])
                self.assertEqual(foundation._sha256(self.outputs[path]), row["sha256"])

    def test_policy_migration_is_bound_to_independent_trust_anchors(self) -> None:
        migration_path = (
            "packages/policy-model/compatibility/v1/policy-migration.json"
        )
        schema_path = (
            "packages/policy-model/compatibility/v1/policy-migration.schema.json"
        )
        migration = json.loads(self.outputs[migration_path])
        schema = json.loads(self.outputs[schema_path])
        manifest_sha256 = foundation._sha256(
            self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
        )
        operations_sha256 = foundation._sha256(
            self.outputs[foundation.POLICY_COMPATIBILITY_OPERATIONS_PATH]
        )
        foundation._validate_schema_instance(migration, schema)
        foundation._validate_policy_migration(
            migration, manifest_sha256, operations_sha256
        )
        rebound_manifest = deepcopy(migration)
        rebound_manifest["source_manifest_sha256"] = "0" * 64
        rebound_manifest["target_manifest_sha256"] = "0" * 64
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_policy_migration(
                rebound_manifest, manifest_sha256, operations_sha256
            )
        rebound_operations = deepcopy(migration)
        rebound_operations["operations_contract_sha256"] = "1" * 64
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_policy_migration(
                rebound_operations, manifest_sha256, operations_sha256
            )

    def test_package_compatibility_runtime_executes_every_public_operation(self) -> None:
        operations = json.loads(
            self.outputs[foundation.POLICY_COMPATIBILITY_OPERATIONS_PATH]
        )
        self.assertEqual(
            foundation.POLICY_COMPATIBILITY_RUNTIME_PATH,
            operations["runtime_helper_path"],
        )
        self.assertEqual(
            "execute_policy_compatibility_operation",
            operations["runtime_api"],
        )
        manifest_bytes = self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
        manifest = json.loads(manifest_bytes)
        runtime_member = next(
            row
            for row in manifest["members"]
            if row["member_id"] == "POLICY_COMPATIBILITY_RUNTIME_HELPER"
        )
        self.assertEqual(
            foundation.POLICY_COMPATIBILITY_RUNTIME_PATH,
            runtime_member["path"],
        )
        self.assertEqual("text/x-python", runtime_member["media_type"])
        runtime_source = self.outputs[foundation.POLICY_COMPATIBILITY_RUNTIME_PATH]
        self.assertEqual(
            foundation._policy_compatibility_runtime_source(), runtime_source
        )
        namespace: dict[str, object] = {
            "__name__": "bgow_policy_compatibility_runtime_test",
        }
        exec(
            compile(
                runtime_source.decode("utf-8"),
                foundation.POLICY_COMPATIBILITY_RUNTIME_PATH,
                "exec",
            ),
            namespace,
        )
        execute = namespace["execute_policy_compatibility_operation"]
        self.assertTrue(callable(execute))
        self.assertNotIn(b"importlib", runtime_source)
        self.assertNotIn(b"_load_engine", runtime_source)
        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-operations-"
        ) as temp:
            installed_repo = Path(temp)
            self._materialize_installed_policy_set(installed_repo)
            trusted_digest = foundation._sha256(manifest_bytes)
            common = {
                "candidate_manifest_bytes": manifest_bytes,
                "repo": installed_repo,
                "trusted_policy_set_manifest_sha256": trusted_digest,
            }
            validation = execute("VALIDATE_MANIFEST", **common)
            classification = execute("CLASSIFY", **common)
            identity = execute(
                "VERIFY_IDENTITY",
                baseline_manifest_bytes=manifest_bytes,
                **common,
            )
            migrated = execute(
                "MIGRATE",
                baseline_manifest_bytes=manifest_bytes,
                explicit_migration=True,
                **common,
            )
            round_trip = execute(
                "VERIFY_ROUND_TRIP",
                baseline_manifest_bytes=manifest_bytes,
                explicit_migration=True,
                migrated_manifest_bytes=migrated["output_manifest_bytes"],
                **common,
            )
            self.assertEqual("VALID", validation["result"])
            self.assertEqual("PASS_INITIAL_MAJOR", classification["result"])
            self.assertEqual("BYTE_IDENTICAL", identity["result"])
            self.assertEqual(manifest_bytes, migrated["output_manifest_bytes"])
            self.assertEqual(
                manifest_bytes, round_trip["restored_manifest_bytes"]
            )

    def test_package_compatibility_runtime_rejects_installed_set_attacks(self) -> None:
        runtime_source = self.outputs[foundation.POLICY_COMPATIBILITY_RUNTIME_PATH]
        namespace: dict[str, object] = {
            "__name__": "bgow_policy_compatibility_runtime_attack_test",
        }
        exec(
            compile(
                runtime_source.decode("utf-8"),
                foundation.POLICY_COMPATIBILITY_RUNTIME_PATH,
                "exec",
            ),
            namespace,
        )
        execute = namespace["execute_policy_compatibility_operation"]

        def assert_runtime_rejects(
            installed_repo: Path,
            manifest_bytes: bytes,
            expected_error: str,
        ) -> None:
            with self.assertRaises(RuntimeError) as raised:
                execute(
                    "VALIDATE_MANIFEST",
                    candidate_manifest_bytes=manifest_bytes,
                    repo=installed_repo,
                    trusted_policy_set_manifest_sha256=foundation._sha256(
                        manifest_bytes
                    ),
                )
            self.assertEqual(expected_error, str(raised.exception))

        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-caller-code-"
        ) as temp:
            installed_repo = Path(temp)
            attacker_module = installed_repo / "scripts/contracts/foundation.py"
            attacker_module.parent.mkdir(parents=True)
            marker = installed_repo / "attacker-module-executed"
            attacker_module.write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('executed')\n",
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as malformed:
                execute(
                    "VALIDATE_MANIFEST",
                    candidate_manifest_bytes=b"\xff",
                    repo=installed_repo,
                    trusted_policy_set_manifest_sha256=foundation._sha256(b"\xff"),
                )
            self.assertEqual(
                "POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID",
                str(malformed.exception),
            )
            with self.assertRaises(RuntimeError) as untrusted:
                execute(
                    "VALIDATE_MANIFEST",
                    candidate_manifest_bytes=self.outputs[
                        foundation.POLICY_SET_MANIFEST_PATH
                    ],
                    repo=installed_repo,
                    trusted_policy_set_manifest_sha256="0" * 64,
                )
            self.assertEqual(
                "POLICY_COMPATIBILITY_TRUST_ANCHOR_MISMATCH",
                str(untrusted.exception),
            )
            self.assertFalse(marker.exists())

        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-malformed-"
        ) as temp:
            for name, malformed in (("utf8", b"\xff"), ("json", b"{")):
                with self.subTest(name=name):
                    assert_runtime_rejects(
                        Path(temp),
                        malformed,
                        "POLICY_COMPATIBILITY_MANIFEST_BYTES_INVALID",
                    )

        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-traversal-"
        ) as temp:
            installed_repo = Path(temp)
            manifest = json.loads(
                self.outputs[foundation.POLICY_SET_MANIFEST_PATH]
            )
            manifest["members"][0]["path"] = "../escaped-policy-member.json"
            assert_runtime_rejects(
                installed_repo,
                foundation._jcs(manifest),
                "POLICY_SET_MEMBER_BINDING_MISMATCH",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-missing-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            (installed_repo / manifest["members"][0]["path"]).unlink()
            assert_runtime_rejects(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_FILE_MISSING",
            )

        with tempfile.TemporaryDirectory(
            prefix="bgow-runtime-policy-substitution-"
        ) as temp:
            installed_repo = Path(temp)
            manifest_bytes, manifest = self._materialize_installed_policy_set(
                installed_repo
            )
            (installed_repo / manifest["members"][0]["path"]).write_bytes(
                b"substituted-runtime-policy-member"
            )
            assert_runtime_rejects(
                installed_repo,
                manifest_bytes,
                "POLICY_SET_MEMBER_DIGEST_MISMATCH",
            )

    def test_schema_metadata_handles_are_d2_and_d4_is_not_lexical(self) -> None:
        field_model = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/data-fields.json"
            ]
        )
        by_id = {row["field_id"]: row for row in field_model["records"]}
        expected_d2 = {
            "CTR-036#WIRE#secret_lease#/payload/plaintext_export",
            "CTR-036#WIRE#secret_lease#/payload/secret_id",
            "CTR-043#WIRE#device_key_operation#/payload/key_handle",
            "CTR-043#WIRE#reader_auth_operation#/payload/reader_key_handle",
        }
        self.assertTrue(expected_d2.issubset(by_id))
        for field_id in sorted(expected_d2):
            with self.subTest(field_id=field_id):
                self.assertEqual(["D2"], by_id[field_id]["classification"])
                self.assertEqual(
                    "FC-IDENTIFIER-RECEIPT-PUBLICKEY-D2",
                    by_id[field_id]["classification_rule_id"],
                )
        self.assertFalse(
            any("D4" in row["classification"] for row in field_model["records"])
        )

    def test_record_families_are_exact_schema_owned_and_public_d0_is_closed(self) -> None:
        family_model = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/record-families.json"
            ]
        )
        retention_model = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/retention-deletion.json"
            ]
        )
        families = family_model["records"]
        retention = retention_model["records"]
        expected_dimensions = [
            "ACCOUNTABLE_COMPONENT_AND_AGGREGATE_VERSION_KEY",
            "COMPATIBILITY_MIGRATION_AND_ROLLBACK",
            "CREATE_READ_UPDATE_DELETE_EXPORT_AND_RIGHTS_RULES",
            "ENCRYPTION_KEY_BOUNDARY_AND_PRIVILEGED_ACCESS_AUDIT",
            "FIELD_CLASSIFICATION_PURPOSE_AND_LEGAL_APPLICABILITY",
            "IDEMPOTENCY_DEDUPLICATION_WINDOW_AND_REPLAY",
            "IDENTIFIER_SCOPE_ENTROPY_LINKABILITY_AND_CORRELATION_EXPIRY",
            "OBSERVER_TRANSPORT_EDGE_RESOLUTION_AND_PROHIBITED_JOINS",
            "PRODUCER_CONSUMERS_ORDERING_KEY_AND_DELIVERY_EXPECTATION",
            "RESTORE_ORDER_DELETION_MARKER_CRYPTO_ERASURE_AND_EVIDENCE",
            "RETENTION_BACKUP_ARCHIVAL_AND_DELETION_PROPAGATION",
            "SCHEMA_POLICY_AND_SOURCE_PROFILE_VERSIONS",
            "SOURCE_OF_TRUTH_OR_PROJECTION_CACHE_ROLE",
            "TELEMETRY_AUDIT_ALLOWLIST_PROHIBITED_FIELDS_AND_EVIDENCE",
            "TIMEOUT_RETRY_DLQ_RECONCILIATION_AND_MANUAL_REVIEW",
            "TRACEABILITY_CAP_REQUIREMENT_CONTROL_CTR_ACC_AND_THREAT",
        ]
        exact_field_names: set[str] = set()
        projected_contract_families: set[str] = set()
        source_digests = {
            row["path"]: row["sha256"]
            for row in family_model["envelope"]["source_artifacts"]
        }
        for family in families:
            with self.subTest(record_family_id=family["record_family_id"]):
                self.assertEqual(
                    expected_dimensions, family["owned_contract_dimensions"]
                )
                self.assertEqual(
                    expected_dimensions,
                    [
                        row["dimension_id"]
                        for row in family["owned_contract_declarations"]
                    ],
                )
                for declaration in family["owned_contract_declarations"]:
                    self.assertEqual(
                        sorted(set(declaration["values"])),
                        declaration["values"],
                    )
                    self.assertEqual(
                        foundation._sha256(
                            foundation._jcs(declaration["values"])
                        ),
                        declaration["value_digest"],
                    )
                self.assertTrue(family["owned_contract_sources"])
                for source in family["owned_contract_sources"]:
                    self.assertEqual(
                        source_digests[source["source_artifact_path"]],
                        source["source_artifact_sha256"],
                    )
                self.assertEqual(
                    "EXACT_GENERATED_LEAVES_OR_EXPLICIT_COMPONENT_OWNED_RECORD_CONTRACT",
                    family["owned_schema_status"],
                )
                self.assertTrue(family["field_definitions"])
                for field in family["field_definitions"]:
                    self.assertNotIn(".CLASS-D", field["field_definition_id"])
                    self.assertEqual("1.0.0", field["schema_version"])
                    self.assertTrue(field["operations"])
                    self.assertTrue(field["source_path"])
                    self.assertTrue(field["source_sha256"])
                    self.assertTrue(field["technical_owners"])
                    if field["source_kind"] == "EXACT_SCHEMA_LEAF":
                        self.assertEqual(
                            "SCHEMA_LEAF_FIELD", field["value_kind"]
                        )
                        exact_field_names.add(field["field_name"])
                    else:
                        self.assertEqual(
                            "PROJECTED_OWNED_RECORD_CONTRACT_DECLARATION",
                            field["source_kind"],
                        )
                        self.assertEqual(
                            "OWNED_AGGREGATE_PROJECTION_OR_EVENT_CONTRACT",
                            field["value_kind"],
                        )
                        self.assertEqual(
                            family["record_family_id"], field["field_name"]
                        )
                        self.assertEqual("REQUIRED", field["mandatory_status"])
                        projected_contract_families.add(
                            family["record_family_id"]
                        )
                    if family["applicability_state"] == "ACTIVE":
                        self.assertTrue(field["activity_ids"])
        data_fields = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/data-fields.json"
            ]
        )["records"]
        self.assertEqual(
            {row["field_id"] for row in data_fields}, exact_field_names
        )
        self.assertIn("RF-OPTIONAL-CONTACT", projected_contract_families)
        self.assertIn(
            "RF-DEVICE-PRIVATE-KEY-CUSTODY",
            projected_contract_families,
        )
        pending_registration = next(
            row
            for row in families
            if row["record_family_id"] == "RF-RP-REGISTRATION"
        )
        self.assertEqual(
            "PENDING_PROMOTION_APPROVAL",
            pending_registration["applicability_state"],
        )
        self.assertEqual(1, len(pending_registration["field_definitions"]))
        pending_field = pending_registration["field_definitions"][0]
        self.assertEqual([], pending_field["activity_ids"])
        self.assertEqual(
            "docs/components/svc-rpreg.md", pending_field["source_path"]
        )
        self.assertEqual(
            [
                "CREATE_VERSIONED_RP_REGISTRATION_AFTER_PROMOTION",
                "DELETE_RP_REGISTRATION_BY_APPROVED_RIGHTS_AND_RETENTION_AFTER_PROMOTION",
                "EXPORT_RP_REGISTRATION_BY_APPROVED_RIGHTS_AFTER_PROMOTION",
                "READ_VERSIONED_RP_REGISTRATION_AFTER_PROMOTION",
                "UPDATE_VERSIONED_RP_REGISTRATION_AFTER_PROMOTION",
            ],
            pending_field["operations"],
        )
        empty_pending_model = deepcopy(family_model)
        next(
            row
            for row in empty_pending_model["records"]
            if row["record_family_id"] == "RF-RP-REGISTRATION"
        )["field_definitions"] = []
        family_schema = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/record-families.schema.json"
            ]
        )
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_schema_instance(
                empty_pending_model, family_schema
            )
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "POLICY_RECORD_FAMILY_FIELD_CONTRACT_INCOMPLETE",
        ):
            foundation._validate_policy_model_semantics(
                "RECORD_FAMILY", empty_pending_model
            )
        self.assertNotIn(
            "CANONICAL_INTERNAL_RECORD_CONTRACT",
            json.dumps(family_model, sort_keys=True),
        )
        foundation._validate_record_family_retention_compatibility(
            families, retention
        )
        public_family = deepcopy(
            next(
                row
                for row in families
                if row["retention_policy_id"] == "PUBLIC-RELEASE-D0"
            )
        )
        leaked = deepcopy(
            next(
                field
                for family in families
                for field in family["field_definitions"]
            )
        )
        leaked["classification"] = "D3"
        leaked["field_definition_id"] = "RFD-NEGATIVE-D3-REQUEST-ID"
        public_family["field_definitions"].append(leaked)
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "POLICY_NONPUBLIC_FIELD_PUBLIC_RETENTION_BINDING",
        ):
            foundation._validate_record_family_retention_compatibility(
                [public_family], retention
            )

    def test_runtime_roles_are_operation_specific(self) -> None:
        activity_model = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/processing-activities.json"
            ]
        )
        rows = activity_model["records"]
        poa_request = [
            row
            for row in rows
            if row["contract_ids"] == ["CTR-026"]
            and row["artifact_kind"] == "WIRE"
            and row["operation_variant"] == "poa_credential_request"
        ]
        self.assertEqual(
            {"APP-AND", "APP-IOS", "SVC-ATTEST"},
            {row["accountable_component"] for row in poa_request},
        )
        self.assertEqual(
            "CONTROLLER_CONTEXT",
            next(
                row for row in poa_request
                if row["accountable_component"] == "SVC-ATTEST"
            )["processing_role"],
        )
        self.assertTrue(
            all(
                row["processing_role"] == "ROUTE_PARTICIPANT"
                for row in poa_request
                if row["accountable_component"].startswith("APP-")
            )
        )
        self.assertFalse(
            any(row["processing_role"] == "TECHNICAL_COPY_HOLDER" for row in rows)
        )
        changed_model = deepcopy(activity_model)
        changed = next(
            row
            for row in changed_model["records"]
            if row["activity_id"] == poa_request[0]["activity_id"]
        )
        changed["processing_role"] = "TECHNICAL_COPY_HOLDER"
        activity_schema = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/processing-activities.schema.json"
            ]
        )
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_schema_instance(changed_model, activity_schema)
        rights_intake = [
            row
            for row in rows
            if row["contract_ids"] == ["CTR-042"]
            and row["artifact_kind"] == "WIRE"
            and row["operation_variant"] == "rights_intake_handoff"
        ]
        self.assertEqual(
            {"APP-AND", "APP-IOS", "APP-SELFCARE", "APP-VERIFIER", "PKG-TESTKIT"},
            {row["accountable_component"] for row in rights_intake},
        )
        self.assertFalse(
            any(row["accountable_component"].startswith("OPS-") for row in rights_intake)
        )

    def test_all_controllers_have_verified_action_and_noncompletion_evidence(self) -> None:
        examples = json.loads(
            self.outputs[
                "packages/policy-model/data-rights/v1/rights-examples.json"
            ]
        )
        inventory_model = json.loads(
            self.outputs[
                "packages/policy-model/privacy/v1/rights-controller-inventory.json"
            ]
        )
        contexts = {
            row["controller_id"]: row for row in inventory_model["records"]
        }
        shared_schemas = {
            name: json.loads(
                self.outputs[
                    f"packages/policy-model/data-rights/v1/{name}.schema.json"
                ]
            )
            for name in (
                "deletion-marker", "processor-confirmation",
                "restore-reconciliation", "rights-acknowledgement",
                "rights-disposition", "rights-request",
                "verification-evidence",
            )
        }
        self.assertEqual(
            list(contexts),
            shared_schemas["rights-request"]["x-bgow-controller-dispatch"],
        )
        suites = examples["controller-suites"]
        self.assertEqual(
            list(contexts), [suite["controller_id"] for suite in suites]
        )
        self.assertEqual(22, len(suites))
        self.assertEqual(
            177, sum(len(suite["action_flows"]) for suite in suites)
        )
        self.assertEqual(
            692,
            sum(len(suite["noncompletion_scenarios"]) for suite in suites),
        )
        self.assertEqual(
            21, sum(len(suite["unavailable_actions"]) for suite in suites)
        )
        control_effects: set[str] = set()
        for suite in suites:
            controller_id = suite["controller_id"]
            context = contexts[controller_id]
            with self.subTest(controller_id=controller_id):
                self.assertEqual([], context["processor_inventory"])
                self.assertEqual([], context["technical_copy_holder_inventory"])
                self.assertEqual([], suite["processor_inventory"])
                self.assertEqual(
                    foundation._sha256(
                        foundation._jcs(
                            {
                                key: value
                                for key, value in suite.items()
                                if key != "suite_digest"
                            }
                        )
                    ),
                    suite["suite_digest"],
                )
                schemas = foundation._rights_message_schemas(
                    foundation.PROFILE_SHA256, context
                )
                flows_by_action = {
                    flow["action"]: flow for flow in suite["action_flows"]
                }
                self.assertEqual(
                    suite["applicable_actions"], list(flows_by_action)
                )
                for action, flow in flows_by_action.items():
                    foundation._validate_rights_action_flow(
                        flow, context, schemas
                    )
                    for flow_key, schema_name in {
                        "acknowledgement": "rights-acknowledgement",
                        "deletion_marker": "deletion-marker",
                        "disposition": "rights-disposition",
                        "request": "rights-request",
                        "restore_reconciliation": "restore-reconciliation",
                        "verification_evidence": "verification-evidence",
                    }.items():
                        value = flow[flow_key]
                        if value is not None:
                            foundation._validate_schema_instance(
                                value, shared_schemas[schema_name]
                            )
                    request = flow["request"]
                    acknowledgement = flow["acknowledgement"]
                    verification = flow["verification_evidence"]
                    disposition = flow["disposition"]
                    self.assertTrue(request["minimum_verification_required"])
                    self.assertTrue(
                        acknowledgement["minimum_verification_required"]
                    )
                    self.assertEqual(
                        request["reasonable_doubt"],
                        acknowledgement["additional_identity_requested"],
                    )
                    self.assertEqual(
                        "VERIFIED_FOR_ACTION", verification["result"]
                    )
                    self.assertEqual(
                        foundation._rights_verification_evidence(
                            request, acknowledgement, context
                        ),
                        verification,
                    )
                    self.assertEqual(
                        foundation._sha256(foundation._jcs(verification)),
                        disposition["verification_evidence_digest"],
                    )
                    self.assertEqual([], flow["copy_holder_confirmations"])
                    self.assertEqual([], disposition["processor_confirmations"])
                    evidence = flow["action_evidence"]
                    self.assertEqual(
                        foundation._rights_action_evidence(
                            action, request, context
                        ),
                        evidence,
                    )
                    selected_ids = request["selected_inventory_item_ids"]
                    self.assertEqual(
                        selected_ids,
                        [
                            row["inventory_item_id"]
                            for row in evidence["data_records"]
                        ],
                    )
                    self.assertEqual(
                        selected_ids,
                        [
                            row["inventory_item_id"]
                            for row in evidence["result_records"]
                        ],
                    )
                    self.assertTrue(
                        all(
                            row["synthetic_value"].startswith(
                                f"SYNTHETIC_FIXTURE::{controller_id}::"
                            )
                            for row in evidence["data_records"]
                        )
                    )
                    if action in {"EXPORT", "PORTABILITY"}:
                        self.assertEqual(
                            evidence["data_records"],
                            evidence["artifact"]["records"],
                        )
                    if action == "RECTIFICATION":
                        self.assertEqual(
                            controller_id, evidence["authoritative_source"]
                        )
                        self.assertEqual(
                            f"{controller_id}->NO_DECLARED_COPY_HOLDERS",
                            evidence["route"],
                        )
                    control_effects.add(evidence["control_effect"])

                scenarios_by_action: dict[str, set[str]] = {
                    action: set() for action in flows_by_action
                }
                for scenario in suite["noncompletion_scenarios"]:
                    foundation._validate_schema_instance(
                        scenario["disposition"], schemas["rights-disposition"]
                    )
                    foundation._validate_rights_disposition(
                        scenario["disposition"], context
                    )
                    self.assertEqual(
                        foundation._sha256(
                            foundation._jcs(
                                {
                                    key: value
                                    for key, value in scenario.items()
                                    if key != "scenario_digest"
                                }
                            )
                        ),
                        scenario["scenario_digest"],
                    )
                    scenarios_by_action[scenario["action"]].add(
                        scenario["outcome"]
                    )
                for action, flow in flows_by_action.items():
                    outcomes = scenarios_by_action[action]
                    self.assertTrue(
                        {
                            "REJECTED",
                            "RETAINED_WITH_BASIS_AND_EXPIRY",
                            "VERIFICATION_FAILED",
                        }.issubset(outcomes)
                    )
                    self.assertEqual(
                        len(
                            flow["request"]["selected_inventory_item_ids"]
                        )
                        > 1,
                        "PARTIAL" in outcomes,
                    )
                optional_applicable = (
                    "RF-OPTIONAL-CONTACT" in context["record_families"]
                )
                self.assertEqual(
                    optional_applicable,
                    "OPTIONAL_CONTACT_REMOVAL" in flows_by_action,
                )
        self.assertEqual(
            set(foundation.RIGHTS_CONTROL_EFFECTS.values()), control_effects
        )
        optional_suite = next(
            suite
            for suite in suites
            if "OPTIONAL_CONTACT_REMOVAL" in suite["applicable_actions"]
        )
        self.assertEqual(
            optional_suite["action_flows"], examples["action-flows"]
        )
        first_request = deepcopy(suites[0]["action_flows"][0]["request"])
        first_request["controller_id"] = suites[1]["controller_id"]
        with self.assertRaises(foundation.FoundationError):
            foundation._validate_schema_instance(
                first_request, shared_schemas["rights-request"]
            )

    def test_reproducibility_manifest_binds_generator_and_every_other_output(self) -> None:
        path = "packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json"
        manifest = json.loads(self.outputs[path])
        self.assertEqual(foundation._generator_sha256(), manifest["generator_sha256"])
        self.assertEqual(
            list(foundation.GENERATOR_INPUT_PATHS),
            [row["path"] for row in manifest["generator_inputs"]],
        )
        for row in manifest["generator_inputs"]:
            with self.subTest(generator_input=row["path"]):
                self.assertEqual(
                    foundation._sha256((REPO / row["path"]).read_bytes()),
                    row["sha256"],
                )
        self.assertEqual(
            sorted(set(self.outputs) - {path}),
            [row["path"] for row in manifest["outputs"]],
        )
        for row in manifest["outputs"]:
            with self.subTest(path=row["path"]):
                self.assertEqual(foundation._sha256(self.outputs[row["path"]]), row["sha256"])

    def test_canonical_delta_generated_contracts_and_semantic_vectors(self) -> None:
        registry_path = (
            "packages/testkit/onboarding/manifests/"
            "canonical-delta-contract-registry-v1.json"
        )
        vector_path = (
            "packages/testkit/onboarding/reference-traces/"
            "canonical-delta-contract-vectors-v1.json"
        )
        positive_path = (
            "packages/testkit/onboarding/reference-traces/"
            "canonical-delta-positive-fixtures-v1.json"
        )
        registry = json.loads(self.outputs[registry_path])
        vectors = json.loads(self.outputs[vector_path])
        positive = json.loads(self.outputs[positive_path])
        schemas = foundation._generated_canonical_delta_schemas()

        self.assertEqual(27, len(registry["schemas"]))
        self.assertEqual(
            foundation.CANONICAL_GENERATED_SCHEMA_PATHS,
            [row["path"] for row in registry["schemas"]],
        )
        self.assertEqual("NOT_EXECUTED_G1", registry["provider_runtime_evidence"])
        self.assertEqual("REJECT", registry["production_admission"])
        foundation._validate_generated_canonical_delta_bundle(
            positive["bundle"],
            schemas,
            positive["caller_validation_context"],
        )
        envelopes = positive["bundle"]["verdict_envelopes"]
        self.assertEqual(3, len(envelopes))
        self.assertEqual(
            foundation.FINAL_REVIEW_SCOPES,
            [
                foundation._generated_final_review_verdict_payload(
                    envelope, "UNIT_FINAL_REVIEW_VERDICT"
                )["review_scope"]
                for envelope in envelopes
            ],
        )
        for envelope in envelopes:
            self.assertEqual(
                foundation.FINAL_REVIEW_VERDICT_PAYLOAD_TYPE,
                envelope["payloadType"],
            )
            self.assertEqual(1, len(envelope["signatures"]))
        forbidden_signers = positive["caller_validation_context"][
            "forbidden_signers"
        ]
        self.assertEqual(45, len(forbidden_signers))
        self.assertEqual(
            foundation.FINAL_REVIEW_FORBIDDEN_FIXTURE_LOGICAL_KEY_IDS,
            [row["logical_key_id"] for row in forbidden_signers],
        )

        cases = {row["case_id"]: row for row in vectors["cases"]}
        self.assertEqual(137, len(cases))
        for case_id in (
            "MOBILE_ASSESSMENT_ARTIFACT_MAPPING_CHANGED",
            "MOBILE_ASSESSMENT_FINDING_ID_CHANGED",
            "MOBILE_ASSESSMENT_COUNTS_CHANGED",
            "ANDROID_SOURCE_INPUT_MAPPING_CHANGED",
            "APPLE_VERIFIER_TOOL_ORDER_CHANGED",
            # AC #7: every byte of the authoritative MobSF row, the two lock
            # bindings that prove the compared documents are the named ones,
            # the two-row divergence from the authoritative toolchains row, and a
            # non-PASS outcome.
            "MOBSF_RESULT_ROW_VERSION_CHANGED",
            "MOBSF_RESULT_ROW_CONTAINER_MANIFEST_CHANGED",
            "MOBSF_RESULT_ROW_POLICY_DIGEST_CHANGED",
            "MOBSF_RESULT_ROW_CONFIG_DIGEST_CHANGED",
            "MOBSF_RESULT_ROW_COMMAND_DIGEST_CHANGED",
            "MOBSF_RESULT_ROW_RULE_DATA_DIGEST_CHANGED",
            "MOBSF_RESULT_ROW_REQUEST_SCHEMA_DIGEST_CHANGED",
            "MOBSF_RESULT_ROW_RESULT_SCHEMA_DIGEST_CHANGED",
            "MOBSF_QUALIFICATION_ROW_VERSION_CHANGED",
            "MOBSF_QUALIFICATION_AND_RESULT_DIVERGE_FROM_TOOLCHAINS",
            "MOBSF_QUALIFICATION_LOCK_DIGEST_CHANGED",
            "MOBSF_TOOLCHAINS_LOCK_DIGEST_CHANGED",
            "MOBILE_STATIC_ASSESSMENT_RESULT_V1_OUTCOME_NOT_PASS",
            "DUPLICATE_RAW_JSON_MEMBER",
            "INVENTORY_STATIC_ORDER_CHANGED",
            "INVENTORY_DYNAMIC_CASE_BIJECTION_CHANGED",
            "INVENTORY_PURGE_ADAPTER_LINK_CHANGED",
            "HANDOFF_CAPABILITY_SECRET_PERSISTED",
            "INVENTORY_SEAL_SECOND_TRANSITION",
            "KEYHOLDER_RESERVED_HORIZON_CHANGED",
            "KEYHOLDER_NONCE_REPLAY",
            "KEYHOLDER_CROSS_SCOPE_REVIEWER",
            "KEYHOLDER_RUNTIME_OR_SHARED_KEY",
            "KEYHOLDER_OPS_KEYS_KEY",
            "KEYHOLDER_CROSS_RUN_PROOF",
            "KEYHOLDER_SIGNATURE_INPUT_CHANGED",
            "KEYHOLDER_ACTIVATION_AT_EXPIRY",
            "CANONICAL_ARTIFACT_MAXIMUM_BYTES_EXCEEDED",
            "FINAL_REVIEW_CALLER_TRUST_PIN_CHANGED",
            "FINAL_REVIEW_IDENTITY_KEY_FORGERY",
            "FINAL_REVIEW_CROSS_RUN_TRUST_SET",
            "FINAL_REVIEW_FORBIDDEN_SIGNER_OMITTED",
            "FINAL_REVIEW_REQUEST_SOURCE_COMMIT_CHANGED",
            "FINAL_REVIEW_REQUEST_MANIFEST_DIGEST_CHANGED",
            "FINAL_REVIEW_REQUEST_INDEX_PAYLOAD_DIGEST_CHANGED",
            "FINAL_REVIEW_REQUEST_INDEX_DSSE_DIGEST_CHANGED",
            "FINAL_REVIEW_REQUEST_RELEASE_BINDING_DIGEST_CHANGED",
            "FINAL_REVIEW_REQUEST_CROSS_RUN_OBSERVATION",
            "FINAL_REVIEW_VERDICT_SIGNATURE_CHANGED",
            "FINAL_REVIEW_VERDICT_KEY_ID_CHANGED",
            "FINAL_REVIEW_VERDICT_PAYLOAD_CHANGED",
            "FINAL_REVIEW_VERDICT_ZERO_SIGNATURES",
            "FINAL_REVIEW_VERDICT_MULTIPLE_SIGNATURES",
            "FINAL_REVIEW_VERDICT_CROSS_SCOPE_SIGNER",
            "FINAL_REVIEW_VERDICT_FORBIDDEN_RUNTIME_SIGNER",
            "FINAL_REVIEW_VERDICT_DUPLICATE_CURRENT",
            "FINAL_REVIEW_VERDICT_UNKNOWN_SUPERSEDES",
            "FINAL_REVIEW_VERDICT_CROSS_REQUEST_SUPERSEDES",
            "FINAL_REVIEW_VERDICT_CROSS_SCOPE_SUPERSEDES",
            "TRIVY_OSV_SCHEMA_SIZE_CHANGED",
            "TRIVY_OCI_CONFIG_SIZE_CHANGED",
            "TRIVY_OCI_LAYER_LIMIT_CHANGED",
            "TRIVY_DB_LAYER_MEDIA_TYPE_CHANGED",
            "UNPINNED_ACTIVE_EXECUTION_INPUT",
        ):
            with self.subTest(case_id=case_id):
                self.assertEqual("REJECT", cases[case_id]["observed"])

    def test_ed25519_identity_key_forgery_rejected_for_proof_and_dsse(self) -> None:
        identity_public_key = b"\x01" + b"\x00" * 31
        forged_signature = foundation._ed25519_encode(
            foundation._ED25519_B
        ) + (1).to_bytes(32, "little")
        messages = (
            foundation._jcs(
                {
                    "domain": "BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1",
                    "run_id": "AAECAwQFBgcICQoLDA0ODw",
                }
            ),
            foundation._dsse_pae(
                foundation.FINAL_REVIEW_VERDICT_PAYLOAD_TYPE,
                foundation._jcs(
                    {
                        "domain": "BGOW_FINAL_REVIEW_VERDICT_V1",
                        "review_scope": "PRIVACY",
                    }
                ),
            ),
        )
        for message in messages:
            with self.subTest(message=message[:16]):
                with self.assertRaisesRegex(
                    foundation.FoundationError,
                    "^KEYHOLDER_ED25519_PUBLIC_KEY_INVALID$",
                ):
                    foundation._ed25519_verify(
                        identity_public_key, forged_signature, message
                    )

    def test_key_contract_g1_registry_ownership_and_unpinned_rejection(self) -> None:
        path = (
            "packages/testkit/onboarding/manifests/"
            "key-contract-g1-readiness-v1.json"
        )
        readiness = json.loads(self.outputs[path])
        self.assertEqual(
            foundation.KEY_NEGATIVE_ORACLE_REGISTRY,
            readiness["negative_oracle_registry"],
        )
        self.assertEqual(33, len(readiness["negative_oracle_registry"]))
        self.assertEqual(
            foundation.KEY_STAGE_OWNERSHIP, readiness["stage_ownership"]
        )
        self.assertEqual(
            foundation.KEY_RUNTIME_TEST_REGISTRY,
            [row["test_id"] for row in readiness["runtime_test_registry"]],
        )
        foundation._validate_generated_key_readiness(readiness)

        unresolved = deepcopy(readiness)
        unresolved["active_runtime_pin_validator_fixture"]["pin_state"] = (
            "UNRESOLVED"
        )
        with self.assertRaisesRegex(
            foundation.FoundationError,
            "^UNPINNED_ACTIVE_EXECUTION_INPUT$",
        ):
            foundation._validate_generated_key_readiness(unresolved)

    def test_canonical_supporting_schema_shapes_and_byte_ceilings(self) -> None:
        schemas = foundation._generated_canonical_delta_schemas()
        root = foundation.GENERATED_EVIDENCE_SCHEMA_ROOT

        expected_fields = {
            f"{root}/mobile-static-assessment-request-v1.schema.json": [
                "schema_version",
                "profile_id",
                "execution_overlay",
                "run_id",
                "platform",
                "artifact_id",
                "artifact_filename",
                "artifact_sha256",
                "qualification_lock_sha256",
                "toolchains_lock_sha256",
                "assessed_at",
                "trusted_time_proof_jws_sha256",
            ],
            f"{root}/mobile-static-assessment-result-v1.schema.json": [
                "schema_version",
                "profile_id",
                "execution_overlay",
                "run_id",
                "platform",
                "artifact_id",
                "artifact_sha256",
                "assessment_request_sha256",
                "qualification_lock_sha256",
                "toolchains_lock_sha256",
                "static_assessment_tool",
                "assessed_at",
                "trusted_time_proof_jws_sha256",
                "redaction_evidence_sha256",
                "findings",
                "counts",
                "allowlist_matches",
                "outcome",
            ],
            f"{root}/android-apksigner-verification-report-v1.schema.json": [
                "schema_version",
                "profile_id",
                "run_id",
                "artifact_id",
                "artifact_sha256",
                "verifier_tool_id",
                "verifier_tool_sha256",
                "signer_key_version_id",
                "signer_certificate_der_sha256",
                "signer_spki_sha256",
                "verified_checks",
                "verified_at",
                "outcome",
            ],
            (
                "packages/contracts/generated/release/"
                "release-candidate-cut-record-v1.schema.json"
            ): [
                "schema_version",
                "profile_id",
                "execution_overlay",
                "run_id",
                "source_commit",
                "release_run_context_lock_sha256",
                "implementation_lock_index_digest",
                "vulnerability_feed_bundle_digest",
                "candidate_cut_at",
                "candidate_cut_time_proof_jws_sha256",
            ],
        }
        for path, fields in expected_fields.items():
            with self.subTest(path=path):
                self.assertEqual(fields, list(schemas[path]["properties"]))

        android_lock = schemas[
            "packages/contracts/generated/implementation-locks/"
            "android-qualification-v1.schema.json"
        ]
        apple_lock = schemas[
            "packages/contracts/generated/implementation-locks/"
            "apple-development-signing-v1.schema.json"
        ]
        release_context = schemas[
            "packages/contracts/generated/implementation-locks/"
            "synthetic-release-run-context-v1.schema.json"
        ]
        self.assertEqual(17, len(android_lock["properties"]))
        self.assertEqual(47, len(apple_lock["properties"]))
        self.assertEqual(19, len(release_context["properties"]))
        self.assertEqual(
            {
                "schema_version",
                "component_id",
                "profile_id",
                "execution_overlays",
                "implementation_locks",
            },
            set(
                schemas[
                    "packages/contracts/generated/implementation-locks/"
                    "component-manifest-v1.schema.json"
                ]["properties"]
            ),
        )
        self.assertEqual(
            foundation._generated_trivy_feed_contract(),
            schemas[
                "packages/contracts/generated/implementation-locks/"
                "trivy-trust-lock.schema.json"
            ]["x-bgow-vulnerability-feed-contract"],
        )
        for path, maximum in foundation.CANONICAL_SCHEMA_MAXIMUM_BYTES.items():
            with self.subTest(maximum_path=path):
                self.assertEqual(maximum, schemas[path]["x-bgow-maximum-bytes"])


class Ctr001WebAuthnIdentityTests(unittest.TestCase):
    def test_ctr001_webauthn_identity_matches_canon_and_ctr024(self) -> None:
        profile = (REPO / foundation.PROFILE_PATH).read_text(encoding="utf-8")
        canonical_identities = re.findall(
            r'^  webauthn:\n'
            r'    specification: [^\n]+\n'
            r'    rp_id: ([^\n]+)\n'
            r'    allowed_origins:\n'
            r'      - "([^"]+)"',
            profile,
            re.MULTILINE,
        )
        self.assertEqual(1, len(canonical_identities))
        canonical_rp_id, canonical_origin = canonical_identities[0]
        self.assertEqual("selfcare.bg-open-wallet.test", canonical_rp_id)
        self.assertEqual("https://selfcare.bg-open-wallet.test", canonical_origin)
        self.assertEqual(canonical_rp_id, foundation.SYNTHETIC_WEBAUTHN_RP_ID)
        self.assertEqual(canonical_origin, foundation.SYNTHETIC_WEBAUTHN_ORIGIN)

        def load(path: str) -> dict[str, object]:
            return json.loads((REPO / path).read_bytes())

        ctr001_model = load(
            "packages/contracts/wallet-provider/v1/contract-model.json"
        )
        ctr001_activate = next(
            message
            for message in ctr001_model["messages"]
            if message["name"] == "activate_unit"
        )
        ctr001_kinds = {
            field["name"]: field["kind"]
            for field in ctr001_activate["payload_fields"]
        }
        self.assertEqual(
            f"enum:{canonical_rp_id}",
            ctr001_kinds["webauthn_rp_id"],
        )
        self.assertEqual(
            f"enum:{canonical_origin}",
            ctr001_kinds["webauthn_origin"],
        )

        ctr001_schema = load(
            "packages/contracts/wallet-provider/v1/contract.schema.json"
        )
        ctr001_activate_schema = next(
            branch
            for branch in ctr001_schema["oneOf"]
            if branch["properties"]["message_type"]["const"] == "activate_unit"
        )["properties"]["payload"]["properties"]
        self.assertEqual(
            [canonical_rp_id],
            ctr001_activate_schema["webauthn_rp_id"]["enum"],
        )
        self.assertEqual(
            [canonical_origin],
            ctr001_activate_schema["webauthn_origin"]["enum"],
        )

        ctr001_fixtures = load(
            "packages/contracts/wallet-provider/v1/contract-fixtures.json"
        )
        ctr001_activate_fixture = json.loads(
            next(
                case["fixture_jcs"]
                for case in ctr001_fixtures["cases"]
                if case["case_id"] == "ctr-001-message-activate-unit"
            )
        )["payload"]
        ctr024_example = load(
            "packages/contracts/holder-selfcare/v1/valid-example.json"
        )["payload"]
        self.assertEqual(canonical_rp_id, ctr001_activate_fixture["webauthn_rp_id"])
        self.assertEqual(canonical_origin, ctr001_activate_fixture["webauthn_origin"])
        self.assertEqual(canonical_rp_id, ctr024_example["rp_id"])
        self.assertEqual(canonical_origin, ctr024_example["origin"])


class ExternallyOwnedPathTests(unittest.TestCase):
    """Containment, deletion and drift regressions for _write_outputs.

    Attempt 11 deleted the two B10-owned manifests outright. Attempt 13 then
    introduced a containment helper that accepted an absolute key, accepted a
    relative key inside the repository but outside every generated root, was
    defeatable by replacing a path component after the check, and destroyed
    files owned by another package. Deletion is now confined to directories
    this generator owns entirely, while the coarse component roots are used
    only for drift reporting.
    """

    def _repo(self) -> Path:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for name in foundation.DELETION_ROOTS:
            (root / name).mkdir(parents=True, exist_ok=True)
        return root

    @staticmethod
    def _seed(repo: Path, relative: str, data: bytes) -> Path:
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    @staticmethod
    def _entries(repo: Path, root: str) -> list[tuple[str, str]]:
        rows = []
        for path in sorted((repo / root).rglob("*")):
            rows.append(
                (path.relative_to(repo).as_posix(), "dir" if path.is_dir() else "file")
            )
        return rows

    def _temporary_clone_with_outputs(self) -> tuple[Path, dict[str, bytes]]:
        canonical = self._canonical_outputs()
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        clone = root / "repo"
        subprocess.run(
            [
                "git",
                "clone",
                "--quiet",
                "--no-hardlinks",
                str(REPO),
                str(clone),
            ],
            check=True,
        )
        foundation._write_outputs(clone, canonical)
        return clone, canonical

    def test_no_non_generated_path_is_inside_any_deletion_root(self) -> None:
        for relative in foundation.DECLARED_NON_GENERATED_PATHS:
            for root in foundation.DELETION_ROOTS:
                with self.subTest(relative=relative, deletion_root=root):
                    self.assertFalse(
                        relative == root or relative.startswith(root + "/"),
                        f"{root} reaches non-generated component-root path {relative}",
                    )

    def test_drift_exemptions_are_exactly_the_declared_component_root_files(
        self,
    ) -> None:
        """The declared set is subtracted from the drift report unconditionally.

        It carries no preservation duty any more, but it is still an
        allowlist: an extra entry would make an arbitrary component-root file
        invisible to O4's full-root drift check. The preservation contract
        that this set replaced had an exact-set regression; that property
        outlived the contract and is asserted here.

        Ownership is now declared by its owner rather than enumerated by this
        generator, so this literal pins the declaration as it stands today. It
        is meant to GROW deliberately: a task that materializes its own files
        beneath a shared component root adds them here in the same commit that
        declares them, which is the review step the exact set exists to force.
        It is never to be replaced by a looser assertion.
        """
        b10_component_manifests = {
            "packages/contracts/COMPONENT.yaml",
            "packages/contracts/compose.yaml",
            "packages/policy-model/COMPONENT.yaml",
            "packages/policy-model/compose.yaml",
            "packages/testkit/COMPONENT.yaml",
            "packages/testkit/compose.yaml",
        }
        # BGOW-001.03 materializes the G2 semantic lab beneath packages/testkit.
        # The evaluator, comparator, harness and sweep file sets are separate
        # directories because this gate's structural rule is that the evaluator
        # never sees an outcome member or a case identity.
        g2_semantic_lab = {
            # Non-security persona fixtures: committed bytes, no generator,
            # no seed.
            "packages/testkit/onboarding/fixtures/onboarding-personas-v1.json",
            "packages/testkit/onboarding/fixtures/onboarding-personas-v1.schema.json",
            "packages/testkit/onboarding/oracle/comparator/comparator.mjs",
            # Which lane a run is happening on, derived from the module's own
            # on-disk location and that location's writability. It replaces two
            # frozen constants that were false inside B10: a typed result that
            # always recorded HOST, and a scenario precondition that could
            # never be satisfied by the environment it named as its missing
            # input.
            "packages/testkit/onboarding/oracle/environment.mjs",
            # The contract-specific semantic predicate registry: predicates
            # registered against an invariant the contract model declares,
            # each deciding from one instance's own payload.
            "packages/testkit/onboarding/oracle/evaluator/contract-invariants.mjs",
            "packages/testkit/onboarding/oracle/evaluator/evaluator.mjs",
            "packages/testkit/onboarding/oracle/evaluator/jcs.mjs",
            "packages/testkit/onboarding/oracle/evaluator/schema.mjs",
            "packages/testkit/onboarding/oracle/evaluator/semantic-predicates.mjs",
            "packages/testkit/onboarding/oracle/evaluator/violation-codes.mjs",
            "packages/testkit/onboarding/oracle/harness/harness.mjs",
            # The typed digest-bound result, its schema, and the lab
            # integrity manifest whose walk never follows a link.
            "packages/testkit/onboarding/oracle/result/lab-manifest.mjs",
            "packages/testkit/onboarding/oracle/result/result.mjs",
            "packages/testkit/onboarding/oracle/result/run-result.mjs",
            "packages/testkit/onboarding/oracle/result/semantic-lab-result-v1.schema.json",
            # The closed route registry that gives a DISABLED_GATE identifier no
            # handler entry at all, its effect observer, the handlers an open
            # route resolves to, and the positive and negative controls that
            # make the observer and the set-equality check able to fail.
            "packages/testkit/onboarding/oracle/routes/controls.mjs",
            "packages/testkit/onboarding/oracle/routes/effects.mjs",
            "packages/testkit/onboarding/oracle/routes/handlers.mjs",
            "packages/testkit/onboarding/oracle/routes/registry.mjs",
            "packages/testkit/onboarding/oracle/routes/run-routes.mjs",
            # Every derivation path the evaluator carries, measured by
            # suppressing one entry at a time and re-deriving the corpus: the
            # schema-violation code map, the state-graph transitions, the
            # accepted-message set replay consults, and the semantic
            # predicates. No sweep over fixture bytes bounds a memorising
            # build; what this makes detectable is a path that was removed.
            "packages/testkit/onboarding/oracle/sweeps/load-bearing.mjs",
            "packages/testkit/onboarding/oracle/sweeps/run-sweeps.mjs",
            "packages/testkit/onboarding/oracle/sweeps/sweeps.mjs",
            # The scenario manifest schema, the four scenarios this task's
            # own acceptance criteria need, and the fail-closed runner.
            "packages/testkit/onboarding/scenarios/onboarding-digest-bound-result-v1.scenario.json",
            "packages/testkit/onboarding/scenarios/onboarding-disabled-route-v1.scenario.json",
            "packages/testkit/onboarding/scenarios/onboarding-fixture-determinism-v1.scenario.json",
            "packages/testkit/onboarding/scenarios/onboarding-success-path-v1.scenario.json",
            "packages/testkit/onboarding/scenarios/run-scenarios.mjs",
            "packages/testkit/onboarding/scenarios/scenario-manifest-v1.schema.json",
            # The five isolated onboarding simulator roles the canonical
            # tree fixes, and the role-neutral kernel beside them.
            "packages/testkit/onboarding/simulators/authentic-source/simulator.mjs",
            "packages/testkit/onboarding/simulators/device-evidence/simulator.mjs",
            "packages/testkit/onboarding/simulators/holder-auth/simulator.mjs",
            "packages/testkit/onboarding/simulators/identity-proofing/simulator.mjs",
            "packages/testkit/onboarding/simulators/pid-activation/simulator.mjs",
            "packages/testkit/onboarding/simulators/runtime.mjs",
        }
        self.assertEqual(
            b10_component_manifests | g2_semantic_lab,
            set(foundation.DECLARED_NON_GENERATED_PATHS),
        )
        # One pair for every component root this generator writes into. A
        # reviewer found packages/testkit missing from both this set and the
        # detection roots, because the enumeration was copied from an older
        # allowlist that named two roots.
        self.assertEqual(
            {root + "/COMPONENT.yaml" for root in foundation.DETECTION_ROOTS}
            | {root + "/compose.yaml" for root in foundation.DETECTION_ROOTS},
            b10_component_manifests,
        )
        # Every top-level exemption names a file at a component root that
        # another work package owns, never a path this generator could produce.
        for relative in b10_component_manifests:
            with self.subTest(relative=relative):
                parent, _, name = relative.rpartition("/")
                self.assertIn(parent, foundation.DETECTION_ROOTS)
                self.assertIn(name, ("COMPONENT.yaml", "compose.yaml"))
                self.assertEqual(
                    "BGOW-001.02",
                    foundation.DECLARED_COMPONENT_ROOT_OWNERSHIP[relative],
                )
        for relative in g2_semantic_lab:
            with self.subTest(relative=relative):
                self.assertEqual(
                    "BGOW-001.03",
                    foundation.DECLARED_COMPONENT_ROOT_OWNERSHIP[relative],
                )

    def test_an_extra_drift_exemption_cannot_hide_a_component_root_file(
        self,
    ) -> None:
        """Widening the exemption set must be caught, not silently honoured.

        A reviewer added one entry and an undeclared file at a component root
        became invisible. This pins the mechanism rather than only the current
        value: with the exemption present the file is hidden, so the last part
        shows that the widening cannot be declared in the first place. The
        exact-set assertion above refuses the state; the declaration validator
        refuses the state from being reachable at all.
        """
        repo, canonical = self._temporary_clone_with_outputs()
        intruder = "packages/contracts/undeclared-foreign-file.bin"
        (repo / intruder).write_bytes(b"not generated, not owned")
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(repo, canonical)
        self.assertIn("generated file set drift", str(caught.exception))
        self.assertIn(intruder, str(caught.exception))
        widened = frozenset(foundation.DECLARED_NON_GENERATED_PATHS | {intruder})
        with patch.object(foundation, "DECLARED_NON_GENERATED_PATHS", widened):
            foundation._validate_foundation_outputs_against_canonical(repo, canonical)
        self.assertNotEqual(
            widened,
            set(foundation.DECLARED_NON_GENERATED_PATHS),
            "the exemption set must not actually contain the intruder",
        )
        with self.assertRaises(foundation.FoundationError) as declared:
            foundation._declared_component_root_ownership(
                tuple(
                    sorted(
                        foundation.COMPONENT_ROOT_OWNERSHIP
                        + ((intruder, "BGOW-001.03"),)
                    )
                )
            )
        self.assertIn("component root", str(declared.exception))

    def test_the_committed_ownership_declaration_is_accepted(self) -> None:
        """Positive control for the declaration validator.

        Every case below asserts a refusal. Without this one a validator that
        refused everything would satisfy all of them, and the drift check that
        depends on it would fail closed for the wrong reason.
        """
        declared = foundation._declared_component_root_ownership(
            foundation.COMPONENT_ROOT_OWNERSHIP
        )
        self.assertEqual(
            dict(foundation.DECLARED_COMPONENT_ROOT_OWNERSHIP), declared
        )
        self.assertEqual(
            set(declared), set(foundation.DECLARED_NON_GENERATED_PATHS)
        )
        self.assertTrue(declared, "the declaration must not be empty")
        for relative, owner in declared.items():
            with self.subTest(relative=relative):
                self.assertRegex(owner, r"\ABGOW-\d{3}\.\d{2}\Z")
                self.assertEqual(
                    1,
                    len(
                        [
                            root
                            for root in foundation.DETECTION_ROOTS
                            if relative.startswith(root + "/")
                        ]
                    ),
                )
        # A file deeper than the component-manifest level is exactly what the
        # six inline filenames could not express, so the declaration has to
        # accept one for the change to have a point.
        self.assertEqual(
            {"packages/testkit/onboarding/oracle/a.mjs": "BGOW-001.03"},
            foundation._declared_component_root_ownership(
                (("packages/testkit/onboarding/oracle/a.mjs", "BGOW-001.03"),)
            ),
        )

    def test_a_component_root_claim_may_only_name_a_component_manifest(
        self,
    ) -> None:
        """A stray file at the top of a shared root stays unclaimable.

        The six inline filenames carried this property by exhausting that
        level. Ownership had to become declarable, so the property is carried
        by the validator instead: the claim cannot be written, rather than
        being writable and noticed afterwards.
        """
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._declared_component_root_ownership(
                (("packages/contracts/undeclared-foreign-file.bin", "BGOW-001.03"),)
            )
        self.assertIn("component root", str(caught.exception))
        for relative in (
            "packages/contracts/COMPONENT.yaml",
            "packages/testkit/compose.yaml",
        ):
            with self.subTest(relative=relative):
                self.assertEqual(
                    {relative: "BGOW-001.02"},
                    foundation._declared_component_root_ownership(
                        ((relative, "BGOW-001.02"),)
                    ),
                )

    def test_a_claim_inside_a_deletion_root_is_refused(self) -> None:
        """A claim may not contradict this generator's delete authority.

        This is also what makes it impossible for a claim to shadow a
        generated output and hide its drift: every output lies inside exactly
        one deletion root, which
        test_deletion_roots_cover_exactly_the_generated_output_directories
        asserts.
        """
        for relative in (
            "packages/contracts/generated/claimed.json",
            "packages/testkit/onboarding/manifests/claimed.json",
            "packages/policy-model/core/claimed.json",
        ):
            with self.subTest(relative=relative):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership(
                        ((relative, "BGOW-001.03"),)
                    )
                self.assertIn("deletion root", str(caught.exception))

    def test_a_claim_outside_every_detection_root_is_refused(self) -> None:
        """A claim exempts nothing this walk does not reach anyway."""
        for relative in (
            "scripts/contracts/foundation.py",
            "packages/some-other-component/x.json",
            "packages/testkit",
            "packages",
        ):
            with self.subTest(relative=relative):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership(
                        ((relative, "BGOW-001.03"),)
                    )
                self.assertIn("detection root", str(caught.exception))

    def test_a_malformed_or_escaping_claim_spelling_is_refused(self) -> None:
        """Every spelling below is refused by the path rule of the validator.

        These are MALFORMED spellings - empty, absolute, trailing-slash,
        doubled, dot, dot-dot, backslash and space-padded. A well-formed path
        that happens to name a directory, such as
        ``packages/testkit/onboarding/oracle``, is NOT among them: the
        validator accepts it, and it is inert only because subtraction from
        the drift report is by exact set membership, so it claims nothing and
        every file beneath it is still reported. This method used to be named
        for refusing a subtree claim and promised that in its docstring while
        exercising none of it. The property it claimed is now carried, and
        carried honestly, by the method below.
        """
        for relative in (
            "",
            "/packages/testkit/onboarding/oracle/x.mjs",
            "packages/testkit/onboarding/oracle/",
            "packages/testkit/onboarding//x.mjs",
            "packages/testkit/onboarding/./x.mjs",
            "packages/testkit/onboarding/../../../etc/passwd",
            "packages\\testkit\\onboarding\\x.mjs",
            " packages/testkit/onboarding/x.mjs",
            "packages/testkit/onboarding/x.mjs ",
        ):
            with self.subTest(relative=relative):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership(
                        ((relative, "BGOW-001.03"),)
                    )
                self.assertIn("relative path", str(caught.exception))

    def test_a_well_formed_subtree_claim_is_refused_by_this_gate(self) -> None:
        """A directory-shaped claim reads as compliant and claims nothing.

        The validator accepts ``packages/testkit/onboarding/oracle`` because
        the path is well formed; exact-set subtraction then makes it inert, so
        there is no security consequence and a file planted beneath it is
        still reported as drift. What there IS is a claim in review that
        appears to cover a subtree and covers no file at all - and the module
        comment beside the declaration said such a claim could not be written,
        which was false.

        The gap is closed here rather than in the validator on purpose. The
        validator runs at import time with no repository handle, so it cannot
        see that a path names a directory; and its bytes are hashed into the
        reproducibility manifest, so moving this rule there would force that
        manifest to be regenerated for a check that needs the filesystem
        anyway. This regression is a declared verification command of the same
        task, so a directory-shaped claim fails the repository gates either
        way.

        Two independent shapes are refused, because either alone leaves the
        other: a claim that is a directory prefix of another claim, and a
        claim that names a directory present in the repository.
        """

        def directory_shaped(claims: tuple[str, ...]) -> list[str]:
            offending = []
            for claim in claims:
                covers_another = any(
                    other != claim and other.startswith(claim + "/") for other in claims
                )
                if covers_another or (REPO / claim).is_dir():
                    offending.append(claim)
            return sorted(offending)

        committed = tuple(foundation.DECLARED_NON_GENERATED_PATHS)
        self.assertEqual(
            [],
            directory_shaped(committed),
            "a committed ownership claim names a directory rather than a file, so it "
            "reads as a claim over a subtree and claims nothing",
        )
        # Without this half the check above would pass over any declaration,
        # including one whose every entry was a directory: a search that finds
        # nothing proves nothing until it is shown to find something.
        planted_prefix = "packages/testkit/onboarding/oracle/evaluator"
        self.assertIn(
            planted_prefix,
            directory_shaped((*committed, planted_prefix)),
            "the subtree check does not detect a claim covering other claims",
        )
        planted_empty = "packages/testkit/onboarding/manifests"
        self.assertTrue(
            (REPO / planted_empty).is_dir(),
            "the second half of this check needs a real directory to plant",
        )
        self.assertIn(
            planted_empty,
            directory_shaped((*committed, planted_empty)),
            "the subtree check does not detect a claim naming a directory that "
            "covers no other claim",
        )

    def test_an_unsorted_or_repeated_claim_is_refused(self) -> None:
        """Order and uniqueness are the review surface of a declaration."""
        first = "packages/testkit/onboarding/oracle/a.mjs"
        second = "packages/testkit/onboarding/oracle/b.mjs"
        for declarations in (
            ((second, "BGOW-001.03"), (first, "BGOW-001.03")),
            ((first, "BGOW-001.03"), (first, "BGOW-001.03")),
            ((first, "BGOW-001.03"), (first, "BGOW-001.02")),
        ):
            with self.subTest(declarations=declarations):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership(declarations)
                self.assertIn("strictly sorted", str(caught.exception))

    def test_a_claim_without_a_well_formed_owning_task_is_refused(self) -> None:
        """An unattributed claim is not a claim; it is the old tolerance."""
        relative = "packages/testkit/onboarding/oracle/a.mjs"
        for owner in ("", "BGOW-001", "bgow-001.03", "BGOW-001.03 ", "PKG-TESTKIT"):
            with self.subTest(owner=owner):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership(
                        ((relative, owner),)
                    )
                self.assertIn("owning task", str(caught.exception))

    def test_a_malformed_declaration_entry_is_refused(self) -> None:
        relative = "packages/testkit/onboarding/oracle/a.mjs"
        for entry in (
            ("only-one",),
            (relative, "BGOW-001.03", "extra"),
            (123, "BGOW-001.03"),
            (relative, 123),
            relative,
        ):
            with self.subTest(entry=entry):
                with self.assertRaises(foundation.FoundationError) as caught:
                    foundation._declared_component_root_ownership((entry,))
                self.assertIn("declaration entry", str(caught.exception))

    def test_a_declared_file_below_a_component_root_is_claimed_not_drift(
        self,
    ) -> None:
        """The capability this change exists to provide, end to end.

        The first half is the drift failure an unclaimed file has always
        produced. The second half proves a claim actually removes it and that
        the directories on the claimed path stop counting as stale, which is
        the whole reason a task can now own bytes beneath a shared root.
        """
        repo, canonical = self._temporary_clone_with_outputs()
        relative = "packages/testkit/onboarding/oracle/owned-by-another-task.mjs"
        (repo / relative).parent.mkdir(parents=True, exist_ok=True)
        (repo / relative).write_bytes(b"// owned elsewhere\n")

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(repo, canonical)
        self.assertIn("generated file set drift", str(caught.exception))
        self.assertIn(relative, str(caught.exception))

        claimed = foundation._declared_component_root_ownership(
            tuple(
                sorted(
                    foundation.COMPONENT_ROOT_OWNERSHIP
                    + ((relative, "BGOW-001.03"),)
                )
            )
        )
        self.assertIn(relative, claimed)
        with patch.object(
            foundation, "DECLARED_NON_GENERATED_PATHS", frozenset(claimed)
        ):
            foundation._validate_foundation_outputs_against_canonical(repo, canonical)

    def test_the_ownership_declaration_cannot_reach_output_construction(
        self,
    ) -> None:
        """Why the declaration is absent from _generator_sha256.

        The reproducibility manifest binds the generated bytes to the inputs
        that determine them. Hashing a declaration no output-producing
        function can read would bind them to data that cannot change them, so
        the claim is proved rather than commented: the drift comparison is the
        only function that reads it.
        """
        names = {
            "COMPONENT_ROOT_OWNERSHIP",
            "DECLARED_COMPONENT_ROOT_OWNERSHIP",
            "DECLARED_NON_GENERATED_PATHS",
        }
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        readers = {
            function.name
            for function in ast.walk(tree)
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and node.id in names
                for node in ast.walk(function)
            )
        }
        self.assertEqual(
            {"_validate_foundation_outputs_against_canonical"}, readers
        )

    def test_unsorted_standard_impacts_are_refused_on_disk(self) -> None:
        """The one declared negative that no executed case reached.

        Its guard lives inside _validate_foundation_outputs_against_canonical,
        after the byte-comparison of a caller-supplied output map, so the
        generator's own self-test could never arrive at it: the mutated map was
        refused for differing from the canonical derivation, and the self-test
        accepted any FoundationError as success. Reaching the guard requires
        the mutation to be on disk, which this suite can do and the generator
        cannot. A reviewer found the vector declared REJECT with nothing
        executing it.
        """
        repo, canonical = self._temporary_clone_with_outputs()
        ready_path = "packages/contracts/readiness/synthetic-e2e-v1.json"
        readiness = json.loads(canonical[ready_path])
        victim = next(
            row
            for row in readiness["external_standard_dispositions"]
            if len(row["impacted_contract_ids"]) > 1
        )
        victim["impacted_contract_ids"] = list(
            reversed(sorted(victim["impacted_contract_ids"]))
        )
        mutated = foundation._jcs(readiness)
        # Both sides, deliberately. The guard sits after an exact-bytes
        # comparison, so mutating only the tree or only the expected map is
        # refused as drift and the guard is never reached. Making the mutation
        # canonical on both sides is the only way in, and is exactly why no
        # executed case had ever arrived there.
        expected = dict(canonical)
        expected[ready_path] = mutated
        (repo / ready_path).write_bytes(mutated)
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(repo, expected)
        self.assertIn("standard impacts not sorted/unique", str(caught.exception))
        self.assertIn(victim["standard_id"], str(caught.exception))

    def test_detection_roots_cover_every_component_root_that_is_written_into(
        self,
    ) -> None:
        """Detection must reach the whole of every root G1 writes into.

        The earlier hand-written list named two component roots plus three
        deeper testkit directories, so packages/testkit itself was never
        walked: a stray file directly under packages/testkit/onboarding was
        neither deleted nor reported. Deriving the set removes that class.
        """
        for deletion_root in foundation.DELETION_ROOTS:
            with self.subTest(deletion_root=deletion_root):
                self.assertTrue(
                    any(
                        deletion_root == root or deletion_root.startswith(root + "/")
                        for root in foundation.DETECTION_ROOTS
                    ),
                    f"{deletion_root} is written into but never walked for drift",
                )
        # Each detection root is a component root, not a deeper directory, so
        # its top level is covered too.
        for root in foundation.DETECTION_ROOTS:
            with self.subTest(root=root):
                self.assertEqual(2, len(root.split("/")), f"{root} is not a component root")
        self.assertEqual(
            {"/".join(d.split("/")[:2]) for d in foundation.DELETION_ROOTS},
            set(foundation.DETECTION_ROOTS),
        )

    def test_deletion_roots_cover_exactly_the_generated_output_directories(
        self,
    ) -> None:
        outputs = self._canonical_outputs()
        # Stated without assuming a depth. An earlier version derived the
        # expected root by taking a fixed number of path segments, which held
        # only while every deletion root sat one level below a component root;
        # packages/testkit has roots at two different depths and the assumption
        # broke. The property that matters is a bijection, not a shape: every
        # output lies in exactly one deletion root, and every declared root
        # holds at least one output.
        occupied: set[str] = set()
        for relative in outputs:
            containing = [
                root
                for root in foundation.DELETION_ROOTS
                if relative.startswith(root + "/")
            ]
            self.assertEqual(
                1,
                len(containing),
                f"output is not in exactly one deletion root: {relative} -> {containing}",
            )
            occupied.add(containing[0])
            reporting = [
                root
                for root in foundation.DETECTION_ROOTS
                if relative.startswith(root + "/")
            ]
            self.assertEqual(
                1,
                len(reporting),
                f"output is not in exactly one detection root: {relative}",
            )
        self.assertEqual(
            set(foundation.DELETION_ROOTS),
            occupied,
            "a declared deletion root holds no output, or an output escapes them",
        )

    def test_absolute_key_is_rejected(self) -> None:
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validated_output_parts("/etc/passwd")
        self.assertIn("unsafe output key", str(caught.exception))

    def test_relative_key_outside_the_generated_roots_is_rejected(self) -> None:
        """Inside the repository is not the same as ours to write."""
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validated_output_parts("docs/README.md")
        self.assertIn("outside the generated roots", str(caught.exception))

    def test_alias_spellings_of_a_key_outside_the_deletion_scope_are_rejected(
        self,
    ) -> None:
        target = "docs/README.md"
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validated_output_parts(target)
        self.assertIn("outside the generated roots", str(caught.exception))

        for spelling in (
            "docs/README.md/",
            "docs/./README.md",
            "docs//README.md",
        ):
            with self.subTest(spelling=spelling):
                with self.assertRaises(foundation.FoundationError):
                    foundation._validated_output_parts(spelling)

    def test_dot_dot_key_is_rejected(self) -> None:
        with self.assertRaises(foundation.FoundationError):
            foundation._validated_output_parts("packages/contracts/../../escape")

    def test_unrepresentable_components_are_rejected_before_deletion(self) -> None:
        """An embedded NUL or an over-length component raises only at write
        time, after pruning, so admission must catch it first."""
        repo = self._repo()
        stale = self._seed(
            repo, "packages/contracts/generated/stale.json", b"{}"
        )
        for key in (
            "packages/contracts/generated/a\0b.json",
            "packages/contracts/generated/" + "a" * 256 + ".json",
        ):
            with self.subTest(key=key[:40]):
                with self.assertRaises(foundation.FoundationError):
                    foundation._write_outputs(repo, {key: b"{}"})
                self.assertTrue(stale.exists(), "rejection must precede deletion")

    def test_rejected_key_leaves_the_tree_completely_unchanged(self) -> None:
        repo = self._repo()
        stale = self._seed(
            repo, "packages/contracts/generated/stale.json", b"{}"
        )
        before = {r: self._entries(repo, r) for r in foundation.DELETION_ROOTS}

        with self.assertRaises(foundation.FoundationError):
            foundation._write_outputs(
                repo,
                {
                    "packages/contracts/generated/ok.json": b"{}",
                    "docs/README.md": b"hijacked",
                },
            )

        self.assertTrue(stale.exists(), "rejection must precede any deletion")
        for root in foundation.DELETION_ROOTS:
            self.assertEqual(before[root], self._entries(repo, root))

    def test_recursive_complement_deletion_in_every_root(self) -> None:
        """A shallow deleter passes a direct-child test; this one catches it."""
        repo = self._repo()
        for root in foundation.DELETION_ROOTS:
            self._seed(repo, f"{root}/nested/stale.json", b"{}")
            (repo / root / "empty").mkdir(parents=True, exist_ok=True)

        foundation._write_outputs(
            repo,
            {
                f"{root}/keep.json": b"{}"
                for root in foundation.DELETION_ROOTS
            },
        )

        for root in foundation.DELETION_ROOTS:
            with self.subTest(root=root):
                self.assertEqual(
                    [(f"{root}/keep.json", "file")],
                    self._entries(repo, root),
                )

    def test_two_keys_naming_the_same_target_are_rejected(self) -> None:
        class DistinctEqualSpelling(str):
            """Preserve two mapping keys while admission sees ordinary text."""

            def __hash__(self) -> int:
                return id(self)

            def __eq__(self, other: object) -> bool:
                if isinstance(other, DistinctEqualSpelling):
                    return self is other
                return super().__eq__(other)

            def __ne__(self, other: object) -> bool:
                return not self.__eq__(other)

        repo = self._repo()
        stale = self._seed(
            repo, "packages/contracts/generated/stale.json", b"{}"
        )
        first = DistinctEqualSpelling("packages/contracts/generated/x.json")
        second = DistinctEqualSpelling("packages/contracts/generated/x.json")
        outputs = {first: b"a", second: b"b"}
        self.assertEqual(2, len(outputs))
        self.assertEqual(
            foundation._validated_output_parts(first),
            foundation._validated_output_parts(second),
        )
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._write_outputs(repo, outputs)
        self.assertIn("name the same target", str(caught.exception))
        self.assertTrue(stale.exists(), "rejection must precede any deletion")

    def test_existing_output_name_is_refused_rather_than_overwritten(self) -> None:
        """O_EXCL: after pruning nothing should exist, so a name that does is an
        anomaly, and a hard link there must not be truncated through."""
        repo = self._repo()
        outside = repo.parent / f"{repo.name}-linked"
        outside.write_bytes(b"external")
        self.addCleanup(outside.unlink, True)
        target = repo / "packages/contracts/generated/x.json"
        target.parent.mkdir(parents=True, exist_ok=True)

        real_prune = foundation._prune_complement

        def prune_then_plant(dir_fd, relative):
            result = real_prune(dir_fd, relative)
            if relative == "packages/contracts/generated" and not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                os.link(outside, target)
            return result

        with patch.object(foundation, "_prune_complement", prune_then_plant):
            with self.assertRaises(OSError):
                foundation._write_outputs(
                    repo, {"packages/contracts/generated/x.json": b"{}"}
                )
        self.assertEqual(b"external", outside.read_bytes())

    def test_every_generated_root_is_preflighted_before_deletion(self) -> None:
        """A link at the LAST iterated root is refused before any pruning."""
        repo = self._repo()
        marks = {
            root: self._seed(repo, f"{root}/stale.json", b"{}")
            for root in foundation.DELETION_ROOTS
        }
        victim = foundation.DELETION_ROOTS[-1]
        outside = repo.parent / f"{repo.name}-lastroot"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        shutil.rmtree(repo / victim)
        (repo / victim).symlink_to(outside, target_is_directory=True)

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._write_outputs(
                repo, {"packages/contracts/generated/x.json": b"{}"}
            )
        self.assertIn("not a real directory", str(caught.exception))
        for root, path in marks.items():
            if root == victim:
                continue
            with self.subTest(root=root):
                self.assertTrue(
                    path.exists(), f"{root} was pruned before the refusal"
                )

    def test_a_symbolic_link_inside_a_deletion_root_is_refused(self) -> None:
        repo = self._repo()
        root = foundation.DELETION_ROOTS[0]
        outside = repo.parent / f"{repo.name}-link-target"
        outside.write_bytes(b"external")
        self.addCleanup(outside.unlink, True)
        relative = f"{root}/nested/link.json"
        link = repo / relative
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(outside)

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._write_outputs(repo, {f"{root}/output.json": b"{}"})
        self.assertIn("symbolic link", str(caught.exception))
        self.assertIn(relative, str(caught.exception))
        self.assertTrue(link.is_symlink())
        self.assertEqual(b"external", outside.read_bytes())

    def test_a_hard_link_inside_a_deletion_root_is_refused(self) -> None:
        repo = self._repo()
        root = foundation.DELETION_ROOTS[0]
        outside = repo.parent / f"{repo.name}-hard-link-target"
        outside.write_bytes(b"external")
        self.addCleanup(outside.unlink, True)
        relative = f"{root}/nested/alias.json"
        alias = repo / relative
        alias.parent.mkdir(parents=True, exist_ok=True)
        os.link(outside, alias)
        before = outside.stat()

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._write_outputs(repo, {f"{root}/output.json": b"{}"})
        self.assertEqual(
            f"generated root contains a hard-linked file: {relative}",
            str(caught.exception),
        )
        after = outside.stat()
        self.assertTrue(alias.exists())
        self.assertEqual(b"external", outside.read_bytes())
        self.assertEqual(before.st_ino, alias.stat().st_ino)
        self.assertEqual(before.st_nlink, after.st_nlink)
        self.assertEqual(before.st_ctime_ns, after.st_ctime_ns)

    def test_substitution_during_deletion_is_refused(self) -> None:
        repo = self._repo()
        root = foundation.DELETION_ROOTS[0]
        nested = repo / root / "nested"
        self._seed(repo, f"{root}/nested/deep/stale.json", b"stale")
        outside = repo.parent / f"{repo.name}-deletion-target"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        marker = outside / "marker.json"
        marker.write_bytes(b"external")
        real_listdir = foundation.os.listdir
        substituted = False

        def listdir_then_substitute(dir_fd: int) -> list[str]:
            nonlocal substituted
            entries = real_listdir(dir_fd)
            if not substituted and "nested" in entries:
                substituted = True
                shutil.rmtree(nested)
                nested.symlink_to(outside, target_is_directory=True)
            return entries

        with patch.object(foundation.os, "listdir", listdir_then_substitute):
            with self.assertRaises(foundation.FoundationError) as caught:
                foundation._write_outputs(repo, {f"{root}/output.json": b"{}"})
        self.assertTrue(substituted, "the traversal substitution did not run")
        self.assertEqual(
            f"generated root contains a symbolic link: {root}/nested",
            str(caught.exception),
        )
        self.assertTrue(nested.is_symlink())
        self.assertEqual(b"external", marker.read_bytes())

    def test_substitution_during_output_writing_is_refused(self) -> None:
        repo = self._repo()
        root = foundation.DELETION_ROOTS[0]
        parent = repo / root / "pending"
        outside = repo.parent / f"{repo.name}-write-target"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        marker = outside / "marker.json"
        marker.write_bytes(b"external")
        real_write_output = foundation._write_output
        substituted = False
        first_output_existed = False

        def write_then_substitute(
            repo_fd: int, parts: tuple[str, ...], data: bytes
        ) -> None:
            nonlocal substituted, first_output_existed
            relative = "/".join(parts)
            if relative == f"{root}/pending/z.json":
                first_output_existed = (parent / "a.json").is_file()
                shutil.rmtree(parent)
                parent.symlink_to(outside, target_is_directory=True)
                substituted = True
            real_write_output(repo_fd, parts, data)

        with patch.object(foundation, "_write_output", write_then_substitute):
            with self.assertRaises(OSError) as caught:
                foundation._write_outputs(
                    repo,
                    {
                        f"{root}/pending/a.json": b"a",
                        f"{root}/pending/z.json": b"z",
                    },
                )
        self.assertTrue(first_output_existed, "substitution did not follow pruning")
        self.assertTrue(substituted, "the write substitution did not run")
        self.assertIn(caught.exception.errno, {errno.ELOOP, errno.ENOTDIR})
        self.assertIn("pending", str(caught.exception))
        self.assertTrue(parent.is_symlink())
        self.assertEqual(b"external", marker.read_bytes())

    def test_symlinked_ancestor_of_a_deletion_root_is_refused_before_deletion(
        self,
    ) -> None:
        repo = self._repo()
        marks = {
            root: self._seed(repo, f"{root}/stale.json", b"{}")
            for root in foundation.DELETION_ROOTS
        }
        affected_prefix = "packages/testkit/onboarding/"
        victim = next(
            root
            for root in foundation.DELETION_ROOTS
            if root.startswith(affected_prefix)
        )
        ancestor = repo / "packages/testkit/onboarding"
        outside = repo.parent / f"{repo.name}-ancestor-target"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        shutil.rmtree(ancestor)
        ancestor.symlink_to(outside, target_is_directory=True)

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._write_outputs(
                repo, {"packages/contracts/generated/output.json": b"{}"}
            )
        self.assertIn("not a real directory", str(caught.exception))
        self.assertIn(victim, str(caught.exception))
        for root, mark in marks.items():
            if root.startswith(affected_prefix):
                continue
            with self.subTest(root=root):
                self.assertTrue(
                    mark.exists(), f"{root} was pruned before the refusal"
                )

    def test_generation_succeeds_when_deletion_roots_do_not_exist(self) -> None:
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo, ignore_errors=True)
        outputs = {
            f"{root}/cold-bootstrap.json": root.encode("utf-8")
            for root in foundation.DELETION_ROOTS
        }

        foundation._write_outputs(repo, outputs)

        for relative, expected in outputs.items():
            with self.subTest(relative=relative):
                self.assertEqual(expected, (repo / relative).read_bytes())

    def test_unlisted_symlink_inside_a_root_is_reported_as_drift(self) -> None:
        """Skipping non-regular entries silently weakened this check once; a
        link to an outside file must still count as drift."""
        repo, canonical = self._temporary_clone_with_outputs()
        outside = repo.parent / f"{repo.name}-stray"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (outside / "stray.json").write_bytes(b"{}")
        relative = "packages/contracts/stray.json"
        (repo / relative).symlink_to(outside / "stray.json")

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(
                repo, canonical
            )
        self.assertIn("generated file set drift", str(caught.exception))
        self.assertIn(relative, str(caught.exception))

    def test_expected_reads_go_through_the_held_descriptor(self) -> None:
        """Checking with an anchored helper and then reading by path is
        check-then-use; the read must use the descriptor the check proved."""
        repo = self._repo()
        self._seed(repo, "packages/contracts/generated/x.json", b"inside")
        outside = repo.parent / f"{repo.name}-read"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (outside / "x.json").write_bytes(b"outside")

        repo_fd = os.open(repo, foundation._DIR_FLAGS)
        try:
            data = foundation._anchored_read(
                repo_fd, "packages/contracts/generated/x.json"
            )
        finally:
            os.close(repo_fd)
        self.assertEqual(b"inside", data)

        shutil.rmtree(repo / "packages/contracts/generated")
        (repo / "packages/contracts/generated").symlink_to(
            outside, target_is_directory=True
        )
        repo_fd = os.open(repo, foundation._DIR_FLAGS)
        try:
            with self.assertRaises(foundation.FoundationError):
                foundation._anchored_read(
                    repo_fd, "packages/contracts/generated/x.json"
                )
        finally:
            os.close(repo_fd)

    def test_check_path_refuses_a_symlinked_generated_root(self) -> None:
        """rglob from repo / root resolves that root, so a directory link made
        the validator accept bytes that are not in the repository."""
        repo, canonical = self._temporary_clone_with_outputs()
        root = "packages/policy-model"
        moved = repo.parent / "moved-policy-model"
        shutil.move(str(repo / root), str(moved))
        (repo / root).symlink_to(moved, target_is_directory=True)
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(
                repo, canonical
            )
        self.assertIn("not a real directory", str(caught.exception))

    @classmethod
    def _canonical_outputs(cls) -> dict[str, bytes]:
        """Build once, here. Relying on FoundationTests.setUpClass would be an
        ordering trap: unittest loads classes alphabetically, so this class
        runs first and that attribute does not exist yet."""
        cached = getattr(cls, "_outputs_cache", None)
        if cached is None:
            cached = foundation.build_outputs(REPO)
            cls._outputs_cache = cached
        return cached

    def test_unlisted_file_inside_a_generated_root_is_drift(self) -> None:
        repo, canonical = self._temporary_clone_with_outputs()
        unlisted = "packages/contracts/not-generated.json"
        (repo / unlisted).write_bytes(b"{}")
        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(repo, canonical)
        self.assertIn("generated file set drift", str(caught.exception))
        self.assertIn(unlisted, str(caught.exception))

    def test_stale_directory_inside_a_generated_root_is_drift(self) -> None:
        repo, canonical = self._temporary_clone_with_outputs()
        relative = "packages/contracts/generated/stale/empty"
        (repo / relative).mkdir(parents=True)

        with self.assertRaises(foundation.FoundationError) as caught:
            foundation._validate_foundation_outputs_against_canonical(
                repo, canonical
            )
        self.assertIn("generated file set drift", str(caught.exception))
        self.assertIn("stale directories", str(caught.exception))
        self.assertIn(relative, str(caught.exception))


# These prove a named covering test still exists and does not swallow its own
# failure; they do not prove that the test is adequate.
PLAN_OBLIGATIONS = {
    "O1": (
        "test_exact_regeneration_and_validation",
        "test_command_test_uses_one_frozen_canonical_build",
        "test_canonical_snapshot_is_exact",
        "test_generation_succeeds_when_deletion_roots_do_not_exist",
    ),
    "O2": (
        "test_uncommitted_canonical_change_cannot_change_generation",
        "test_compiled_policy_resources_are_manifest_bound_and_not_resolved",
        "test_policy_is_minimised_and_never_promotes_itself",
        "test_synthetic_assurance_labels_do_not_create_real_assurance_claims",
    ),
    "O3": (
        "test_no_non_generated_path_is_inside_any_deletion_root",
        "test_deletion_roots_cover_exactly_the_generated_output_directories",
        "test_drift_exemptions_are_exactly_the_declared_component_root_files",
        "test_a_claim_inside_a_deletion_root_is_refused",
    ),
    "O4": (
        "test_exact_regeneration_and_validation",
        "test_committed_generated_artifact_drift_fails_by_name",
        "test_recursive_complement_deletion_in_every_root",
        "test_unlisted_file_inside_a_generated_root_is_drift",
        "test_unlisted_symlink_inside_a_root_is_reported_as_drift",
        "test_stale_directory_inside_a_generated_root_is_drift",
        "test_drift_exemptions_are_exactly_the_declared_component_root_files",
        "test_an_extra_drift_exemption_cannot_hide_a_component_root_file",
        "test_detection_roots_cover_every_component_root_that_is_written_into",
        "test_unsorted_standard_impacts_are_refused_on_disk",
        "test_the_committed_ownership_declaration_is_accepted",
        "test_a_component_root_claim_may_only_name_a_component_manifest",
        "test_a_claim_outside_every_detection_root_is_refused",
        "test_a_malformed_or_escaping_claim_spelling_is_refused",
        "test_a_well_formed_subtree_claim_is_refused_by_this_gate",
        "test_an_unsorted_or_repeated_claim_is_refused",
        "test_a_claim_without_a_well_formed_owning_task_is_refused",
        "test_a_malformed_declaration_entry_is_refused",
        "test_a_declared_file_below_a_component_root_is_claimed_not_drift",
    ),
    "O5": (
        "test_absolute_key_is_rejected",
        "test_relative_key_outside_the_generated_roots_is_rejected",
        "test_dot_dot_key_is_rejected",
        "test_alias_spellings_of_a_key_outside_the_deletion_scope_are_rejected",
        "test_two_keys_naming_the_same_target_are_rejected",
        "test_unrepresentable_components_are_rejected_before_deletion",
        "test_rejected_key_leaves_the_tree_completely_unchanged",
    ),
    "O6": (
        "test_a_symbolic_link_inside_a_deletion_root_is_refused",
        "test_every_generated_root_is_preflighted_before_deletion",
        "test_check_path_refuses_a_symlinked_generated_root",
        "test_expected_reads_go_through_the_held_descriptor",
        "test_existing_output_name_is_refused_rather_than_overwritten",
        "test_a_hard_link_inside_a_deletion_root_is_refused",
        "test_substitution_during_deletion_is_refused",
        "test_substitution_during_output_writing_is_refused",
        "test_symlinked_ancestor_of_a_deletion_root_is_refused_before_deletion",
    ),
    "O7": (
        "test_canonical_snapshot_is_exact",
        "test_uncommitted_canonical_change_cannot_change_generation",
        "test_reproducibility_manifest_binds_generator_and_every_other_output",
        "test_the_ownership_declaration_cannot_reach_output_construction",
    ),
    "O8": (
        "test_exact_regeneration_and_validation",
        "test_reproducibility_manifest_binds_generator_and_every_other_output",
        "test_canonical_delta_generated_contracts_and_semantic_vectors",
    ),
    "O9": (
        "test_canonical_delta_generated_contracts_and_semantic_vectors",
        "test_canonical_supporting_schema_shapes_and_byte_ceilings",
    ),
    "O10": (
        "test_every_repository_schema_is_closed_and_executable",
        "test_contract_vectors_are_real_executed_schema_cases",
        "test_canonical_delta_generated_contracts_and_semantic_vectors",
    ),
    "O11": (
        "test_attempt_history_ignores_unrelated_historical_ledger_rules",
        "test_historical_task_snapshot_fails_closed",
        "test_attempt_history_rejects_ambiguous_target_snapshot",
    ),
    "O12": (
        "test_plan_obligation_covering_tests_exist",
        "test_plan_covering_tests_do_not_swallow_expected_failures",
    ),
}


class PlanObligationCoverageTests(unittest.TestCase):
    def test_plan_obligation_covering_tests_exist(self) -> None:
        coverage_sources = (
            Path(__file__),
            REPO / "automation/tests/test_candidate.py",
        )
        functions_by_name: dict[
            str, list[ast.FunctionDef | ast.AsyncFunctionDef]
        ] = {}
        for source in coverage_sources:
            tree = ast.parse(source.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name.startswith("test_")
                ):
                    functions_by_name.setdefault(node.name, []).append(node)

        mapped_names = {
            test_name
            for covering_tests in PLAN_OBLIGATIONS.values()
            for test_name in covering_tests
        }
        missing = {
            obligation: sorted(
                test_name
                for test_name in covering_tests
                if test_name not in functions_by_name
            )
            for obligation, covering_tests in PLAN_OBLIGATIONS.items()
            if any(
                test_name not in functions_by_name
                for test_name in covering_tests
            )
        }
        self.assertEqual({}, missing)
        ambiguous = {
            name: len(functions_by_name[name])
            for name in sorted(mapped_names)
            if len(functions_by_name.get(name, ())) != 1
        }
        self.assertEqual({}, ambiguous)

        def is_trivial(
            function: ast.FunctionDef | ast.AsyncFunctionDef,
        ) -> bool:
            body = list(function.body)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body = body[1:]
            return not body or all(
                isinstance(statement, ast.Pass)
                or (
                    isinstance(statement, ast.Return)
                    and statement.value is None
                )
                for statement in body
            )

        trivial = sorted(
            name
            for name in mapped_names
            if name in functions_by_name
            and len(functions_by_name[name]) == 1
            and is_trivial(functions_by_name[name][0])
        )
        self.assertEqual([], trivial)

    def test_plan_covering_tests_do_not_swallow_expected_failures(self) -> None:
        # Both sources, matching its sibling above. Reading only this file left
        # the three O11 covering tests in test_candidate.py unscanned; they
        # contain no handler today, so that was latent rather than active.
        trees = [
            ast.parse(source.read_text(encoding="utf-8"))
            for source in (
                Path(__file__),
                REPO / "automation/tests/test_candidate.py",
            )
        ]

        def caught_names(node: ast.expr | None) -> set[str]:
            if isinstance(node, ast.Name):
                return {node.id}
            if isinstance(node, ast.Attribute):
                return {node.attr}
            if isinstance(node, ast.Tuple):
                return {
                    name
                    for element in node.elts
                    for name in caught_names(element)
                }
            return set()

        def references_name(node: ast.AST, name: str | None) -> bool:
            return bool(name) and any(
                isinstance(child, ast.Name)
                and isinstance(child.ctx, ast.Load)
                and child.id == name
                for child in ast.walk(node)
            )

        def unconditional(body: list[ast.stmt]):
            """Statements that run whenever the handler runs.

            ast.walk also reaches code that cannot execute. An earlier version
            of this check required a re-raise to be a direct statement but left
            the fail and assert arms on ast.walk, so a reviewer bypassed it
            with `self.fail(...)` under `if False:`, after a `return`, and
            inside an uncalled nested function. Everything a handler offers as
            proof must be reachable by construction, so a conditional, a loop,
            a nested try, a nested function and a lambda are all excluded. A
            `with` block is not: it always enters.
            """
            for statement in body:
                yield statement
                if isinstance(statement, ast.With):
                    yield from unconditional(statement.body)
                if isinstance(
                    statement, (ast.Return, ast.Continue, ast.Break, ast.Raise)
                ):
                    # Nothing after a transfer of control executes. Without
                    # this, `except E: return` followed by `self.fail(...)`
                    # offered dead code as proof; my own probe of the previous
                    # fix found exactly that residue.
                    return

        def asserts_caught_failure(handler: ast.ExceptHandler) -> bool:
            for statement in unconditional(handler.body):
                if isinstance(statement, ast.Raise):
                    return True
                if not isinstance(statement, ast.Expr):
                    continue
                node = statement.value
                if not isinstance(node, ast.Call) or not isinstance(
                    node.func, ast.Attribute
                ):
                    continue
                if node.func.attr == "fail":
                    return True
                if node.func.attr.startswith("assert") and references_name(
                    node, handler.name
                ):
                    return True
            return False

        offenders: list[tuple[str, int]] = []
        for function in (
            node
            for tree in trees
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
        ):
            for attempt in (
                node
                for node in ast.walk(function)
                # ast.TryStar is NOT a subclass of ast.Try, so an
                # `except* Exception: pass` handler was never visited at all.
                if isinstance(node, (ast.Try, ast.TryStar))
            ):
                for handler in attempt.handlers:
                    # A bare `except:` and a broad `except Exception:` swallow
                    # the same failures as the named ones, so matching only the
                    # two exact names let `except Exception: continue` through.
                    caught = caught_names(handler.type)
                    relevant = handler.type is None or bool(
                        caught
                        & {
                            "OSError",
                            "FoundationError",
                            "Exception",
                            "BaseException",
                            # Swallowing this discards a unittest assertion
                            # outright, which is at least as inert as
                            # discarding the error under test.
                            "AssertionError",
                        }
                    )
                    if relevant and not asserts_caught_failure(handler):
                        offenders.append((function.name, handler.lineno))
        self.assertEqual([], sorted(set(offenders)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
