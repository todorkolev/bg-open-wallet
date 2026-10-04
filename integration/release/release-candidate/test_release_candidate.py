from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock
import zipfile

import release_candidate


ROOT = release_candidate.repository_root()
MODULES = release_candidate._load_release_modules(ROOT)
FINALIZATION = MODULES["finalization"]
CANONICAL = MODULES["canonical"]
MOBILE = MODULES["mobile_assessment"]
ORACLES = tuple(row.oracle for row in FINALIZATION.parse_unresolved_ledger(root=ROOT))
ROWS = {row.oracle: row for row in FINALIZATION.parse_unresolved_ledger(root=ROOT)}
MODULE_ROOT = Path(__file__).resolve().parent
TRACE = json.loads(
    (
        ROOT
        / "packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json"
    ).read_bytes()
)
TRACE_ARTIFACTS = TRACE["bundle"]["artifacts"]
RUN_ID = "AAECAwQFBgcICQoLDA0ODw"
RUN_START = "2026-09-01T00:00:00Z"
RUN_EXPIRES = "2026-09-03T00:00:00Z"
PERFORMED_AT = "2026-09-01T12:00:00Z"


def _scratch() -> tempfile.TemporaryDirectory[str]:
    root = Path(
        os.environ.get(
            "BGOW_RELEASE_CANDIDATE_SCRATCH",
            Path.home() / "bgow-scratch/bgow-045/scratch",
        )
    )
    root.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="release-candidate-", dir=root)


def _valid_physical_ipa() -> bytes:
    buffer = io.BytesIO()
    rows = (
        ("Payload/BGOpenWallet.app/BGOpenWallet", b"executable"),
        ("Payload/BGOpenWallet.app/Info.plist", b"plist"),
    )
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, content in rows:
            info = zipfile.ZipInfo(path)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def _write(root: Path, relative: str | Path, raw: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def _write_jcs(root: Path, relative: str | Path, value: object) -> None:
    _write(root, relative, CANONICAL.canonicalize(value))


def _copy(root: Path, relative: str | Path) -> None:
    source = ROOT / relative
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _key(private: int, logical_key_id: str, *, state: str = "CURRENT") -> tuple[dict[str, object], bytes, str]:
    point = MODULES["crypto"]._p256_multiply(private)
    assert point is not None
    x = point[0].to_bytes(32, "big")
    y = point[1].to_bytes(32, "big")
    spki = MODULES["crypto"].P256_SPKI_PREFIX + x + y
    digest = hashlib.sha256(spki).digest()
    kid = f"{logical_key_id}.{_b64url(digest)}"
    row = {
        "activation_sequence": 1,
        "algorithm": "ES256",
        "artifact_ids": ["EVIDENCE_SYNTHETIC_RESULT_DSSE"],
        "certificate_der_sha256": "NONE",
        "key_version_id": kid,
        "logical_key_id": logical_key_id,
        "public_jwk": {"crv": "P-256", "kty": "EC", "x": _b64url(x), "y": _b64url(y)},
        "purpose": "TEST_BOUND_VERIFICATION_AUTHORITY",
        "signing_not_after": RUN_EXPIRES,
        "signing_not_before": RUN_START,
        "spki_sha256": digest.hex(),
        "state": state,
        "valid_from": RUN_START,
        "valid_until": RUN_EXPIRES,
    }
    return row, spki, kid


def _p1363_signature(message: bytes, private: int, nonce: int) -> bytes:
    point = MODULES["crypto"]._p256_multiply(nonce)
    assert point is not None
    r = point[0] % MODULES["crypto"].P256_N
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    s = (pow(nonce, -1, MODULES["crypto"].P256_N) * (z + r * private)) % MODULES["crypto"].P256_N
    if s > MODULES["crypto"].P256_N // 2:
        s = MODULES["crypto"].P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _compact_jws(payload: dict[str, object], private: int, kid: str) -> bytes:
    header = {"alg": "ES256", "kid": kid, "typ": MODULES["trust_capsule"].BOOTSTRAP_MEDIA_TYPE}
    first = _b64url(CANONICAL.canonicalize(header))
    second = _b64url(CANONICAL.canonicalize(payload))
    signing_input = f"{first}.{second}".encode("ascii")
    return signing_input + b"." + _b64url(_p1363_signature(signing_input, private, 19)).encode("ascii")


def _stage_ledger(root: Path) -> None:
    _copy(root, FINALIZATION.LEDGER_PATH)


def _stage_context_and_bootstrap(root: Path, *, authority_state: str = "CURRENT") -> tuple[int, str]:
    bootstrap_private = 7
    receipt_private = 11
    bootstrap_row, bootstrap_spki, bootstrap_kid = _key(
        bootstrap_private, MODULES["trust_capsule"].BOOTSTRAP_KEY_ID
    )
    receipt_row, _receipt_spki, receipt_kid = _key(
        receipt_private, release_candidate.RECEIPT_SIGNER_LOGICAL_KEY_ID, state=authority_state
    )
    payload = {
        "bootstrap_signer_spki_sha256": hashlib.sha256(bootstrap_spki).hexdigest(),
        "execution_overlay": release_candidate.EXECUTION_OVERLAY,
        "expires_at": RUN_EXPIRES,
        "generated_at": "2026-08-31T23:55:00Z",
        "initial_monotonic_chain_genesis_digests": {
            "PROJECTION_RP_REGISTRY": "a" * 64,
            "STATUS_PID_PAIR_SNAPSHOT": "b" * 64,
            "TRUSTED_TIME_SIGNED_ANCHOR": "c" * 64,
        },
        "initial_trust_projection_signer_key_version_id": bootstrap_kid,
        "key_history": [receipt_row, bootstrap_row],
        "profile_id": "synthetic-run-trust-bootstrap-v1",
        "run_id": RUN_ID,
        "run_start": RUN_START,
        "schema_version": 1,
        "trust_roots": [],
    }
    bootstrap = _compact_jws(payload, bootstrap_private, bootstrap_kid)
    owner = MODULES["lock_index"].REQUIRED_OWNER_LOCKS[1]
    _copy(root, owner["schema_path"])
    context = copy.deepcopy(TRACE_ARTIFACTS[owner["schema_path"]])
    context.update({
        "bootstrap_compact_jws_sha256": hashlib.sha256(bootstrap).hexdigest(),
        "bootstrap_signer_spki_sha256": hashlib.sha256(bootstrap_spki).hexdigest(),
        "expires_at": RUN_EXPIRES,
        "run_id": RUN_ID,
        "run_start": RUN_START,
    })
    _write_jcs(root, owner["path"], context)
    _write(root, release_candidate.TRUST_BOOTSTRAP_PATH, bootstrap)
    return receipt_private, receipt_kid


def _stage_artifact(root: Path, oracle: str, *, valid: bool) -> None:
    row = ROWS[oracle]
    if oracle == "PHYSICAL_IPA":
        _write(root, row.trigger_target, _valid_physical_ipa() if valid else b"not an IPA")
        return
    owner_index = {
        "OWNER_LOCK_1": 0,
        "RUN_CONTEXT": 1,
        "OWNER_LOCK_2": 1,
        "OWNER_LOCK_3": 2,
        "OWNER_LOCK_4": 3,
        "OWNER_LOCK_5": 4,
        "OWNER_LOCK_7": 6,
    }[oracle]
    owner = MODULES["lock_index"].REQUIRED_OWNER_LOCKS[owner_index]
    _copy(root, owner["schema_path"])
    if owner_index == 6:
        value = json.loads((ROOT / "infra/platform/release/fixtures/trivy-trust-accepted.jcs.json").read_bytes())
    else:
        value = copy.deepcopy(TRACE_ARTIFACTS[owner["schema_path"]])
    if not valid:
        value["status"] = "INVALID"
    _write_jcs(root, owner["path"], value)


def _valid_bindings(operation: str, root: Path) -> dict[str, object]:
    if operation == "IPA_PUBLICATION_RETENTION_RUN":
        return {
            "approval_refs_non_linkable": True,
            "authorized_digest_verified_stream": True,
            "cdn_cache_absent": True,
            "crypto_erasure_complete": True,
            "d0_archive_absent": True,
            "installable_before_boundary": True,
            "later_of_boundary": "2026-09-02T00:00:00Z",
            "physical_ipa_sha256": "a" * 64,
            "public_digest_evidence_verifies_after_erasure": True,
            "public_endpoint_absent": True,
        }
    acquisitions = {
        "OSV_ACQUISITION_RUN": "https://storage.googleapis.com/osv-vulnerabilities/all.zip",
        "TRIVY_DB_ACQUISITION_RUN": "oci://ghcr.io/aquasecurity/trivy-db:2",
        "TRIVY_JAVA_DB_ACQUISITION_RUN": "oci://ghcr.io/aquasecurity/trivy-java-db:1",
    }
    if operation in acquisitions:
        return {
            "fetched_at": "2026-09-01T11:59:00Z",
            "object_sha256": "a" * 64,
            "source_uri": acquisitions[operation],
            "stored_bytes": 1,
            "time_proof_sha256": "b" * 64,
        }
    if operation == "TRIVY_REBUILD_REVIEW_RUN":
        return {
            "accepted_status": "ACCEPTED_RELEASE_TRUST_INPUT",
            "clean_rebuild": True,
            "feed_bundle_sha256": "a" * 64,
            "image_digest": "registry.example/trivy@sha256:" + "b" * 64,
            "preactivation_sha256": "c" * 64,
            "review_outcome": "PASS",
            "signature_bundle_sha256": "d" * 64,
        }
    if operation == "TEARDOWN_INVENTORY_SEAL_RUN":
        _copy(root, "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json")
        _copy(root, "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json")
        return {
            "context_lock_sha256": hashlib.sha256((root / FINALIZATION.RUN_CONTEXT_PATH).read_bytes()).hexdigest(),
            "controller_sha256": hashlib.sha256((root / "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json").read_bytes()).hexdigest(),
            "credential_horizon": "2026-09-03T00:00:00Z",
            "inventory_sha256": hashlib.sha256((root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()).hexdigest(),
            "leaf_horizon": "2026-09-03T00:00:00Z",
            "planned_environment_teardown_at": "2026-09-03T00:00:00Z",
            "previous_slot_state": "EMPTY",
            "retention_cap_horizon": "2026-09-03T00:00:00Z",
            "root_horizon": "2026-09-03T00:00:00Z",
            "seal_sequence": 1,
            "source_commit": "1" * 40,
            "status_horizon": "2026-09-03T00:00:00Z",
        }
    if operation.endswith("_IMAGE_PULL_RUN"):
        return {
            "image_reference": f"registry.example/{operation.lower()}@sha256:" + "a" * 64,
            "manifest_sha256": "b" * 64,
            "pulled_at": PERFORMED_AT,
        }
    if operation.endswith("_DIAGNOSTICS_RUN"):
        return {name: True for name in (
            "dependency", "process", "api", "filesystem", "dns", "packet", "endpoint",
            "no_stable_install_id", "retention_at_most_24h",
        )}
    if operation.endswith("_UPGRADE_ROLLBACK_RUN"):
        return {name: True for name in (
            "transactional_migration", "injected_crash_rollback", "no_partial_store",
            "nonexportable_keys_not_exported", "prohibited_downgrade_rejected",
        )}
    privacy = {
        "ONLINE_CROSS_SESSION_UNLINKABILITY_RUN": ("PID_SD_JWT_VC", "CROSS_SESSION"),
        "ONLINE_TWO_RP_UNLINKABILITY_RUN": ("PID_SD_JWT_VC", "TWO_RP"),
        "ONLINE_ISSUER_PROVIDER_COLLUSION_RUN": ("PID_SD_JWT_VC", "ISSUER_PROVIDER_COLLUSION"),
        "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN": ("PID_MDOC", "CROSS_SESSION"),
        "PROXIMITY_TWO_RP_UNLINKABILITY_RUN": ("PID_MDOC", "TWO_RP"),
        "PROXIMITY_ISSUER_PROVIDER_COLLUSION_RUN": ("PID_MDOC", "ISSUER_PROVIDER_COLLUSION"),
    }
    if operation in privacy:
        _copy(root, "infra/platform/release/presentation-privacy-inventory.jcs.json")
        fmt, comparison = privacy[operation]
        inventory = json.loads((root / "infra/platform/release/presentation-privacy-inventory.jcs.json").read_bytes())
        item = next(candidate for candidate in inventory["formats"] if candidate["format"] == fmt)
        return {
            "colluding_parties": ["ISSUER", "WALLET_PROVIDER"] if comparison == "ISSUER_PROVIDER_COLLUSION" else ["RP_1", "RP_2"],
            "comparison": comparison,
            "format": fmt,
            "linked_values": ["age_over_18"],
            "permitted_log_fields": item["permitted_log_fields"],
            "relying_party_observation_count": 2,
            "session_observation_count": 2,
            "wire_visible_values": item["wire_visible_values"],
        }
    raise AssertionError(f"no valid bindings for {operation}")


def _write_receipt(
    root: Path,
    row: object,
    private: int,
    keyid: str,
    *,
    bindings: dict[str, object],
    operation: str | None = None,
    run_id: str = RUN_ID,
    performed_at: str = PERFORMED_AT,
    signed_private: int | None = None,
) -> None:
    payload = CANONICAL.canonicalize({
        "bindings": bindings,
        "operation": operation or row.trigger_selector,
        "oracle": row.oracle,
        "outcome": "PASS",
        "performed_at": performed_at,
        "run_id": run_id,
        "schema_version": 1,
    })
    pae = (
        b"DSSEv1 " + str(len(FINALIZATION.RECEIPT_TYPE)).encode() + b" "
        + FINALIZATION.RECEIPT_TYPE.encode() + b" " + str(len(payload)).encode() + b" " + payload
    )
    signature = _p1363_signature(pae, private if signed_private is None else signed_private, 23)
    _write_jcs(root, row.trigger_target, {
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadType": FINALIZATION.RECEIPT_TYPE,
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(signature).decode("ascii")}],
    })


def _block_for(oracle: str, root: Path = ROOT) -> dict[str, object]:
    matches = [row for row in release_candidate.unresolved_blocks(root, MODULES) if row["oracle"] == oracle]
    if len(matches) != 1:
        raise AssertionError(f"{oracle} did not produce exactly one unresolved block: {len(matches)}")
    return matches[0]


class ReleaseCandidateTests(unittest.TestCase):
    maxDiff = None

    def test_candidate_assessment_executes_real_closure_and_rejects_pass(self) -> None:
        assessment = release_candidate.materialize_assessment(ROOT)
        self.assertEqual(assessment["verdict"], release_candidate.VERDICT)
        self.assertIs(assessment["release_candidate_pass"], False)
        # The exact C binding belongs to the external cut record.  The sealed
        # verifier deliberately receives no Git metadata, so emitting a
        # source_commit here would either be a guess or a self-reference.
        self.assertNotIn("source_commit", assessment)
        unresolved = {row["oracle"] for row in assessment["unresolved_qualification"]}
        self.assertEqual(len(assessment["unresolved_qualification"]), 27)
        self.assertEqual(set(ORACLES) - unresolved, {"OWNER_LOCK_1", "OWNER_LOCK_3"})
        checks = {row["check"]: row for row in assessment["executed_repository_checks"]}
        self.assertEqual(checks["artifact_set_contract"]["artifact_rows"], 21)
        self.assertEqual(checks["artifact_set_contract"]["artifact_families"], 20)
        self.assertEqual(checks["generated_binding_graph"]["edges"], 27)
        self.assertEqual(checks["six_field_successor_and_rollback_identity_contract"]["identity_fields"], 6)
        self.assertEqual(checks["three_mobsf_authoritative_tool_row_and_pass_contracts"]["comparison_count"], 3)
        self.assertEqual(len(FINALIZATION.unresolved_rows(root=ROOT)), 27)

    def test_candidate_cut_record_is_absent_from_tree(self) -> None:
        MODULES["cut_record"].assert_absent_from_tree(ROOT)
        records = [
            path.relative_to(ROOT).as_posix()
            for path in ROOT.rglob("candidate-cut-record.jcs.json")
        ]
        self.assertEqual(records, [])

    def test_sealed_content_closure_rejects_component_manifest_byte_mutation(self) -> None:
        registry = MODULES["finalization"]._component_registry()
        with _scratch() as directory:
            mirror = Path(directory)
            paths = {path for path, _kind in registry.fixed_index_rows()}
            for search_root in [ROOT, *(ROOT / prefix[:-1] for prefix in registry.RECURSIVE_ROOTS)]:
                if not search_root.exists():
                    continue
                candidates = search_root.iterdir() if search_root == ROOT else search_root.rglob("*")
                for candidate in candidates:
                    relative = candidate.relative_to(ROOT).as_posix()
                    if candidate.is_file() and registry.is_native_lock(relative):
                        paths.add(relative)
            for relative in paths:
                source = ROOT / relative
                if source.is_file():
                    target = mirror / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
            release_candidate._content_derived_registry_closure(
                mirror, MODULES["finalization"]
            )
            changed = mirror / registry.COMPONENTS[0].path
            changed.write_bytes(changed.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "not exact RFC-8785 JCS bytes"):
                release_candidate._content_derived_registry_closure(
                    mirror, MODULES["finalization"]
                )

    def test_every_ledger_oracle_has_named_lift_and_refusal_tests(self) -> None:
        self.assertEqual(len(ORACLES), 29)
        self.assertEqual(len(set(ORACLES)), 29)
        expected_tests = {
            name
            for oracle in ORACLES
            for name in (
                f"test_oracle_{oracle.lower()}_valid_input_lifts_gate",
                f"test_oracle_{oracle.lower()}_invalid_input_refuses_gate",
            )
        }
        actual_tests = {name for name in dir(type(self)) if name.startswith("test_oracle_")}
        self.assertEqual(actual_tests, expected_tests)
        obligations = (MODULE_ROOT / "release-candidate-obligations.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(obligations[0], "obligation\ttest\texpected_result")
        rows = [line.split("\t") for line in obligations[1:]]
        self.assertTrue(all(len(row) == 3 and all(row) for row in rows))
        mapped = [row[1] for row in rows]
        self.assertTrue(all(hasattr(type(self), name) for name in mapped))
        oracle_rows = [row for row in rows if row[0].startswith("ORACLE_")]
        self.assertEqual(len(oracle_rows), 58)
        self.assertEqual(
            {row[0].removeprefix("ORACLE_").rsplit("_", 1)[0] for row in oracle_rows},
            set(ORACLES),
        )

    def test_resolving_physical_ipa_lifts_only_its_own_block(self) -> None:
        with _scratch() as directory:
            scratch = Path(directory)
            ledger_target = scratch / FINALIZATION.LEDGER_PATH
            ledger_target.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / FINALIZATION.LEDGER_PATH, ledger_target)
            ipa = scratch / "infra/platform/release/inputs/ios-wallet-physical.ipa"
            ipa.parent.mkdir(parents=True)
            ipa.write_bytes(_valid_physical_ipa())
            pending = release_candidate.unresolved_blocks(scratch, MODULES)
            self.assertEqual(len(pending), 28)
            self.assertNotIn("PHYSICAL_IPA", {row["oracle"] for row in pending})
            self.assertEqual(
                {row["oracle"] for row in pending},
                set(ORACLES) - {"PHYSICAL_IPA"},
            )

    def test_execution_evidence_dependency_is_explicit_until_context_and_authority_exist(self) -> None:
        blocks = release_candidate.unresolved_blocks(ROOT, MODULES)
        execution = [row for row in blocks if row["required_input_kind"] == "EXECUTION_EVIDENCE"]
        self.assertEqual(len(execution), 21)
        self.assertTrue(all(row["dependencies"] == ["RUN_CONTEXT"] for row in execution))
        self.assertTrue(all(row["dependency_state"].startswith("UNRESOLVED_") for row in execution))

    def test_receipt_signature_authority_run_operation_expiry_and_source_bindings_refuse(self) -> None:
        oracle = "OSV_ACQUISITION_RUN"
        row = ROWS[oracle]
        cases = ("signature", "authority", "run", "operation", "expiry", "source")
        for case in cases:
            with self.subTest(case=case), _scratch() as directory:
                scratch = Path(directory)
                _stage_ledger(scratch)
                private, keyid = _stage_context_and_bootstrap(scratch)
                bindings = _valid_bindings(row.trigger_selector, scratch)
                kwargs: dict[str, object] = {}
                if case == "signature":
                    kwargs["signed_private"] = 13
                elif case == "authority":
                    keyid = "evidence-dsse-signer." + _b64url(b"x" * 32)
                elif case == "run":
                    kwargs["run_id"] = "AQEBAQEBAQEBAQEBAQEBAQ"
                elif case == "operation":
                    kwargs["operation"] = "TRIVY_DB_ACQUISITION_RUN"
                elif case == "expiry":
                    kwargs["performed_at"] = RUN_EXPIRES
                elif case == "source":
                    bindings["source_uri"] = "https://wrong.example.invalid/all.zip"
                _write_receipt(scratch, row, private, keyid, bindings=bindings, **kwargs)
                self.assertIn(oracle, {block["oracle"] for block in release_candidate.unresolved_blocks(scratch, MODULES)})

    def test_assessment_is_canonical_and_has_no_forbidden_claim(self) -> None:
        raw = release_candidate.canonical_assessment_bytes(ROOT)
        parsed = CANONICAL.load_canonical(raw, "release candidate assessment")
        self.assertEqual(CANONICAL.canonicalize(parsed), raw)
        self.assertEqual(parsed["claim_scope"], release_candidate.PROJECT_EVIDENCE_LABEL)
        self.assertIs(parsed["release_candidate_pass"], False)
        self.assertNotIn(parsed["verdict"], {"PASS", "CERTIFIED", "PRODUCTION_READY"})
        self.assertEqual(parsed["refused_substitution_count"], 27)

    def test_three_mobsf_rows_require_both_authorities_and_literal_pass(self) -> None:
        toolchains = json.loads((ROOT / "scripts/build/toolchains.lock.json").read_bytes())
        authoritative = toolchains["mobile_static_assessment"]
        android = release_candidate._qualification_tool_row(
            ROOT,
            MODULES,
            Path("packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json"),
        )
        ios = release_candidate._qualification_tool_row(
            ROOT,
            MODULES,
            Path("packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json"),
        )
        for artifact_id, qualification_row in (
            ("android-verifier-apk", android),
            ("android-wallet-apk", android),
            ("ios-wallet-physical-ipa", ios),
        ):
            with self.subTest(artifact_id=artifact_id):
                exact = MOBILE.require_byte_identical_tool_row(
                    authoritative,
                    accepted_qualification_lock={"static_assessment_tool": qualification_row},
                    accepted_toolchains_lock=toolchains,
                )
                self.assertEqual(exact, CANONICAL.canonicalize(authoritative))
                MOBILE._require_pass_outcome("PASS")
        wrong = copy.deepcopy(authoritative)
        wrong["version"] = wrong["version"] + "-wrong"
        with self.assertRaisesRegex(CANONICAL.CanonicalError, "qualification lock row"):
            MOBILE.require_byte_identical_tool_row(
                wrong,
                accepted_qualification_lock={"static_assessment_tool": android},
                accepted_toolchains_lock=toolchains,
            )
        with self.assertRaisesRegex(CANONICAL.CanonicalError, "non-PASS result rejects before DSSE"):
            MOBILE._require_pass_outcome("FAIL")

    def test_capability_route_and_signing_overlay_reconcile(self) -> None:
        result = release_candidate.reconcile_capability_and_signing_overlay(ROOT)
        self.assertEqual(result["capability_rows"], 57)
        self.assertGreater(result["inactive_capability_rows"], 0)
        self.assertEqual(result["disabled_branch_rows"], 4)
        self.assertGreater(result["reconciled_route_cases"], 0)

    def test_repository_check_cut_record_break_one_byte_goes_red(self) -> None:
        with _scratch() as directory:
            scratch = Path(directory)
            value = {
                "candidate_cut_at": "2026-09-01T12:00:00Z",
                "candidate_cut_time_proof_jws_sha256": "a" * 64,
                "execution_overlay": release_candidate.EXECUTION_OVERLAY,
                "implementation_lock_index_digest": "b" * 64,
                "profile_id": release_candidate.PROFILE_ID,
                "release_run_context_lock_sha256": "c" * 64,
                "run_id": RUN_ID,
                "schema_version": 1,
                "source_commit": "a" * 40,
                "vulnerability_feed_bundle_digest": "sha256:" + "d" * 64,
            }
            raw = CANONICAL.canonicalize(value)
            path = scratch / "infra/platform/release/almost-cut.json"
            _write(scratch, path.relative_to(scratch), raw[:-1])
            with mock.patch.object(MODULES["cut_record"], "_require_source_commit_resolves"):
                MODULES["cut_record"].assert_absent_from_tree(scratch)
                with path.open("ab") as stream:
                    stream.write(raw[-1:])
                with self.assertRaisesRegex(CANONICAL.CanonicalError, "cut record is committed"):
                    MODULES["cut_record"].assert_absent_from_tree(scratch)

    def test_repository_check_artifact_set_break_one_byte_goes_red(self) -> None:
        raw = (ROOT / "infra/platform/release/fixtures/artifact-set.jcs.json").read_bytes()
        MODULES["artifact_set"].validate_artifact_set(raw)
        with self.assertRaises(CANONICAL.CanonicalError):
            MODULES["artifact_set"].validate_artifact_set(raw + b" ")

    def test_repository_check_binding_graph_break_one_byte_goes_red(self) -> None:
        with _scratch() as directory:
            scratch = Path(directory)
            shutil.copytree(ROOT / "packages/contracts/generated", scratch / "packages/contracts/generated")
            MODULES["evidence"].check_binding_edges(scratch)
            path = next((scratch / "packages/contracts/generated").rglob("*.schema.json"))
            path.write_bytes(path.read_bytes() + b"x")
            with self.assertRaises((CANONICAL.CanonicalError, json.JSONDecodeError)):
                MODULES["evidence"].check_binding_edges(scratch)

    def test_repository_check_identity_break_one_byte_goes_red(self) -> None:
        raw = (ROOT / "infra/platform/release/fixtures/manifest-genesis.jcs.json").read_bytes()
        identity = MODULES["release_identity"]
        original = json.loads(raw)
        self.assertEqual(identity.validate_manifest_payload(original), original)
        self.assertEqual(len(identity.artifact_identity(original)), 6)
        for field in identity.ARTIFACT_IDENTITY_FIELDS:
            with self.subTest(field=field):
                changed = {**original, field: "!" + original[field][1:]}
                changed_raw = CANONICAL.canonicalize(changed)
                self.assertEqual(len(changed_raw), len(raw))
                self.assertEqual(sum(left != right for left, right in zip(raw, changed_raw)), 1)
                parsed = json.loads(changed_raw)
                with self.assertRaisesRegex(CANONICAL.CanonicalError, f"manifest\\.{field}"):
                    identity.validate_manifest_payload(parsed)

    def test_repository_check_mobsf_break_one_byte_goes_red(self) -> None:
        with _scratch() as directory:
            scratch = Path(directory)
            for relative in (
                "scripts/build/toolchains.lock.json",
                "scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json",
                "scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json",
                "scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json",
                "scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json",
                "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json",
                "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json",
                "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json",
            ):
                _copy(scratch, relative)
            toolchains = json.loads((scratch / "scripts/build/toolchains.lock.json").read_bytes())
            schema = Path(
                "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json"
            )
            qualification = release_candidate._qualification_tool_row(scratch, MODULES, schema)
            MOBILE.require_byte_identical_tool_row(
                toolchains["mobile_static_assessment"],
                accepted_qualification_lock={"static_assessment_tool": qualification},
                accepted_toolchains_lock=toolchains,
            )
            path = scratch / "scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json"
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            changed = release_candidate._qualification_tool_row(scratch, MODULES, schema)
            with self.assertRaisesRegex(CANONICAL.CanonicalError, "qualification lock row"):
                MOBILE.require_byte_identical_tool_row(
                    toolchains["mobile_static_assessment"],
                    accepted_qualification_lock={"static_assessment_tool": changed},
                    accepted_toolchains_lock=toolchains,
                )

    def test_repository_check_capability_overlay_break_one_byte_goes_red(self) -> None:
        with _scratch() as directory:
            scratch = Path(directory)
            for relative in (
                "baseline/test-profiles/onboarding-synthetic-v1.yaml",
                "docs/architecture/release-profiles.md",
                "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json",
            ):
                _copy(scratch, relative)
            release_candidate.reconcile_capability_and_signing_overlay(scratch)
            path = scratch / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
            raw = path.read_bytes()
            offset = raw.index(b"onboarding-synthetic-v1")
            path.write_bytes(raw[:offset] + b"X" + raw[offset + 1:])
            with self.assertRaises(RuntimeError):
                release_candidate.reconcile_capability_and_signing_overlay(scratch)


def _expected_lifted(oracle: str) -> set[str]:
    if oracle in {"RUN_CONTEXT", "OWNER_LOCK_2"}:
        # These two ledger rows deliberately name the same accepted owner-lock
        # bytes. Neither can be lifted in isolation without inventing a second
        # lock or weakening one of the identical validators.
        return {"RUN_CONTEXT", "OWNER_LOCK_2"}
    if ROWS[oracle].trigger_kind is FINALIZATION.TriggerKind.EXECUTION_EVIDENCE:
        return {oracle, "RUN_CONTEXT", "OWNER_LOCK_2"}
    return {oracle}


def _oracle_lift_test(oracle: str):
    def test(self: ReleaseCandidateTests) -> None:
        mutation = os.environ.get("BGOW_RELEASE_CANDIDATE_MUTATION_MODE") == "1"
        with _scratch() as directory:
            scratch = Path(directory)
            _stage_ledger(scratch)
            row = ROWS[oracle]
            if row.trigger_kind is FINALIZATION.TriggerKind.ARTIFACT:
                _stage_artifact(scratch, oracle, valid=not mutation)
            else:
                private, keyid = _stage_context_and_bootstrap(scratch)
                _write_receipt(
                    scratch,
                    row,
                    private,
                    keyid,
                    bindings=_valid_bindings(row.trigger_selector, scratch),
                    signed_private=13 if mutation else None,
                )
            pending = {block["oracle"] for block in release_candidate.unresolved_blocks(scratch, MODULES)}
            self.assertEqual(pending, set(ORACLES) - _expected_lifted(oracle))

    test.__name__ = f"test_oracle_{oracle.lower()}_valid_input_lifts_gate"
    test.__qualname__ = f"ReleaseCandidateTests.{test.__name__}"
    return test


def _oracle_refusal_test(oracle: str):
    def test(self: ReleaseCandidateTests) -> None:
        mutation = os.environ.get("BGOW_RELEASE_CANDIDATE_MUTATION_MODE") == "1"
        with _scratch() as directory:
            scratch = Path(directory)
            _stage_ledger(scratch)
            row = ROWS[oracle]
            if row.trigger_kind is FINALIZATION.TriggerKind.ARTIFACT:
                _stage_artifact(scratch, oracle, valid=mutation)
            else:
                private, keyid = _stage_context_and_bootstrap(scratch)
                bindings = _valid_bindings(row.trigger_selector, scratch)
                if not mutation:
                    if row.trigger_selector in {
                        "OSV_ACQUISITION_RUN", "TRIVY_DB_ACQUISITION_RUN", "TRIVY_JAVA_DB_ACQUISITION_RUN"
                    }:
                        bindings["source_uri"] = "https://wrong.example.invalid/source"
                    else:
                        bindings = {}
                _write_receipt(scratch, row, private, keyid, bindings=bindings)
            block = _block_for(oracle, scratch)
            self.assertEqual(block["reason"], f"UNRESOLVED_{oracle}")
            self.assertEqual(tuple(block["blocked_operations"]), tuple(release_candidate._BLOCKED_OPERATIONS[oracle]))
            self.assertEqual(block["required_producer"], "BGOW-001.44")
            self.assertTrue(block["missing_input"])
            self.assertTrue(block["required_input_path"])
            if row.trigger_kind is FINALIZATION.TriggerKind.EXECUTION_EVIDENCE:
                self.assertEqual(block["dependencies"], ["RUN_CONTEXT"])
                self.assertEqual(block["dependency_state"], "SATISFIED")

    test.__name__ = f"test_oracle_{oracle.lower()}_invalid_input_refuses_gate"
    test.__qualname__ = f"ReleaseCandidateTests.{test.__name__}"
    return test


for _oracle in ORACLES:
    setattr(
        ReleaseCandidateTests,
        f"test_oracle_{_oracle.lower()}_valid_input_lifts_gate",
        _oracle_lift_test(_oracle),
    )
    setattr(
        ReleaseCandidateTests,
        f"test_oracle_{_oracle.lower()}_invalid_input_refuses_gate",
        _oracle_refusal_test(_oracle),
    )


def _flatten(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


if __name__ == "__main__":
    loaded = unittest.defaultTestLoader.loadTestsFromTestCase(ReleaseCandidateTests)
    selected = os.environ.get("BGOW_RELEASE_CANDIDATE_TEST_FILTER", "")
    if selected:
        loaded = unittest.TestSuite(test for test in _flatten(loaded) if selected in test.id())
        if loaded.countTestCases() != 1:
            raise SystemExit(f"test filter must select exactly one test, got {loaded.countTestCases()}: {selected}")
    result = unittest.TextTestRunner(verbosity=2).run(loaded)
    raise SystemExit(0 if result.wasSuccessful() else 1)
