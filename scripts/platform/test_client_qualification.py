from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import base64
import hashlib
from pathlib import Path
import re
import secrets
import stat
import subprocess
import unittest

import yaml

from scripts.platform.client_qualification import (
    LEDGER_PATH,
    RUNNER_RECEIPT_AUTHORITIES,
    Lane,
    ReceiptAuthority,
    ResolverPlan,
    ScopedClientInstaller,
    TrustInputs,
    TriggerKind,
    ValidatedTrust,
    claim_lane_pass,
    load_unresolved,
    parse_unresolved_ledger,
    probe_row,
    resolution_route,
    main,
    validate_then_http,
    validate_transport_trust,
)
from scripts.platform.common import ROOT, PolicyError, canonical, load_profile, sha256_file
from scripts.platform.runtime import (
    validate_client_resolver_declarations,
    validate_compose,
    validate_compose_document,
)


SCRATCH_PARENT = Path.home() / "bgow-scratch/bgow-054/scratch"
RUN_ID = "AQEBAQEBAQEBAQEBAQEBAQ"
RECEIPT_PAYLOAD_TYPE = (
    "application/vnd.bg-open-wallet.client-qualification-receipt.v1+jcs"
)
EVIDENCE_IDENTITIES = {
    "COMPOSE_RESOLUTION_RUN": "compose-resolution-run-receipt-v1",
    "HOST_SPLIT_RESOLVER_RUN": "host-split-resolver-run-receipt-v1",
    "ANDROID_RESOLUTION_TRUST_RUN": "android-resolution-trust-run-receipt-v1",
    "IOS_RESOLUTION_TRUST_RUN": "ios-resolution-trust-run-receipt-v1",
    "BROWSER_RESOLUTION_TRUST_RUN": "browser-resolution-trust-run-receipt-v1",
    "BACKEND_RESOLUTION_TRUST_RUN": "backend-resolution-trust-run-receipt-v1",
    "CLI_RESOLUTION_TRUST_RUN": "cli-resolution-trust-run-receipt-v1",
    "ANDROID_SYSTEM_ASSOCIATION_RUN": "android-system-association-run-receipt-v1",
    "IOS_SYSTEM_ASSOCIATION_RUN": "ios-system-association-run-receipt-v1",
}
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def canon_resolver_plan() -> ResolverPlan:
    address = "192.0.2.53"
    return ResolverPlan(
        zone="bg-open-wallet.test",
        resolver=address,
        eligible_zone_resolvers=(address,),
        public_fallback=False,
        out_of_zone_resolution="UNCHANGED",
        scope="ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY",
        outside_scope_inventory=(),
    )


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P256_P)
    slope %= P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    return x3, (slope * (x1 - x3) - y1) % P256_P


def point_mul(scalar, point=P256_G):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def sign_p1363(private_key: int, data: bytes, nonce: int = 2) -> bytes:
    digest = int.from_bytes(hashlib.sha256(data).digest(), "big")
    point = point_mul(nonce)
    assert point is not None
    r = point[0] % P256_N
    s = pow(nonce, -1, P256_N) * (digest + r * private_key) % P256_N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_scratch(label: str) -> Path:
    SCRATCH_PARENT.mkdir(parents=True, exist_ok=True)
    path = SCRATCH_PARENT / f"{label}-{secrets.token_hex(8)}"
    path.mkdir(mode=0o700)
    return path


def delete_scratch(path: Path) -> None:
    if not path.exists():
        return
    for child in sorted(path.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if child.is_symlink() or child.is_file():
            child.unlink()
        else:
            child.rmdir()
    path.rmdir()


def run(command: list[str], *, cwd: Path) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        raise AssertionError(f"COMMAND_FAILED:{command}:{completed.stdout}")
    return completed.stdout


def certificate_time(path: Path, field: str) -> datetime:
    output = run(["openssl", "x509", "-in", str(path), f"-{field}", "-noout"], cwd=path.parent)
    value = output.strip().split("=", 1)[1]
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def rfc3339(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_certificates(root: Path, authorities: tuple[str, ...]) -> dict[str, bytes | datetime]:
    san_lines = "\n".join(f"DNS.{index} = {name}" for index, name in enumerate(authorities, 1))
    root_config = """[req]
prompt = no
distinguished_name = dn
x509_extensions = v3_ca
[dn]
CN = BGOW offline qualification root
[v3_ca]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
nameConstraints = critical,permitted;DNS:.bg-open-wallet.test
"""
    (root / "root.cnf").write_text(root_config, encoding="ascii")
    run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-sha256", "-days", "90",
            "-config", "root.cnf", "-keyout", "root.key", "-out", "root.pem",
        ],
        cwd=root,
    )

    def leaf_config(eku: str, sans: str) -> str:
        return f"""[req]
prompt = no
distinguished_name = dn
[dn]
CN = BGOW_SYNTHETIC_RUN_EDGE_NON_AUTHORITATIVE_NAME_ONLY
[v3_leaf]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = {eku}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = @alt_names
[alt_names]
{sans}
"""

    def create_leaf(name: str, eku: str, sans: str, ca_prefix: str = "root") -> None:
        (root / f"{name}.cnf").write_text(leaf_config(eku, sans), encoding="ascii")
        run(
            [
                "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-nodes", "-sha256", "-config",
                f"{name}.cnf", "-keyout", f"{name}.key", "-out", f"{name}.csr",
            ],
            cwd=root,
        )
        run(
            [
                "openssl", "x509", "-req", "-in", f"{name}.csr", "-CA",
                f"{ca_prefix}.pem", "-CAkey", f"{ca_prefix}.key", "-set_serial",
                str(10 + len(name)), "-days", "60", "-sha256", "-extfile",
                f"{name}.cnf", "-extensions", "v3_leaf", "-out", f"{name}.pem",
            ],
            cwd=root,
        )
        run(
            ["openssl", "x509", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.der"],
            cwd=root,
        )

    create_leaf("edge", "serverAuth", san_lines)
    create_leaf("wrong-eku", "clientAuth", san_lines)
    create_leaf("hostname", "serverAuth", f"DNS.1 = {authorities[0]}")

    (root / "other-root.cnf").write_text(
        root_config.replace("offline qualification root", "other qualification root"),
        encoding="ascii",
    )
    run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-sha256", "-days", "90",
            "-config", "other-root.cnf", "-keyout", "other-root.key", "-out", "other-root.pem",
        ],
        cwd=root,
    )
    create_leaf("wrong-path", "serverAuth", san_lines, "other-root")
    run(["openssl", "x509", "-in", "root.pem", "-outform", "DER", "-out", "root.der"], cwd=root)
    run(["openssl", "x509", "-in", "other-root.pem", "-outform", "DER", "-out", "other-root.der"], cwd=root)

    not_before = max(
        certificate_time(root / "root.pem", "startdate"),
        certificate_time(root / "edge.pem", "startdate"),
    ) + timedelta(seconds=2)
    not_after = min(
        certificate_time(root / "root.pem", "enddate"),
        certificate_time(root / "edge.pem", "enddate"),
    ) - timedelta(seconds=2)
    result: dict[str, bytes | datetime] = {
        "start": not_before,
        "end": not_after,
    }
    for name in ("root", "other-root", "edge", "wrong-eku", "hostname", "wrong-path"):
        result[name] = (root / f"{name}.der").read_bytes()
    return result


def copy_trigger_tree(target: Path) -> None:
    relatives = (
        "backlog/tasks/bgow-001.54 - Install-run-scoped-client-resolution-and-trust-for-every-synthetic-client-lane.md",
        "baseline/versions.lock",
        "packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json",
        LEDGER_PATH.as_posix(),
    )
    for relative in relatives:
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / relative).read_bytes())


def valid_run_context() -> bytes:
    digest = "1" * 64
    return canonical.canonicalize(
        {
            "baseline_versions_lock_sha256": sha256_file(ROOT / "baseline/versions.lock"),
            "bootstrap_compact_jws_sha256": digest,
            "bootstrap_signer_spki_sha256": digest,
            "execution_overlay": "SYNTHETIC_E2E_V1",
            "expires_at": "2026-10-01T00:00:00Z",
            "external_handoff_readiness_sha256": digest,
            "final_reviewer_trust_set_sha256": digest,
            "initial_trust_projection_jws_sha256": digest,
            "key_provider_lock_sha256": digest,
            "owner_task": "BGOW-001.50",
            "profile_id": "onboarding-synthetic-v1",
            "run_id": RUN_ID,
            "run_start": "2026-09-01T00:00:00Z",
            "schema_version": 1,
            "status": "ACCEPTED_RELEASE_RUN_CONTEXT",
            "teardown_controller_artifact_sha256": digest,
            "teardown_trigger_installation_sha256": digest,
            "transport_lock_sha256": digest,
            "transport_tls_root_der_sha256": digest,
        }
    )


def write_receipt(root: Path, row, private_key: int, key_id: str) -> None:
    payload = canonical.canonicalize(
        {
            "schema_version": 1,
            "profile_id": "onboarding-synthetic-v1",
            "run_id": RUN_ID,
            "oracle": row.oracle,
            "operation": EVIDENCE_IDENTITIES[row.trigger_selector],
            "outcome": "PASS",
        }
    )
    type_bytes = RECEIPT_PAYLOAD_TYPE.encode("utf-8")
    pae = (
        b"DSSEv1 " + str(len(type_bytes)).encode("ascii") + b" " + type_bytes
        + b" " + str(len(payload)).encode("ascii") + b" " + payload
    )
    envelope = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadType": RECEIPT_PAYLOAD_TYPE,
        "signatures": [
            {
                "keyid": key_id,
                "sig": base64.b64encode(sign_p1363(private_key, pae)).decode("ascii"),
            }
        ],
    }
    path = root / row.trigger_target
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical.canonicalize(envelope))


class ClientQualificationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = load_profile()
        cls.authorities = tuple(
            cls.profile["synthetic_transport"]["exact_https_dns_authorities"]
        )
        cls.certificate_scratch = make_scratch("client-certificates")
        cls.certs = generate_certificates(cls.certificate_scratch, cls.authorities)
        cls.trust_scratch = make_scratch("client-trust")
        cls.valid_inputs = cls.make_inputs()
        cls.validated = validate_transport_trust(
            cls.valid_inputs,
            scratch_root=cls.trust_scratch,
            profile=cls.profile,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        delete_scratch(cls.certificate_scratch)
        delete_scratch(cls.trust_scratch)

    @classmethod
    def make_inputs(cls, **changes) -> TrustInputs:
        root_der = changes.pop("root_der", cls.certs["root"])
        edge_der = changes.pop("edge_der", cls.certs["edge"])
        assert isinstance(root_der, bytes) and isinstance(edge_der, bytes)
        values = {
            "run_id": RUN_ID,
            "authenticated_run_id": RUN_ID,
            "authority_set": cls.authorities,
            "hostname": cls.authorities[0],
            "root_der": root_der,
            "edge_der": edge_der,
            "expected_root_sha256": hashlib.sha256(root_der).hexdigest(),
            "expected_edge_sha256": hashlib.sha256(edge_der).hexdigest(),
            "validation_start": rfc3339(cls.certs["start"]),
            "validation_end": rfc3339(cls.certs["end"]),
            "bootstrap_verified": True,
            "release_bindings_verified": True,
        }
        values.update(changes)
        return TrustInputs(**values)

    def assert_reason(self, reason: str, action) -> None:
        with self.assertRaisesRegex(PolicyError, rf"^{re.escape(reason)}:"):
            action()

    def test_unresolved_rows_have_own_typed_triggers(self) -> None:
        rows = parse_unresolved_ledger()
        self.assertEqual(len(rows), 12)
        self.assertEqual(
            {row.trigger_kind for row in rows},
            {TriggerKind.ARTIFACT, TriggerKind.EXECUTABLE_SET, TriggerKind.EXECUTION_EVIDENCE},
        )
        initial = load_unresolved(executable_lookup=lambda name: name == "python3")
        self.assertEqual({row.oracle for row in initial}, {row.oracle for row in rows})
        partial = load_unresolved(executable_lookup=lambda name: name == "adb")
        self.assertIn("ANDROID_EMULATOR_TOOLS", {row.oracle for row in partial})
        supplied = load_unresolved(
            executable_lookup=lambda name: name in {"adb", "emulator", "xcrun"}
        )
        self.assertNotIn("ANDROID_EMULATOR_TOOLS", {row.oracle for row in supplied})
        self.assertNotIn("IOS_SIMULATOR_TOOLS", {row.oracle for row in supplied})

        scratch = make_scratch("client-artifact-trigger")
        try:
            copy_trigger_tree(scratch)
            context = scratch / "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json"
            context.parent.mkdir(parents=True, exist_ok=True)
            context.write_bytes(b"{}")
            invalid = load_unresolved(root=scratch, executable_lookup=lambda _: False)
            self.assertIn("RUN_CONTEXT", {row.oracle for row in invalid})
            context.write_bytes(valid_run_context())
            resolved = load_unresolved(root=scratch, executable_lookup=lambda _: False)
            self.assertNotIn("RUN_CONTEXT", {row.oracle for row in resolved})
            self.assertTrue(
                all(
                    row in resolved
                    for row in resolved
                    if row.trigger_kind is TriggerKind.EXECUTION_EVIDENCE
                )
            )
            self.assertEqual(
                len([row for row in resolved if row.trigger_kind is TriggerKind.EXECUTION_EVIDENCE]),
                9,
            )
            ledger = scratch / LEDGER_PATH
            text = ledger.read_text(encoding="utf-8")
            ledger.write_text(
                text.replace("adb,emulator\tANDROID_EMULATOR_REQUIRED_EXECUTABLES", "adb\tANDROID_EMULATOR_REQUIRED_EXECUTABLES"),
                encoding="utf-8",
            )
            self.assert_reason(
                "CLIENT-UNRESOLVED-TRIGGER-BINDING",
                lambda: parse_unresolved_ledger(root=scratch),
            )
        finally:
            delete_scratch(scratch)

    def test_execution_receipts_require_independent_authority_and_signature(self) -> None:
        scratch = make_scratch("client-receipt")
        try:
            copy_trigger_tree(scratch)
            row = next(
                item
                for item in parse_unresolved_ledger(root=scratch)
                if item.oracle == "BACKEND_RESOLUTION_TRUST_RUN"
            )
            key_id = "TEST-ONLY-CLIENT-RUNNER-AUTHORITY"
            private_key = 7
            public = point_mul(private_key)
            assert public is not None
            write_receipt(scratch, row, private_key, key_id)
            self.assert_reason(
                "CLIENT-RECEIPT-NO-AUTHORITY",
                lambda: probe_row(row, root=scratch, authorities={}, expected_run_id=RUN_ID),
            )
            authority = {
                key_id: ReceiptAuthority("ECDSA_P256_SHA256_P1363", public[0], public[1])
            }
            body = probe_row(
                row, root=scratch, authorities=authority, expected_run_id=RUN_ID
            )
            self.assertEqual(body["oracle"], row.oracle)

            wrong_public = point_mul(11)
            assert wrong_public is not None
            wrong = {
                key_id: ReceiptAuthority(
                    "ECDSA_P256_SHA256_P1363", wrong_public[0], wrong_public[1]
                )
            }
            self.assert_reason(
                "CLIENT-RECEIPT-SIGNATURE",
                lambda: probe_row(
                    row, root=scratch, authorities=wrong, expected_run_id=RUN_ID
                ),
            )
            algorithm = {
                key_id: ReceiptAuthority("OTHER_ALGORITHM", public[0], public[1])
            }
            self.assert_reason(
                "CLIENT-RECEIPT-ALGORITHM",
                lambda: probe_row(
                    row, root=scratch, authorities=algorithm, expected_run_id=RUN_ID
                ),
            )
            self.assertEqual(RUNNER_RECEIPT_AUTHORITIES, {})
            source = (ROOT / "scripts/platform/client_qualification.py").read_text()
            self.assertNotIn(key_id, source)
        finally:
            delete_scratch(scratch)

    def test_every_lane_pass_claim_is_rejected_by_name(self) -> None:
        rows = load_unresolved(executable_lookup=lambda _: False)
        for lane in Lane:
            with self.subTest(lane=lane.value):
                self.assert_reason(
                    f"CLIENT-PASS-{lane.value}-UNRESOLVED",
                    lambda lane=lane: claim_lane_pass(rows, lane),
                )
                own = next(row for row in rows if lane in row.lanes)
                self.assert_reason(
                    f"CLIENT-PASS-{lane.value}-UNRESOLVED",
                    lambda lane=lane, own=own: claim_lane_pass([own], lane),
                )

    def test_executable_harness_rejects_lane_pass_claim_by_name(self) -> None:
        for lane in Lane:
            with self.subTest(lane=lane.value):
                self.assertEqual(main(["claim-pass", lane.value]), 1)

    def test_compose_declares_exact_single_resolver_for_every_lane(self) -> None:
        compose = validate_compose()
        plan = validate_client_resolver_declarations(compose)
        self.assertEqual(plan.eligible_zone_resolvers, (plan.resolver,))
        self.assertEqual(plan.outside_scope_inventory, ())
        self.assertEqual(
            compose["services"]["tls-edge"]["x-bgow-split-resolver"],
            {
                "zone": "bg-open-wallet.test",
                "eligible_zone_resolvers": [plan.resolver],
                "out_of_zone_resolution": "CONTAINER_DEFAULT_UNCHANGED",
            },
        )
        original = ("127.0.0.11",)
        for authority in self.authorities:
            with self.subTest(authority=authority):
                self.assertEqual(
                    resolution_route(
                        authority,
                        plan,
                        unchanged_out_of_zone_resolvers=original,
                    ),
                    (plan.resolver,),
                )
        self.assertEqual(
            resolution_route(
                "unknown.bg-open-wallet.test",
                plan,
                unchanged_out_of_zone_resolvers=original,
            ),
            (plan.resolver,),
        )
        self.assertEqual(
            resolution_route(
                "example.invalid",
                plan,
                unchanged_out_of_zone_resolvers=original,
            ),
            original,
        )

    def test_wrong_resolver_is_refused_for_its_own_reason(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["x-bgow-client-resolution"]["run_coredns_address"] = "192.0.2.99"
        self.assert_reason(
            "COMPOSE-CLIENT-WRONG-RESOLVER",
            lambda: validate_client_resolver_declarations(compose),
        )

    def test_resolution_through_another_resolver_is_refused_for_its_own_reason(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["x-bgow-client-resolution"]["eligible_zone_resolvers"].append(
            "192.0.2.99"
        )
        self.assert_reason(
            "COMPOSE-CLIENT-OTHER-RESOLVER",
            lambda: validate_client_resolver_declarations(compose),
        )

    def test_public_fallback_is_refused_for_its_own_reason(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["x-bgow-client-resolution"]["public_fallback"] = True
        self.assert_reason(
            "COMPOSE-CLIENT-PUBLIC-FALLBACK",
            lambda: validate_client_resolver_declarations(compose),
        )

    def test_lane_resolver_drift_is_refused_for_its_own_reason(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["x-bgow-client-lanes"]["android"]["zone_resolvers"] = ["192.0.2.99"]
        self.assert_reason(
            "COMPOSE-CLIENT-LANE-RESOLVER",
            lambda: validate_client_resolver_declarations(compose),
        )

    def test_compose_service_split_resolver_drift_is_refused_by_name(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["services"]["tls-edge"]["x-bgow-split-resolver"][
            "eligible_zone_resolvers"
        ].append("192.0.2.99")
        self.assert_reason(
            "COMPOSE-CLIENT-RESOLVER", lambda: validate_compose_document(compose)
        )

    def test_resolver_configuration_outside_scope_is_refused_by_name(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text()
        )
        compose["x-bgow-client-resolution"]["outside_scope_inventory"].append(
            "/etc/resolv.conf"
        )
        self.assert_reason(
            "COMPOSE-CLIENT-OUTSIDE-SCOPE",
            lambda: validate_client_resolver_declarations(compose),
        )

    def test_resolution_route_refuses_an_inexact_plan(self) -> None:
        plan = canon_resolver_plan()
        wrong = replace(
            plan, eligible_zone_resolvers=(plan.resolver, "192.0.2.99")
        )
        self.assert_reason(
            "CLIENT-RESOLUTION-PLAN",
            lambda: resolution_route(
                self.authorities[0],
                wrong,
                unchanged_out_of_zone_resolvers=("127.0.0.11",),
            ),
        )

    def test_strict_path_time_eku_signature_hostname_validation_accepts(self) -> None:
        self.assertIsInstance(self.validated, ValidatedTrust)
        self.assertEqual(self.validated.authority_set, self.authorities)
        self.assertEqual(self.validated.root_sha256, hashlib.sha256(self.certs["root"]).hexdigest())

    def test_corrupted_canon_authority_constant_breaks_the_positive_oracle(self) -> None:
        corrupted = deepcopy(self.profile)
        corrupted["synthetic_transport"]["exact_https_dns_authorities"][0] = (
            "corrupted.bg-open-wallet.test"
        )
        self.assert_reason(
            "CLIENT-TRUST-AUTHORITY-SET",
            lambda: validate_transport_trust(
                self.valid_inputs,
                scratch_root=self.trust_scratch,
                profile=corrupted,
            ),
        )

    def test_mismatched_root_digest_is_refused_for_its_own_reason(self) -> None:
        inputs = self.make_inputs(expected_root_sha256="0" * 64)
        self.assert_reason(
            "CLIENT-TRUST-ROOT-DIGEST",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_mismatched_edge_digest_is_refused_for_its_own_reason(self) -> None:
        inputs = self.make_inputs(expected_edge_sha256="0" * 64)
        self.assert_reason(
            "CLIENT-TRUST-EDGE-DIGEST",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_hostname_mismatch_is_refused_for_its_own_reason(self) -> None:
        edge = self.certs["hostname"]
        assert isinstance(edge, bytes)
        inputs = self.make_inputs(edge_der=edge, hostname=self.authorities[1])
        self.assert_reason(
            "CLIENT-TRUST-HOSTNAME",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_expired_interval_is_refused_for_its_own_reason(self) -> None:
        expired = self.certs["end"] + timedelta(days=1)
        inputs = self.make_inputs(validation_start=rfc3339(expired), validation_end=rfc3339(expired))
        self.assert_reason(
            "CLIENT-TRUST-EXPIRED",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_not_yet_valid_interval_is_refused_for_its_own_reason(self) -> None:
        not_yet = self.certs["start"] - timedelta(days=1)
        inputs = self.make_inputs(validation_start=rfc3339(not_yet), validation_end=rfc3339(not_yet))
        self.assert_reason(
            "CLIENT-TRUST-NOT-YET-VALID",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_wrong_eku_is_refused_for_its_own_reason(self) -> None:
        edge = self.certs["wrong-eku"]
        assert isinstance(edge, bytes)
        inputs = self.make_inputs(edge_der=edge)
        self.assert_reason(
            "CLIENT-TRUST-EKU",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_broken_signature_is_refused_for_its_own_reason(self) -> None:
        edge = bytearray(self.certs["edge"])
        edge[-1] ^= 1
        inputs = self.make_inputs(edge_der=bytes(edge))
        self.assert_reason(
            "CLIENT-TRUST-SIGNATURE",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_wrong_certificate_path_is_refused_for_its_own_reason(self) -> None:
        edge = self.certs["wrong-path"]
        assert isinstance(edge, bytes)
        inputs = self.make_inputs(edge_der=edge)
        self.assert_reason(
            "CLIENT-TRUST-PATH",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_run_authority_anchor_bootstrap_and_release_guards_are_distinct(self) -> None:
        cases = (
            (
                "CLIENT-TRUST-RUN",
                self.make_inputs(authenticated_run_id="other-run"),
            ),
            (
                "CLIENT-TRUST-AUTHORITY-SET",
                self.make_inputs(authority_set=self.authorities[:-1]),
            ),
            (
                "CLIENT-TRUST-EXTRA-ANCHOR",
                self.make_inputs(extra_anchors_der=(self.certs["other-root"],)),
            ),
            (
                "CLIENT-TRUST-BOOTSTRAP",
                self.make_inputs(bootstrap_verified=False),
            ),
            (
                "CLIENT-TRUST-RELEASE-BINDING",
                self.make_inputs(release_bindings_verified=False),
            ),
        )
        for reason, inputs in cases:
            with self.subTest(reason=reason):
                self.assert_reason(
                    reason,
                    lambda inputs=inputs: validate_transport_trust(
                        inputs, scratch_root=self.trust_scratch, profile=self.profile
                    ),
                )

    def test_user_bypass_is_refused_before_validation(self) -> None:
        inputs = self.make_inputs(user_bypass_requested=True)
        self.assert_reason(
            "CLIENT-TRUST-USER-BYPASS",
            lambda: validate_transport_trust(inputs, scratch_root=self.trust_scratch, profile=self.profile),
        )

    def test_validation_failure_precedes_every_http_callback(self) -> None:
        calls: list[str] = []
        inputs = self.make_inputs(expected_root_sha256="0" * 64)
        self.assert_reason(
            "CLIENT-TRUST-ROOT-DIGEST",
            lambda: validate_then_http(
                inputs,
                lambda _: calls.append("HTTP"),
                scratch_root=self.trust_scratch,
                profile=self.profile,
            ),
        )
        self.assertEqual(calls, [])

    def test_scoped_install_and_remove_lifecycle_leaves_no_residue(self) -> None:
        scratch = make_scratch("client-install")
        global_candidates = [Path("/etc/ssl/certs"), Path("/etc/resolv.conf")]
        before = {
            path: (path.stat().st_mtime_ns, path.stat().st_size)
            for path in global_candidates
            if path.exists()
        }
        try:
            installer = ScopedClientInstaller(scratch)
            paths = installer.install(self.validated, canon_resolver_plan())
            self.assertTrue(paths)
            self.assertTrue(all(path.is_file() for path in paths))
            self.assertTrue(
                all(stat.S_IMODE(path.stat().st_mode) & 0o222 == 0 for path in paths)
            )
            roots = [path for path in paths if path.name == "transport-root.der"]
            self.assertEqual(len(roots), 7)
            self.assertTrue(all(path.read_bytes() == self.certs["root"] for path in roots))
            installer.remove(RUN_ID)
            self.assertFalse((scratch / "bgow-client-state" / RUN_ID).exists())
            after = {
                path: (path.stat().st_mtime_ns, path.stat().st_size)
                for path in before
            }
            self.assertEqual(after, before)
        finally:
            delete_scratch(scratch)

    def test_installer_refuses_an_inexact_resolver_plan(self) -> None:
        scratch = make_scratch("client-install-plan")
        try:
            installer = ScopedClientInstaller(scratch)
            plan = canon_resolver_plan()
            wrong = replace(
                plan, eligible_zone_resolvers=(plan.resolver, "192.0.2.99")
            )
            self.assert_reason(
                "CLIENT-INSTALL-RESOLVER",
                lambda: installer.install(self.validated, wrong),
            )
        finally:
            delete_scratch(scratch)

    def test_global_install_roots_are_rejected(self) -> None:
        self.assert_reason(
            "CLIENT-INSTALL-GLOBAL", lambda: ScopedClientInstaller(Path("/etc"))
        )

    def test_obligation_map_names_executable_tests(self) -> None:
        path = ROOT / "scripts/platform/client-qualification-obligations.tsv"
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "obligation\ttest\texpected_reason")
        rows = [line.split("\t") for line in lines[1:] if line]
        self.assertTrue(all(len(row) == 3 and all(row) for row in rows))
        required = {
            "AC1-RESOLUTION", "AC2-LIFECYCLE", "AC3-DEVICE-LANES",
            "AC4-SYSTEM-ASSOCIATION", "AC5-STRICT-TRUST", "AC6-NAMED-LANES",
            "AUTHORITY-INDEPENDENCE", "NEGATIVE-MATRIX", "GATE-HONESTY",
        }
        self.assertTrue(required <= {row[0] for row in rows})
        available = {
            name
            for name in dir(self.__class__)
            if name.startswith("test_") and callable(getattr(self.__class__, name))
        }
        self.assertTrue(all(row[1] in available for row in rows))


if __name__ == "__main__":
    unittest.main()
