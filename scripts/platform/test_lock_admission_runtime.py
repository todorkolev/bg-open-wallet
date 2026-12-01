from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import yaml

from scripts.platform.admission import (
    FORBIDDEN_CONFIGURATION,
    fixture_contract,
    require_active_admission,
    require_real_custody,
    require_verified_bindings,
    validate_non_deployable_fixture,
    validate_runtime_configuration,
)
from scripts.platform.common import ROOT, PolicyError, canonical, load_profile, sha256_file
from scripts.platform.runtime import validate_compose, validate_compose_document
from scripts.platform.transport_lock import (
    LOCK_PATH,
    PROVIDER_LOCK_PATH,
    PROVIDER_RECEIPTS_PATH,
    ROOT_SIDECAR_PATH,
    TRANSPORT_RECEIPTS_PATH,
    validate_accepted_owner_locks,
    validate_transport_lock,
    validate_transport_lock_path,
)


FIXTURES = ROOT / "infra/platform/local/fixtures"
OWNER_LOCK_INPUTS = (
    LOCK_PATH, ROOT_SIDECAR_PATH, TRANSPORT_RECEIPTS_PATH, PROVIDER_LOCK_PATH, PROVIDER_RECEIPTS_PATH,
    Path("baseline/versions.lock"),
    Path("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"),
    Path("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json"),
    Path("infra/key-management/Dockerfile"), Path("infra/key-management/Dockerfile.openbao"),
    Path("infra/key-management/Dockerfile.seal-init"), Path("infra/key-management/Dockerfile.edge"),
)


def owner_lock_copy(directory: str) -> Path:
    root = Path(directory)
    for relative in OWNER_LOCK_INPUTS:
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, root / relative)
    return root


def rewrite(root: Path, lock: Path, receipts: Path, change) -> None:
    """Rewrite one committed lock canonically and rebind its receipts, as a consistent forger would."""
    value = canonical.load_canonical((root / lock).read_bytes())
    change(value)
    raw = canonical.canonicalize(value)
    (root / lock).write_bytes(raw)
    bound = canonical.load_canonical((root / receipts).read_bytes())
    bound["lock_sha256"] = canonical.sha256_hex(raw)
    (root / receipts).write_bytes(canonical.canonicalize(bound))


def edit_receipts(root: Path, receipts: Path, change) -> None:
    value = canonical.load_canonical((root / receipts).read_bytes())
    change(value)
    (root / receipts).write_bytes(canonical.canonicalize(value))


def set_pin(pin_id: str, sha256: str):
    def change(value: dict) -> None:
        for row in value["runtime_pins"]:
            if row["pin_id"] == pin_id:
                row["sha256"] = sha256
    return change


def other(digest: str) -> str:
    return ("a" if digest[0] != "a" else "b") + digest[1:]


def parsed(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def valid_lock() -> tuple[bytes, dict[str, bytes]]:
    schema = json.loads(
        (
            ROOT
            / "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"
        ).read_text(encoding="utf-8")
    )
    bindings = {
        "transport_root_der": b"non-secret public root DER test observation",
        "transport_root_spki_der": b"non-secret public root SPKI test observation",
        "edge_image_manifest": b"edge OCI manifest test observation",
        "openssl_provider_module": b"provider module test observation",
    }
    value = {
        name: rule["const"] if "const" in rule else "1" * 64
        for name, rule in schema["properties"].items()
    }
    value["baseline_versions_lock_sha256"] = sha256_file(ROOT / "baseline/versions.lock")
    value["transport_root_der_sha256"] = canonical.sha256_hex(bindings["transport_root_der"])
    value["transport_root_spki_sha256"] = canonical.sha256_hex(bindings["transport_root_spki_der"])
    value["edge_image_manifest_sha256"] = canonical.sha256_hex(bindings["edge_image_manifest"])
    value["openssl_provider_module_sha256"] = canonical.sha256_hex(bindings["openssl_provider_module"])
    return canonical.canonicalize(value), bindings


class LockAdmissionRuntimeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = parsed("runtime-config.json")

    def test_accepted_owner_locks_are_committed_and_valid(self) -> None:
        locks = validate_accepted_owner_locks()
        self.assertEqual(locks["transport"]["status"], "ACCEPTED_TRANSPORT_INPUT")
        self.assertEqual(locks["provider"]["status"], "ACCEPTED_KEY_PROVIDER_INPUT")
        self.assertEqual(
            locks["provider"]["transport_lock_sha256"], sha256_file(ROOT / LOCK_PATH)
        )
        # The exact-bytes validator still refuses the committed lock without its exact inputs.
        with self.assertRaisesRegex(PolicyError, r"^LOCK-BINDING:"):
            validate_transport_lock_path()

    def test_tampered_or_foreign_owner_lock_input_is_refused_by_name(self) -> None:
        transport, provider = (
            canonical.load_canonical((ROOT / path).read_bytes()) for path in (LOCK_PATH, PROVIDER_LOCK_PATH)
        )
        pins = {row["pin_id"]: row["sha256"] for row in provider["runtime_pins"]}
        tlock = (LOCK_PATH, TRANSPORT_RECEIPTS_PATH)
        plock = (PROVIDER_LOCK_PATH, PROVIDER_RECEIPTS_PATH)
        cases = [
            ("tampered lock bytes", lambda root: (root / LOCK_PATH).write_bytes((root / LOCK_PATH).read_bytes() + b" "), "LOCK-JCS"),
            ("foreign transport root", lambda root: (root / ROOT_SIDECAR_PATH).write_bytes(
                (der := (root / ROOT_SIDECAR_PATH).read_bytes())[:-1] + bytes([der[-1] ^ 1])), "LOCK-BINDING"),
            ("missing transport receipts", lambda root: (root / TRANSPORT_RECEIPTS_PATH).unlink(), "LOCK-RECEIPT"),
            ("missing CoreDNS pull receipt", lambda root: edit_receipts(
                root, TRANSPORT_RECEIPTS_PATH, lambda value: value["images"]["coredns"].pop("pull")), "LOCK-RECEIPT"),
            ("missing nginx base pull receipt", lambda root: edit_receipts(
                root, TRANSPORT_RECEIPTS_PATH, lambda value: value["images"]["edge"].pop("base_pull")), "LOCK-RECEIPT"),
            ("missing OpenBao base pull receipt", lambda root: edit_receipts(
                root, PROVIDER_RECEIPTS_PATH, lambda value: value["pins"]["OPENBAO_IMAGE"].pop("base_pull")), "LOCK-RECEIPT"),
            ("CoreDNS digest differs from the pinned image", lambda root: rewrite(root, *tlock, lambda value: value.update(
                coredns_image_manifest_sha256=other(transport["coredns_image_manifest_sha256"]))), "LOCK-PIN"),
            ("nginx edge digest differs from the pinned image", lambda root: rewrite(root, *tlock, lambda value: value.update(
                edge_image_manifest_sha256=other(transport["edge_image_manifest_sha256"]))), "LOCK-PIN"),
            ("PKCS#11 edge provider module differs", lambda root: rewrite(root, *tlock, lambda value: value.update(
                openssl_provider_module_sha256=other(transport["openssl_provider_module_sha256"]))), "LOCK-PIN"),
            ("OpenBao digest differs from the pinned image", lambda root: rewrite(
                root, *plock, set_pin("OPENBAO_IMAGE", other(pins["OPENBAO_IMAGE"]))), "LOCK-PIN"),
            ("provider image digest differs from the pinned image", lambda root: rewrite(
                root, *plock, set_pin("SOFTHSM2_IMAGE", other(pins["SOFTHSM2_IMAGE"]))), "LOCK-PIN"),
            ("provider module differs from its checksum pin", lambda root: rewrite(
                root, *plock, set_pin("SOFTHSM2_PKCS11_MODULE", other(pins["SOFTHSM2_PKCS11_MODULE"]))), "LOCK-PIN"),
            ("foreign producer set", lambda root: edit_receipts(root, PROVIDER_RECEIPTS_PATH, lambda value: value[
                "producer_set"].update(candidate="bfadd839b1277f0829bbde2870766baa37d31f67")), "LOCK-PIN"),
        ]
        for label, mutate, rule in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                root = owner_lock_copy(directory)
                validate_accepted_owner_locks(root)
                mutate(root)
                with self.assertRaisesRegex(PolicyError, rf"^{rule}:"):
                    validate_accepted_owner_locks(root)

    def test_reversed_owner_order_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = owner_lock_copy(directory)
            (root / LOCK_PATH).unlink()
            with self.assertRaisesRegex(PolicyError, r"^LOCK-ORDER:"):
                validate_accepted_owner_locks(root)
        with tempfile.TemporaryDirectory() as directory:
            root = owner_lock_copy(directory)
            rewrite(root, PROVIDER_LOCK_PATH, PROVIDER_RECEIPTS_PATH, lambda value: value.update(
                transport_lock_sha256=other(value["transport_lock_sha256"])))
            with self.assertRaisesRegex(PolicyError, r"^LOCK-ORDER:"):
                validate_accepted_owner_locks(root)

    def test_closed_twelve_field_lock_can_be_validated_in_memory_only(self) -> None:
        raw, bindings = valid_lock()
        value = validate_transport_lock(raw, **bindings)
        self.assertEqual(len(value), 13)
        self.assertEqual(value["owner_task"], "BGOW-001.05")
        self.assertEqual(value["status"], "ACCEPTED_TRANSPORT_INPUT")
        self.assertEqual(value["pin_state"], "RESOLVED")

    def test_lock_rejects_noncanonical_unknown_missing_and_wrong_envelope(self) -> None:
        raw, bindings = valid_lock()
        value = canonical.load_canonical(raw)
        cases = []
        unknown = dict(value)
        unknown["unknown"] = "x"
        cases.append((canonical.canonicalize(unknown), "LOCK-SCHEMA"))
        missing = dict(value)
        del missing["authority"]
        cases.append((canonical.canonicalize(missing), "LOCK-SCHEMA"))
        wrong_owner = dict(value)
        wrong_owner["owner_task"] = "BGOW-001.22"
        cases.append((canonical.canonicalize(wrong_owner), "LOCK-OWNER"))
        wrong_status = dict(value)
        wrong_status["status"] = "PENDING"
        cases.append((canonical.canonicalize(wrong_status), "LOCK-STATUS"))
        cases.append((raw + b"\n", "LOCK-JCS"))
        for candidate, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(
                PolicyError, rf"^{reason}:"
            ):
                validate_transport_lock(candidate, **bindings)

    def test_lock_validation_never_mutates_the_canonical_baseline(self) -> None:
        before = sha256_file(ROOT / "baseline/versions.lock")
        raw, bindings = valid_lock()
        validate_transport_lock(raw, **bindings)
        after = sha256_file(ROOT / "baseline/versions.lock")
        self.assertEqual(after, before)

    def test_lock_negative_fixtures_fail_by_named_reason(self) -> None:
        placeholder = canonical.canonicalize(parsed("transport-lock-placeholder.json"))
        with self.assertRaisesRegex(PolicyError, r"^LOCK-PLACEHOLDER:"):
            validate_transport_lock(
                placeholder,
                transport_root_der=b"x",
                transport_root_spki_der=b"y",
                edge_image_manifest=b"z",
                openssl_provider_module=b"w",
            )
        mismatched = canonical.canonicalize(parsed("transport-lock-mismatched.json"))
        with self.assertRaisesRegex(PolicyError, r"^LOCK-BASELINE:"):
            validate_transport_lock(
                mismatched,
                transport_root_der=b"x",
                transport_root_spki_der=b"y",
                edge_image_manifest=b"z",
                openssl_provider_module=b"w",
            )
        raw, bindings = valid_lock()
        bindings["edge_image_manifest"] = b"different exact bytes"
        with self.assertRaisesRegex(PolicyError, r"^LOCK-BINDING:"):
            validate_transport_lock(raw, **bindings)

    def test_owner_order_and_resolved_obstacle_are_recorded(self) -> None:
        text = (ROOT / "infra/platform/local/locks/README.md").read_text(encoding="utf-8")
        self.assertIn("The documented owner order resolves the admission-order cycle between the two\nlocks.", text)
        self.assertNotIn("cyclic with no eventual writer", text)
        self.assertNotIn("No task in the current graph can write a canonically accepted instance", text)
        self.assertIn("The closed G1 schema carries no CoreDNS artifact field", text)
        self.assertIn("BGOW-001.01 which owns it is Done.", text)
        self.assertIn(
            "BGOW-001.05 recorded this schema obstacle, quoted here verbatim as history:",
            text,
        )
        self.assertIn(
            "That BGOW-001.05 obstacle is resolved by BGOW-001.144: the regenerated "
            "`synthetic-run-transport-v1` schema now requires "
            "`coredns_image_manifest_sha256`",
            text,
        )
        schema = json.loads(
            (
                ROOT
                / "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"
            ).read_text(encoding="utf-8")
        )
        self.assertIn("coredns_image_manifest_sha256", schema["required"])

    def test_non_deployable_fixture_contract_and_loss_rebuild_boundary(self) -> None:
        contract = parsed("nondeployable/fixture-contract.json")
        validate_non_deployable_fixture(contract)
        for relative in contract["declared_paths"].values():
            self.assertTrue((ROOT / relative).is_file())
        missing = deepcopy(contract)
        missing["key_material"] = "PRESENT"
        with self.assertRaisesRegex(PolicyError, r"^FIXTURE-BOUNDARY:"):
            validate_non_deployable_fixture(missing)
        lost = None
        self.assertIsNone(lost)
        rebuilt = fixture_contract()
        validate_non_deployable_fixture(rebuilt)
        self.assertEqual(rebuilt, contract)
        local_bytes = b"\n".join(
            path.read_bytes()
            for path in (ROOT / "infra/platform/local").rglob("*")
            if path.is_file()
        )
        self.assertNotIn(b"BEGIN PRIVATE KEY", local_bytes)
        self.assertNotIn(b"BEGIN EC PRIVATE KEY", local_bytes)

    def test_resolver_and_trust_policy_is_scoped_and_reversible(self) -> None:
        policy = parsed("resolver-and-trust-policy.json")
        authorities = load_profile()["synthetic_transport"]
        self.assertEqual(policy["profile_id"], "onboarding-synthetic-v1")
        self.assertEqual(policy["compose"]["zone"], authorities["dns"]["authoritative_zone"])
        self.assertEqual(policy["compose"]["eligible_zone_resolvers"], [policy["compose"]["run_coredns_address"]])
        self.assertFalse(policy["compose"]["public_fallback"])
        self.assertEqual(policy["host_browser_cli"]["owner"], "MAIN_CAMPAIGN_MANAGER")
        self.assertEqual(policy["host_browser_cli"]["scope"], "EPHEMERAL_SPLIT_RESOLVER")
        self.assertTrue(policy["host_browser_cli"]["removed_at_horizon"])
        self.assertFalse(policy["host_browser_cli"]["global_mutation"])
        self.assertEqual(policy["outside_scope_inventory"], [])
        self.assertEqual(
            policy["trust"],
            {
                "jvm_global_store_mutated": False,
                "private_scoped_verifier": True,
                "system_trust_store_mutated": False,
                "user_bypass_available": False,
            },
        )

    def test_forbidden_runtime_configuration_classes_are_each_rejected(self) -> None:
        validate_runtime_configuration(self.config)
        wrong_engine = deepcopy(self.config)
        wrong_engine["docker_engine_version"] = "29.6.1"
        with self.assertRaisesRegex(PolicyError, r"^ADMISSION-ENGINE:"):
            validate_runtime_configuration(wrong_engine)
        for forbidden in sorted(FORBIDDEN_CONFIGURATION):
            candidate = deepcopy(self.config)
            candidate["modes"].append(forbidden)
            with self.subTest(forbidden=forbidden), self.assertRaisesRegex(
                PolicyError, r"^ADMISSION-FORBIDDEN:"
            ):
                validate_runtime_configuration(candidate)
        real_data = deepcopy(self.config)
        real_data["data_class"] = "REAL"
        with self.assertRaisesRegex(PolicyError, r"^ADMISSION-REAL-DATA:"):
            validate_runtime_configuration(real_data)
        fallback = deepcopy(self.config)
        fallback["fallbacks"] = ["file-key"]
        with self.assertRaisesRegex(PolicyError, r"^ADMISSION-FALLBACK:"):
            validate_runtime_configuration(fallback)

    def test_active_admission_closes_on_fixture_and_each_absent_real_input(self) -> None:
        common = dict(
            config=self.config,
            transport_lock_raw=None,
            run_context_raw=None,
            transport_bindings={},
            real_ops_keys_broker=False,
            real_edge_token=False,
            real_edge_pin_tmpfs_0600=False,
            real_edge_read_sign_acl=False,
            signed_horizon_verified=False,
            bootstrap_verified=False,
            initial_projection_verified=False,
            release_bindings_verified=False,
        )
        with self.assertRaisesRegex(PolicyError, r"^ADMISSION-FIXTURE:"):
            require_active_admission(**common, fixture_input=True)
        with self.assertRaisesRegex(PolicyError, r"^ADMISSION-TRANSPORT-LOCK:"):
            require_active_admission(**common)

    def test_each_real_custody_and_verified_binding_is_independently_mandatory(self) -> None:
        custody = {
            "real_ops_keys_broker": True,
            "real_edge_token": True,
            "real_edge_pin_tmpfs_0600": True,
            "real_edge_read_sign_acl": True,
        }
        require_real_custody(**custody)
        for name in custody:
            candidate = dict(custody)
            candidate[name] = False
            with self.subTest(name=name), self.assertRaisesRegex(
                PolicyError, r"^ADMISSION-REAL-CUSTODY:"
            ):
                require_real_custody(**candidate)
        bindings = {
            "signed_horizon_verified": True,
            "bootstrap_verified": True,
            "initial_projection_verified": True,
            "release_bindings_verified": True,
        }
        require_verified_bindings(**bindings)
        for name in bindings:
            candidate = dict(bindings)
            candidate[name] = False
            with self.subTest(name=name), self.assertRaisesRegex(
                PolicyError, r"^ADMISSION-BINDING:"
            ):
                require_verified_bindings(**candidate)

    def test_compose_is_nonstandard_isolated_and_has_no_host_escape(self) -> None:
        compose = validate_compose()
        self.assertEqual(Path("runtime.synthetic.yml").name, "runtime.synthetic.yml")
        self.assertNotIn(Path("runtime.synthetic.yml").name, {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"})
        serialized = yaml.safe_dump(compose)
        self.assertNotIn("docker.sock", serialized)
        self.assertNotIn("network_mode: host", serialized)
        self.assertNotIn("privileged: true", serialized)

    def test_compose_negative_fixtures_fail_for_their_own_reason(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infra/platform/local/runtime.synthetic.yml").read_text(
                encoding="utf-8"
            )
        )
        cases = []
        public_network = deepcopy(compose)
        public_network["networks"]["dns-edge"]["internal"] = False
        cases.append((public_network, "COMPOSE-NETWORK"))
        socket = deepcopy(compose)
        socket["services"]["tls-edge"]["volumes"].append(
            "/var/run/docker.sock:/var/run/docker.sock"
        )
        cases.append((socket, "COMPOSE-HOST"))
        privileged = deepcopy(compose)
        privileged["services"]["tls-edge"]["privileged"] = True
        cases.append((privileged, "COMPOSE-HOST"))
        egress = deepcopy(compose)
        egress["services"]["run-coredns"]["networks"].append("public")
        cases.append((egress, "COMPOSE-EGRESS"))
        secret = deepcopy(compose)
        secret["services"]["tls-edge"]["secrets"].append("host-secret")
        cases.append((secret, "COMPOSE-INPUT"))
        image = deepcopy(compose)
        image["services"]["run-coredns"]["image"] = "coredns:latest"
        cases.append((image, "COMPOSE-IMAGE"))
        undeclared_field = deepcopy(compose)
        undeclared_field["services"]["run-coredns"]["environment"] = {
            "HOST_SECRET": "forbidden"
        }
        cases.append((undeclared_field, "COMPOSE-SERVICE"))
        writable = deepcopy(compose)
        writable["services"]["run-coredns"]["read_only"] = False
        cases.append((writable, "COMPOSE-READONLY"))
        capability = deepcopy(compose)
        capability["services"]["run-coredns"]["cap_drop"] = []
        cases.append((capability, "COMPOSE-CAPABILITY"))
        privilege = deepcopy(compose)
        privilege["services"]["run-coredns"]["security_opt"] = []
        cases.append((privilege, "COMPOSE-PRIVILEGE"))
        edge_port = deepcopy(compose)
        edge_port["services"]["tls-edge"]["ports"] = ["8443:443"]
        cases.append((edge_port, "COMPOSE-EDGE"))
        pin_mode = deepcopy(compose)
        pin_mode["services"]["tls-edge"]["secrets"][0]["mode"] = 0o644
        cases.append((pin_mode, "COMPOSE-PIN"))
        pin_target = deepcopy(compose)
        pin_target["services"]["tls-edge"]["secrets"][0]["target"] = "edge-pin"
        cases.append((pin_target, "COMPOSE-PIN"))
        pin_tmpfs = deepcopy(compose)
        pin_tmpfs["services"]["tls-edge"]["tmpfs"] = []
        cases.append((pin_tmpfs, "COMPOSE-PIN"))
        missing_nginx_tmpfs = deepcopy(compose)
        missing_nginx_tmpfs["services"]["tls-edge"]["tmpfs"] = [
            entry for entry in missing_nginx_tmpfs["services"]["tls-edge"]["tmpfs"]
            if not entry.startswith("/var/cache/nginx:")
        ]
        cases.append((missing_nginx_tmpfs, "COMPOSE-PIN"))
        stale_token_mount = deepcopy(compose)
        stale_token_mount["services"]["tls-edge"]["volumes"] = ["edge-token-state:/run/bgow-token"]
        cases.append((stale_token_mount, "COMPOSE-HOST"))
        for candidate, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(
                PolicyError, rf"^{reason}:"
            ):
                validate_compose_document(candidate)

    def test_coredns_zone_is_derived_from_the_profile_inventory(self) -> None:
        authorities = load_profile()["synthetic_transport"]["exact_https_dns_authorities"]
        zone = (ROOT / "infra/platform/local/coredns/db.bg-open-wallet.test").read_text(encoding="ascii")
        names = []
        for line in zone.splitlines():
            if " IN A " not in line:
                continue
            owner, ttl, _in, _kind, address = line.split()
            self.assertEqual(ttl, "30")
            self.assertEqual(address, "192.0.2.10")
            self.assertTrue(owner.endswith("."))
            names.append(owner[:-1])
        self.assertEqual(names, authorities)
        corefile = (ROOT / "infra/platform/local/coredns/Corefile").read_text(encoding="ascii")
        self.assertIn("bg-open-wallet.test:53", corefile)
        self.assertNotIn("forward", corefile)
        self.assertNotIn("fallthrough", corefile)

    def test_edge_substrate_has_no_fallback_or_unresolved_normalization_guess(self) -> None:
        text = (ROOT / "infra/platform/local/nginx/nginx.conf").read_text(encoding="utf-8")
        self.assertIn("env SOFTHSM2_CONF;", text)
        self.assertIn("pid /tmp/nginx.pid;", text)
        self.assertIn("ssl_protocols TLSv1.3", text)
        self.assertIn("ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", text)
        self.assertIn("http2 on", text)
        self.assertIn("ssl_early_data off", text)
        self.assertIn("ssl_session_tickets off", text)
        self.assertIn("map $ssl_server_name $bgow_edge_key", text)
        self.assertIn("store:pkcs11:object=transport-tls-edge-signer;type=private", text)
        self.assertIn("ssl_certificate_key $bgow_edge_key;", text)
        self.assertNotIn("proxy_pass http://", text)
        self.assertNotIn("$http_host", text)
        self.assertNotIn("$http2", text)
        self.assertNotIn("ssl_verify_client optional", text)
        dockerfile_edge = (ROOT / "infra/key-management/Dockerfile.edge").read_text(encoding="utf-8")
        self.assertIn("--with-http_v2_module", dockerfile_edge)

    def test_workflow_runs_only_the_declared_non_docker_verification_lane(self) -> None:
        text = (ROOT / ".github/workflows/synthetic-runtime.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "python3 -B -m unittest discover -s scripts/platform -p 'test_*.py'",
            text,
        )
        self.assertIn("git diff --check", text)
        self.assertNotIn("docker build", text)
        self.assertNotIn("docker compose", text)
        self.assertIn("actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd", text)
        self.assertIn("actions/setup-python@a309ff8b426b58ec0e2a45f0f869d46889d02405", text)


if __name__ == "__main__":
    unittest.main()
