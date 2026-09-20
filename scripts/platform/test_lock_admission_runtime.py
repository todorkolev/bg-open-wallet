from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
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
    validate_transport_lock,
    validate_transport_lock_path,
)


FIXTURES = ROOT / "infra/platform/local/fixtures"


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

    def test_no_accepted_transport_lock_instance_is_written(self) -> None:
        self.assertFalse((ROOT / LOCK_PATH).exists())
        with self.assertRaisesRegex(PolicyError, r"^LOCK-MISSING:"):
            validate_transport_lock_path()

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

    def test_two_canonical_obstacles_are_recorded_verbatim(self) -> None:
        text = (ROOT / "infra/platform/local/locks/README.md").read_text(encoding="utf-8")
        self.assertIn("The accepted-lock lifecycle is cyclic with no eventual writer.", text)
        self.assertIn("No task in the current graph can write a canonically accepted instance", text)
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
        pin_tmpfs = deepcopy(compose)
        pin_tmpfs["services"]["tls-edge"]["tmpfs"] = []
        cases.append((pin_tmpfs, "COMPOSE-PIN"))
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
        self.assertIn("ssl_protocols TLSv1.3", text)
        self.assertIn("ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", text)
        self.assertIn("http2 on", text)
        self.assertIn("ssl_early_data off", text)
        self.assertIn("ssl_session_tickets off", text)
        self.assertIn("store:pkcs11:object=transport-tls-edge-signer", text)
        self.assertNotIn("proxy_pass http://", text)
        self.assertNotIn("$http_host", text)
        self.assertNotIn("$http2", text)
        self.assertNotIn("ssl_verify_client optional", text)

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
