#!/usr/bin/env python3

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import component_registry as registry


FIXED_ROWS_GOLDEN = (
    ("adapters/authentic-sources/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/identity-matching/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/identity-proofing/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/incident-notifications/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/notifications/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/payment-sca/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/provider-notifications/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/qtsp/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/rp-access-ca/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/rp-registration-ca/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("adapters/support-reporting/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("apps/android-wallet/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("apps/ios-wallet/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("apps/selfcare-portal/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("apps/verifier/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/evidence/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/iam/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/key-management/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/key-management/locks/synthetic-key-provider-v1.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("infra/observability/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/platform/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("infra/platform/local/locks/synthetic-release-run-context-v1.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("infra/platform/local/locks/synthetic-run-transport-v1.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("integration/mobile/android-qualification/locks/android-qualification-v1.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("packages/contracts/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json", "COMPONENT_MANIFEST_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/toolchains.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/trivy-trust-lock.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/policy-model/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("packages/rp-sdk/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("packages/testkit/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("scripts/build/toolchains.lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("scripts/release/supply-chain/trivy-trust-lock.json", "OWNER_IMPLEMENTATION_LOCK"),
    ("services/attestation-provider/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/catalogue/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/incident-orchestration/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/pid-provider/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/provider-registry/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/rp-registry/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/status-service/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/transparency-service/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/trust-publication/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/validation-service/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/verifier/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/wallet-provider/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/wallet-unit-services/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("services/witness-service/COMPONENT.yaml", "COMPONENT_MANIFEST"),
)


class ComponentRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        schema_source = Path(__file__).resolve().parents[2] / registry.SCHEMA_PATH
        schema_target = self.root / registry.SCHEMA_PATH
        schema_target.parent.mkdir(parents=True)
        shutil.copyfile(schema_source, schema_target)
        self.tracked = {registry.SCHEMA_PATH: "100644", "package-lock.json": "100644"}
        (self.root / "package-lock.json").write_bytes(b"{}")
        for component in registry.COMPONENTS:
            target = self.root / component.path
            target.parent.mkdir(parents=True, exist_ok=True)
            value = self.manifest(component)
            target.write_bytes(registry.canonical_bytes(value))
            self.tracked[component.path] = "100644"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def manifest(component: registry.Component) -> dict[str, object]:
        return {
            "schema_version": 1,
            "component_id": component.component_id,
            "profile_id": registry.PROFILE_ID,
            "execution_overlays": [registry.OVERLAY] if component.active else [],
            "implementation_locks": [{"path": "package-lock.json", "lock_kind": "NATIVE_LOCK"}] if component.active else [],
        }

    def rewrite(self, component: registry.Component, value: dict[str, object], *, canonical: bool = True) -> None:
        path = self.root / component.path
        data = registry.canonical_bytes(value) if canonical else json.dumps(value, indent=2).encode() + b"\n"
        path.write_bytes(data)

    def test_positive_registry_and_five_kind_fixed_row_contract(self) -> None:
        result = registry.validate_repository(self.root, self.tracked)
        self.assertEqual(result["component_manifests"], 38)
        self.assertEqual(result["active_components"], 29)
        self.assertEqual(result["inactive_components"], 9)
        self.assertEqual(len(registry.fixed_index_rows()), 53)
        kinds = {kind for _, kind in registry.fixed_index_rows()}
        kinds.add(registry.index_kind("package-lock.json"))
        self.assertEqual(kinds, {"OWNER_IMPLEMENTATION_LOCK", "OWNER_LOCK_SCHEMA", "COMPONENT_MANIFEST_SCHEMA", "COMPONENT_MANIFEST", "NATIVE_LOCK"})
        self.assertEqual(registry.index_kind("scripts/build/toolchains.lock.json"), "OWNER_IMPLEMENTATION_LOCK")
        self.assertEqual(tuple(registry.fixed_index_rows()), FIXED_ROWS_GOLDEN)

    def test_common_schema_digest_drift_rejects(self) -> None:
        schema_path = self.root / registry.SCHEMA_PATH
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        schema["properties"]["execution_overlays"]["maxItems"] = 2
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(registry.RegistryError, "schema digest drift"):
            registry.validate_repository(self.root, self.tracked)

    def test_fixed_row_wrong_path_mutation_rejects_golden(self) -> None:
        rows = list(registry.fixed_index_rows())
        index = rows.index(("apps/verifier/COMPONENT.yaml", "COMPONENT_MANIFEST"))
        rows[index] = ("apps/verifier-renamed/COMPONENT.yaml", "COMPONENT_MANIFEST")
        self.assertNotEqual(tuple(sorted(rows)), FIXED_ROWS_GOLDEN)

    def test_missing_manifest_rejects(self) -> None:
        self.tracked.pop(registry.COMPONENTS[0].path)
        with self.assertRaisesRegex(registry.RegistryError, "manifest set mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_unknown_or_wrong_path_manifest_rejects(self) -> None:
        unknown = "apps/unknown/COMPONENT.yaml"
        target = self.root / unknown
        target.parent.mkdir(parents=True)
        target.write_bytes(b"{}")
        self.tracked[unknown] = "100644"
        with self.assertRaisesRegex(registry.RegistryError, "manifest set mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_duplicate_member_rejects(self) -> None:
        component = registry.COMPONENTS[0]
        path = self.root / component.path
        path.write_bytes(path.read_bytes().replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1'))
        with self.assertRaisesRegex(registry.RegistryError, "duplicate JSON member"):
            registry.validate_repository(self.root, self.tracked)

    def test_wrong_component_id_rejects(self) -> None:
        component = registry.COMPONENTS[0]
        value = self.manifest(component)
        value["component_id"] = "APP-WRONG"
        self.rewrite(component, value)
        with self.assertRaisesRegex(registry.RegistryError, "component/profile binding mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_wrong_activation_rejects(self) -> None:
        component = next(component for component in registry.COMPONENTS if component.active)
        value = self.manifest(component)
        value["execution_overlays"] = []
        self.rewrite(component, value)
        with self.assertRaisesRegex(registry.RegistryError, "activation/overlay mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_symlink_manifest_rejects(self) -> None:
        component = registry.COMPONENTS[0]
        path = self.root / component.path
        path.unlink()
        path.symlink_to(self.root / registry.COMPONENTS[1].path)
        with self.assertRaisesRegex(registry.RegistryError, "symlink or non-regular"):
            registry.validate_repository(self.root, self.tracked)

    def test_untracked_manifest_rejects(self) -> None:
        target = self.root / "services/untracked/COMPONENT.yaml"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"{}")
        with self.assertRaisesRegex(registry.RegistryError, "untracked component manifest"):
            registry.validate_repository(self.root, self.tracked)

    def test_non_jcs_manifest_rejects(self) -> None:
        component = registry.COMPONENTS[0]
        self.rewrite(component, self.manifest(component), canonical=False)
        with self.assertRaisesRegex(registry.RegistryError, "not exact RFC-8785 JCS"):
            registry.validate_repository(self.root, self.tracked)

    def test_owner_lock_cannot_be_registered_as_native(self) -> None:
        component = registry.COMPONENTS[0]
        value = self.manifest(component)
        value["implementation_locks"] = [{"path": "scripts/build/toolchains.lock.json", "lock_kind": "NATIVE_LOCK"}]
        self.rewrite(component, value)
        with self.assertRaisesRegex(registry.RegistryError, "shared-kind native lock"):
            registry.validate_repository(self.root, self.tracked)

    def test_unregistered_tracked_native_lock_rejects(self) -> None:
        path = "scripts/build/extra.lock.json"
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"{}")
        self.tracked[path] = "100644"
        with self.assertRaisesRegex(registry.RegistryError, "registration drift"):
            registry.validate_repository(self.root, self.tracked)

    def test_untracked_native_lock_rejects(self) -> None:
        target = self.root / "scripts/build/untracked.lock"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"lock")
        with self.assertRaisesRegex(registry.RegistryError, "untracked recognized native lock"):
            registry.validate_repository(self.root, self.tracked)

    def test_manifest_duplicate_lock_rejects_via_common_schema(self) -> None:
        component = registry.COMPONENTS[0]
        value = self.manifest(component)
        value["implementation_locks"] = [
            {"path": "package-lock.json", "lock_kind": "NATIVE_LOCK"},
            {"path": "package-lock.json", "lock_kind": "NATIVE_LOCK"},
        ]
        self.rewrite(component, value)
        with self.assertRaisesRegex(registry.RegistryError, "schema uniqueItems"):
            registry.validate_repository(self.root, self.tracked)

    def test_manifest_lock_order_rejects(self) -> None:
        extra = "scripts/build/requirements.lock"
        target = self.root / extra
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"pinned")
        self.tracked[extra] = "100644"
        component = registry.COMPONENTS[0]
        value = self.manifest(component)
        value["implementation_locks"] = [
            {"path": extra, "lock_kind": "NATIVE_LOCK"},
            {"path": "package-lock.json", "lock_kind": "NATIVE_LOCK"},
        ]
        self.rewrite(component, value)
        with self.assertRaisesRegex(registry.RegistryError, "not sorted unique"):
            registry.validate_repository(self.root, self.tracked)


if __name__ == "__main__":
    unittest.main()
