#!/usr/bin/env python3

from __future__ import annotations

import dataclasses
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

if __package__:
    from . import component_registry as registry
else:
    import component_registry as registry


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FULL_PROFILE = REPOSITORY_ROOT / "baseline/test-profiles/synthetic-full-v1.yaml"


# The exact SYNTHETIC_FULL_V1 selected index rows: six applicable owner
# locks, their six schemas, the one common component-manifest schema and
# the 39 effective component manifests.
FULL_FIXED_ROWS_GOLDEN = (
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
    ("apps/operator-portal/COMPONENT.yaml", "COMPONENT_MANIFEST"),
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
    ("packages/contracts/COMPONENT.yaml", "COMPONENT_MANIFEST"),
    ("packages/contracts/generated/implementation-locks/android-qualification-full-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json", "COMPONENT_MANIFEST_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json", "OWNER_LOCK_SCHEMA"),
    ("packages/contracts/generated/implementation-locks/synthetic-release-run-context-full-v1.schema.json", "OWNER_LOCK_SCHEMA"),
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

# The parent SYNTHETIC_E2E_V1 rows are unchanged: seven owner locks, seven
# schemas, one component schema and 38 manifests.
E2E_FIXED_ROWS_GOLDEN = (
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

FIXED_ROWS_GOLDEN = FULL_FIXED_ROWS_GOLDEN


# The exact repository-owned per-component native-lock attribution. It is
# restated here so that an unintended edit to the declaration in
# component_registry.py fails a test instead of silently redefining which
# dependency provenance belongs to which component.
DECLARED_ATTRIBUTION_GOLDEN = (
    ("ADP-IDPROOF", ('gradle/verification-metadata.xml',)),
    ("ADP-INCIDENT-NOTIF", ('gradle/verification-metadata.xml',)),
    ("ADP-MATCH", ('gradle/verification-metadata.xml',)),
    ("ADP-NOTIF", ()),
    ("ADP-PROVIDER-NOTIF", ('gradle/verification-metadata.xml',)),
    ("ADP-QTSP", ()),
    ("ADP-REG", ('gradle/verification-metadata.xml',)),
    ("ADP-RP-ACCESS-CA", ('gradle/verification-metadata.xml',)),
    ("ADP-RP-REGCERT-CA", ()),
    ("ADP-SCA", ('gradle/verification-metadata.xml',)),
    ("ADP-SUPPORT", ('gradle/verification-metadata.xml',)),
    ("APP-AND", ('gradle/verification-metadata.xml',)),
    ("APP-IOS", ('gradle/verification-metadata.xml', 'package-lock.json')),
    ("APP-OPERATOR", ('gradle/verification-metadata.xml', 'package-lock.json')),
    ("APP-SELFCARE", ('gradle/verification-metadata.xml',)),
    ("APP-VERIFIER", ('gradle/verification-metadata.xml', 'package-lock.json')),
    ("OPS-EVIDENCE", ('gradle/verification-metadata.xml',)),
    ("OPS-IAM", ('go.work.sum', 'gradle/verification-metadata.xml', 'infra/iam/spire-keymanager/go.sum')),
    ("OPS-KEYS", ('gradle/verification-metadata.xml',)),
    ("OPS-OBS", ('gradle/verification-metadata.xml',)),
    ("OPS-PLATFORM", ('scripts/build/requirements.lock',)),
    ("PKG-CONTRACTS", ('gradle/verification-metadata.xml',)),
    ("PKG-POLICY", ('gradle/verification-metadata.xml',)),
    ("PKG-RP-SDK", ('package-lock.json',)),
    ("PKG-TESTKIT", ('package-lock.json', 'scripts/build/requirements.lock')),
    ("SVC-ATTEST", ('gradle/verification-metadata.xml',)),
    ("SVC-CATALOG", ('gradle/verification-metadata.xml',)),
    ("SVC-INCIDENT", ('gradle/verification-metadata.xml',)),
    ("SVC-PID", ('gradle/verification-metadata.xml',)),
    ("SVC-PREG", ('gradle/verification-metadata.xml',)),
    ("SVC-RPREG", ('gradle/verification-metadata.xml',)),
    ("SVC-STATUS", ('gradle/verification-metadata.xml',)),
    ("SVC-TLOG", ('gradle/verification-metadata.xml',)),
    ("SVC-TRUST", ('gradle/verification-metadata.xml',)),
    ("SVC-VAL", ('gradle/verification-metadata.xml',)),
    ("SVC-VERIFIER", ('gradle/verification-metadata.xml',)),
    ("SVC-WIT", ('gradle/verification-metadata.xml',)),
    ("SVC-WP", ('gradle/verification-metadata.xml',)),
    ("SVC-WUS", ()),
)

E2E_DECLARED_ATTRIBUTION_GOLDEN = (
    ("ADP-IDPROOF", ('gradle/verification-metadata.xml',)),
    ("ADP-INCIDENT-NOTIF", ('gradle/verification-metadata.xml',)),
    ("ADP-MATCH", ()),
    ("ADP-NOTIF", ()),
    ("ADP-PROVIDER-NOTIF", ()),
    ("ADP-QTSP", ()),
    ("ADP-REG", ('gradle/verification-metadata.xml',)),
    ("ADP-RP-ACCESS-CA", ('gradle/verification-metadata.xml',)),
    ("ADP-RP-REGCERT-CA", ()),
    ("ADP-SCA", ()),
    ("ADP-SUPPORT", ('gradle/verification-metadata.xml',)),
    ("APP-AND", ('gradle/verification-metadata.xml',)),
    ("APP-IOS", ('gradle/verification-metadata.xml',)),
    ("APP-SELFCARE", ('gradle/verification-metadata.xml',)),
    ("APP-VERIFIER", ('package-lock.json',)),
    ("OPS-EVIDENCE", ('gradle/verification-metadata.xml',)),
    ("OPS-IAM", ('gradle/verification-metadata.xml',)),
    ("OPS-KEYS", ('gradle/verification-metadata.xml',)),
    ("OPS-OBS", ('gradle/verification-metadata.xml',)),
    ("OPS-PLATFORM", ('scripts/build/requirements.lock',)),
    ("PKG-CONTRACTS", ('gradle/verification-metadata.xml',)),
    ("PKG-POLICY", ('gradle/verification-metadata.xml',)),
    ("PKG-RP-SDK", ('package-lock.json',)),
    ("PKG-TESTKIT", ('scripts/build/requirements.lock',)),
    ("SVC-ATTEST", ('gradle/verification-metadata.xml',)),
    ("SVC-CATALOG", ()),
    ("SVC-INCIDENT", ('gradle/verification-metadata.xml',)),
    ("SVC-PID", ('gradle/verification-metadata.xml',)),
    ("SVC-PREG", ()),
    ("SVC-RPREG", ('gradle/verification-metadata.xml',)),
    ("SVC-STATUS", ('gradle/verification-metadata.xml',)),
    ("SVC-TLOG", ('gradle/verification-metadata.xml',)),
    ("SVC-TRUST", ('gradle/verification-metadata.xml',)),
    ("SVC-VAL", ('gradle/verification-metadata.xml',)),
    ("SVC-VERIFIER", ('gradle/verification-metadata.xml',)),
    ("SVC-WIT", ('gradle/verification-metadata.xml',)),
    ("SVC-WP", ('gradle/verification-metadata.xml',)),
    ("SVC-WUS", ()),
)

E2E_TRACKED_NATIVE_LOCKS = (
    "gradle/verification-metadata.xml",
    "package-lock.json",
    "scripts/build/requirements.lock",
)
# The FULL selection adds the two Go checksum files that come with the SPIRE
# KeyManager module registration.
TRACKED_NATIVE_LOCKS = tuple(sorted(
    E2E_TRACKED_NATIVE_LOCKS + ("go.work.sum", "infra/iam/spire-keymanager/go.sum")
))


def selection_native_locks(selection: registry.Selection) -> tuple[str, ...]:
    return (
        TRACKED_NATIVE_LOCKS
        if selection.profile_id == registry.FULL_PROFILE_ID
        else E2E_TRACKED_NATIVE_LOCKS
    )


def materialize(root: Path, selection: registry.Selection) -> dict[str, str]:
    """Build a repository-shaped scratch tree for one explicit selection.

    The consuming build paths are copied from the real repository, so the
    native-lock consumption oracle is exercised against the same bytes the
    sealed build reads rather than against a stand-in.
    """

    schema_target = root / registry.SCHEMA_PATH
    schema_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPOSITORY_ROOT / registry.SCHEMA_PATH, schema_target)
    tracked = {registry.SCHEMA_PATH: "100644"}
    for lock in selection_native_locks(selection):
        target = root / lock
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"{}")
        tracked[lock] = "100644"
    for component in selection.components:
        target = root / component.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            registry.canonical_bytes(registry.expected_manifest(component, selection))
        )
        tracked[component.path] = "100644"
    consumers = {registry.SETTINGS_PATH}
    consumers.update(
        row.consumer_path
        for row in registry.LOCK_CONSUMPTION_BY_PROFILE[selection.profile_id]
    )
    if selection.profile_id == registry.FULL_PROFILE_ID:
        consumers.update((registry.ANDROID_VERIFIER_LOCK, registry.ANDROID_VERIFIER_SETTINGS, registry.ANDROID_APK_BUILD))
    for relative in sorted(consumers):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPOSITORY_ROOT / relative, target)
    return tracked


class ComponentRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked = materialize(self.root, registry.SELECTED)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def manifest(component: registry.Component) -> dict[str, object]:
        # The fixture renders manifests from the declaration on purpose: the
        # declaration is the authority, so a faithful manifest has no freedom.
        return registry.expected_manifest(component)

    def component(self, component_id: str) -> registry.Component:
        return next(item for item in registry.COMPONENTS if item.component_id == component_id)

    def assign(self, component_id: str, lock_paths: tuple[str, ...]) -> None:
        """Write a structurally valid manifest with a chosen lock attribution."""

        component = self.component(component_id)
        value = self.manifest(component)
        value["implementation_locks"] = [
            {"path": path, "lock_kind": "NATIVE_LOCK"} for path in sorted(lock_paths)
        ]
        self.rewrite(component, value)

    def registered_union(self) -> set[str]:
        """Collect the global native-lock union exactly as the old check did."""

        union: set[str] = set()
        for component in registry.COMPONENTS:
            value = json.loads((self.root / component.path).read_text(encoding="utf-8"))
            union.update(row["path"] for row in value["implementation_locks"])
        return union

    def rewrite(self, component: registry.Component, value: dict[str, object], *, canonical: bool = True) -> None:
        path = self.root / component.path
        data = registry.canonical_bytes(value) if canonical else json.dumps(value, indent=2).encode() + b"\n"
        path.write_bytes(data)

    def test_positive_registry_and_five_kind_fixed_row_contract(self) -> None:
        result = registry.validate_repository(self.root, self.tracked)
        self.assertEqual(result["profile_id"], "synthetic-full-v1")
        self.assertEqual(result["execution_overlay"], "SYNTHETIC_FULL_V1")
        self.assertEqual(result["component_manifests"], 39)
        self.assertEqual(result["active_components"], 35)
        self.assertEqual(result["inactive_components"], 4)
        self.assertEqual(result["fixed_index_rows"], 52)
        self.assertEqual(len(registry.fixed_index_rows()), 52)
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

    def test_declared_attribution_matches_the_exact_golden_mapping(self) -> None:
        for selection, golden in (
            (registry.FULL_SELECTION, DECLARED_ATTRIBUTION_GOLDEN),
            (registry.E2E_SELECTION, E2E_DECLARED_ATTRIBUTION_GOLDEN),
        ):
            with self.subTest(profile=selection.profile_id):
                actual = tuple(
                    (component.component_id, tuple(component.native_locks))
                    for component in selection.components
                )
                self.assertEqual(actual, golden)
                self.assertEqual(
                    registry.validate_declaration(selection),
                    set(selection_native_locks(selection)),
                )

    def test_misattributed_valid_native_lock_swap_rejects(self) -> None:
        """The reported attack: swap two components' individually valid locks.

        PKG-CONTRACTS is a Gradle component and APP-SELFCARE is an npm one.
        Exchanging their locks keeps every row individually valid, keeps the
        exact 39/35/4 counts, and keeps the global native-lock union identical,
        so only per-component attribution can reject it.
        """

        self.assign("PKG-CONTRACTS", ("package-lock.json",))
        self.assign("APP-SELFCARE", ("gradle/verification-metadata.xml",))
        self.assertEqual(self.registered_union(), set(TRACKED_NATIVE_LOCKS))
        with self.assertRaisesRegex(registry.RegistryError, "native-lock attribution mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_single_component_native_lock_substitution_rejects(self) -> None:
        self.assign("SVC-PID", ("package-lock.json",))
        with self.assertRaisesRegex(registry.RegistryError, "native-lock attribution mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_globally_consistent_lock_permutation_rejects(self) -> None:
        """A mapping derived from all 39 manifests collectively would accept this.

        Rotating the attribution across every active component preserves the
        multiset of registered locks, so any authority computed from the set of
        manifests reproduces the permutation and calls it correct.
        """

        active = [component for component in registry.COMPONENTS if component.active]
        locks = [tuple(component.native_locks) for component in active]
        rotated = locks[1:] + locks[:1]
        for component, lock_paths in zip(active, rotated, strict=True):
            self.assign(component.component_id, lock_paths)
        self.assertEqual(self.registered_union(), set(TRACKED_NATIVE_LOCKS))
        self.assertNotEqual(rotated, locks)
        with self.assertRaisesRegex(registry.RegistryError, "native-lock attribution mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_manifest_carrying_extra_valid_lock_rejects(self) -> None:
        self.assign("PKG-RP-SDK", ("package-lock.json", "gradle/verification-metadata.xml"))
        with self.assertRaisesRegex(registry.RegistryError, "native-lock attribution mismatch"):
            registry.validate_repository(self.root, self.tracked)

    def test_every_component_accepts_only_its_declared_native_lock_set(self) -> None:
        """Exhaustive attribution proof over all 39 components and 5 locks."""

        discovered = set(TRACKED_NATIVE_LOCKS)
        for component in registry.COMPONENTS:
            declared = registry.expected_manifest(component)
            self.assertEqual(
                registry.validate_manifest(declared, component, discovered),
                set(component.native_locks),
            )
            for lock in TRACKED_NATIVE_LOCKS:
                if (lock,) == tuple(component.native_locks):
                    continue
                candidate = dict(declared)
                candidate["implementation_locks"] = [{"path": lock, "lock_kind": "NATIVE_LOCK"}]
                expected = (
                    "inactive component locks must be empty"
                    if not component.active
                    else "native-lock attribution mismatch"
                )
                with self.assertRaisesRegex(registry.RegistryError, expected):
                    registry.validate_manifest(candidate, component, discovered)

    @staticmethod
    def mutated_selection(component_id: str, locks: tuple[str, ...]) -> registry.Selection:
        """Return the selected registry with one component's attribution changed."""

        components = tuple(
            registry.Component(item.component_id, item.path, item.active, locks)
            if item.component_id == component_id
            else item
            for item in registry.SELECTED.components
        )
        return dataclasses.replace(registry.SELECTED, components=components)

    def test_declaration_rejects_active_component_without_declared_lock(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "active component declares no native lock"):
            registry.validate_declaration(self.mutated_selection("SVC-PID", ()))

    def test_declaration_rejects_inactive_component_with_declared_lock(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "inactive component must declare no native lock"):
            registry.validate_declaration(
                self.mutated_selection("ADP-QTSP", ("package-lock.json",))
            )

    def test_declaration_rejects_shared_kind_declared_lock(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "declared native lock has a shared kind"):
            registry.validate_declaration(
                self.mutated_selection("SVC-PID", ("scripts/build/toolchains.lock.json",))
            )

    def test_declaration_rejects_unsorted_or_duplicate_declared_locks(self) -> None:
        for locks in (
            ("scripts/build/requirements.lock", "package-lock.json"),
            ("package-lock.json", "package-lock.json"),
        ):
            with self.subTest(locks=locks):
                with self.assertRaisesRegex(
                    registry.RegistryError, "declared native locks are not sorted unique"
                ):
                    registry.validate_declaration(self.mutated_selection("SVC-PID", locks))

    def test_declaration_is_enforced_by_full_repository_validation(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "active component declares no native lock"):
            registry.validate_repository(
                self.root, self.tracked, self.mutated_selection("SVC-PID", ())
            )


class SelectedProfileManifestSchemaTests(unittest.TestCase):
    """The common manifest schema serves BOTH selectable profiles.

    These exercise the schema itself rather than the repository, because the
    property under test is which documents the contract admits -- and the
    repository only ever contains documents for the profile this build
    selected. A schema that admitted a mixed profile/overlay pair would pass
    every repository check and still be wrong.
    """

    @classmethod
    def setUpClass(cls) -> None:
        root = Path(__file__).resolve().parents[2]
        cls.schema = registry.validate_common_schema(root / registry.SCHEMA_PATH)

    def manifest(self, profile_id: str, overlay: str, *, active: bool) -> dict:
        return {
            "schema_version": 1,
            "component_id": "PKG-TESTKIT",
            "profile_id": profile_id,
            "execution_overlays": [overlay] if active else [],
            "implementation_locks": (
                [{"path": "scripts/build/requirements.lock", "lock_kind": "NATIVE_LOCK"}]
                if active
                else []
            ),
        }

    def test_selected_e2e_manifest_is_accepted(self) -> None:
        registry.validate_schema_instance(
            self.schema, self.manifest(registry.PROFILE_ID, registry.OVERLAY, active=True)
        )

    def test_full_active_and_inactive_manifests_are_accepted(self) -> None:
        for active in (True, False):
            registry.validate_schema_instance(
                self.schema,
                self.manifest(
                    registry.FULL_PROFILE_ID, registry.FULL_OVERLAY, active=active
                ),
            )

    def test_mismatched_overlay_is_refused(self) -> None:
        for profile_id, overlay in (
            (registry.FULL_PROFILE_ID, registry.OVERLAY),
            (registry.PROFILE_ID, registry.FULL_OVERLAY),
        ):
            value = self.manifest(profile_id, overlay, active=True)
            with self.assertRaisesRegex(registry.RegistryError, "oneOf"):
                registry.validate_schema_instance(self.schema, value)

    def test_wrong_profile_is_refused(self) -> None:
        value = self.manifest("some-other-profile", registry.OVERLAY, active=True)
        with self.assertRaises(registry.RegistryError):
            registry.validate_schema_instance(self.schema, value)

    def test_unknown_missing_and_wrong_typed_members_are_refused(self) -> None:
        base = self.manifest(registry.FULL_PROFILE_ID, registry.FULL_OVERLAY, active=True)
        unknown = {**base, "unexpected": True}
        with self.assertRaisesRegex(registry.RegistryError, "additionalProperties"):
            registry.validate_schema_instance(self.schema, unknown)
        missing = {key: value for key, value in base.items() if key != "profile_id"}
        with self.assertRaisesRegex(registry.RegistryError, "required fields"):
            registry.validate_schema_instance(self.schema, missing)
        wrong_typed = {**base, "component_id": 1}
        with self.assertRaises(registry.RegistryError):
            registry.validate_schema_instance(self.schema, wrong_typed)

    def test_duplicate_member_is_refused_before_schema_validation(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "duplicate JSON member"):
            registry.strict_object([("profile_id", "a"), ("profile_id", "b")])

    def test_schema_without_the_selected_pairing_branch_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            target = Path(name) / "component-manifest-v1.schema.json"
            broken = json.loads(json.dumps(self.schema))
            broken["oneOf"] = [
                branch
                for branch in broken["oneOf"]
                if branch["properties"]["profile_id"]["const"]
                != registry.SELECTED_PROFILE_ID
            ] * 2
            target.write_text(json.dumps(broken, indent=2) + "\n", encoding="utf-8")
            with patch.object(
                registry,
                "SCHEMA_SHA256",
                registry.hashlib.sha256(target.read_bytes()).hexdigest(),
            ):
                with self.assertRaisesRegex(
                    registry.RegistryError, "selected-profile branch drift"
                ):
                    registry.validate_common_schema(target)

    def test_schema_pairing_a_profile_with_the_other_overlay_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            target = Path(name) / "component-manifest-v1.schema.json"
            broken = json.loads(json.dumps(self.schema))
            for branch in broken["oneOf"]:
                if (
                    branch["properties"]["profile_id"]["const"]
                    == registry.SELECTED_PROFILE_ID
                ):
                    other_overlay = (
                        registry.OVERLAY
                        if registry.SELECTED_OVERLAY == registry.FULL_OVERLAY
                        else registry.FULL_OVERLAY
                    )
                    branch["properties"]["execution_overlays"]["items"] = {
                        "const": other_overlay,
                        "type": "string",
                    }
            target.write_text(json.dumps(broken, indent=2) + "\n", encoding="utf-8")
            with patch.object(
                registry,
                "SCHEMA_SHA256",
                registry.hashlib.sha256(target.read_bytes()).hexdigest(),
            ):
                with self.assertRaisesRegex(
                    registry.RegistryError, "selected-overlay pairing drift"
                ):
                    registry.validate_common_schema(target)

    def test_a_global_profile_relaxation_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            target = Path(name) / "component-manifest-v1.schema.json"
            broken = json.loads(json.dumps(self.schema))
            broken["properties"]["profile_id"] = {"type": "string"}
            target.write_text(json.dumps(broken, indent=2) + "\n", encoding="utf-8")
            with patch.object(
                registry,
                "SCHEMA_SHA256",
                registry.hashlib.sha256(target.read_bytes()).hexdigest(),
            ):
                with self.assertRaisesRegex(
                    registry.RegistryError, "profile rule drift"
                ):
                    registry.validate_common_schema(target)


class CanonicalFullDeltaTests(unittest.TestCase):
    """The effective FULL registry is derived from the canonical delta.

    Every cardinality and membership fact below is READ from
    ``baseline/test-profiles/synthetic-full-v1.yaml`` and compared with what the
    registry computes, so a hand-typed count cannot drift away from canon.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = yaml.safe_load(FULL_PROFILE.read_text(encoding="utf-8"))
        cls.delta = cls.profile["component_registry_delta"]

    def test_parent_cardinality_matches_the_e2e_selection(self) -> None:
        parent = self.delta["parent_cardinality"]
        self.assertEqual(parent["total"], registry.E2E_SELECTION.total)
        self.assertEqual(parent["active"], registry.E2E_SELECTION.active)
        self.assertEqual(parent["inactive"], registry.E2E_SELECTION.inactive)

    def test_effective_cardinality_and_activation_are_derived_from_the_delta(self) -> None:
        effective = self.delta["effective_cardinality"]
        self.assertEqual(effective["total"], registry.FULL_SELECTION.total)
        self.assertEqual(effective["active"], registry.FULL_SELECTION.active)
        self.assertEqual(effective["inactive"], registry.FULL_SELECTION.inactive)
        activation = self.delta["effective_activation"]
        self.assertEqual(
            activation["ACTIVE"],
            sorted(row.component_id for row in registry.FULL_SELECTION.components if row.active),
        )
        self.assertEqual(
            activation["INACTIVE"],
            sorted(row.component_id for row in registry.FULL_SELECTION.components if not row.active),
        )

    def test_overrides_and_additions_are_exactly_the_canonical_rows(self) -> None:
        overrides = {row["component_id"]: row for row in self.delta["activation_overrides"]}
        self.assertEqual(sorted(overrides), sorted(dict(registry.FULL_ACTIVATION_OVERRIDES)))
        for component_id, path in registry.FULL_ACTIVATION_OVERRIDES:
            self.assertEqual(overrides[component_id]["path"], path)
            self.assertEqual(overrides[component_id]["activation"], "ACTIVE")
        added = {row["component_id"]: row for row in self.delta["added_components"]}
        self.assertEqual(sorted(added), sorted(dict(registry.FULL_ADDED_COMPONENTS)))
        for component_id, path in registry.FULL_ADDED_COMPONENTS:
            self.assertEqual(added[component_id]["path"], path)
            self.assertEqual(added[component_id]["activation"], "ACTIVE")
        # Every other component id, path and activation is inherited unchanged.
        parent = {row.component_id: row for row in registry.E2E_SELECTION.components}
        changed = set(overrides) | set(added)
        for row in registry.FULL_SELECTION.components:
            if row.component_id in changed:
                continue
            with self.subTest(component=row.component_id):
                inherited = parent[row.component_id]
                self.assertEqual((row.path, row.active), (inherited.path, inherited.active))
                # The FULL registration adds native locks to components the
                # parent already activates; it never drops or rewrites one.
                added = registry.FULL_ADDITIONAL_NATIVE_LOCKS.get(row.component_id, ())
                self.assertEqual(
                    row.native_locks,
                    tuple(sorted(set(inherited.native_locks) | set(added))),
                )
                self.assertTrue(set(inherited.native_locks).issubset(row.native_locks))

    def test_manifest_rules_bind_the_selected_profile_overlay_and_schema(self) -> None:
        rules = self.delta["manifest_rules"]
        self.assertEqual(rules["component_manifest_profile_id"], registry.FULL_PROFILE_ID)
        self.assertEqual(rules["component_manifest_active_execution_overlays"], [registry.FULL_OVERLAY])
        self.assertEqual(rules["component_manifest_inactive_execution_overlays"], [])
        self.assertEqual(rules["component_manifest_inactive_implementation_locks"], [])
        self.assertEqual(rules["component_manifest_schema_path"], registry.SCHEMA_PATH)
        self.assertEqual(rules["component_manifest_active_native_lock_rows_minimum"], 1)
        self.assertEqual(
            rules["component_manifest_exact_fields"],
            ["schema_version", "component_id", "profile_id", "execution_overlays", "implementation_locks"],
        )

    def test_inactive_boundary_reasons_cover_exactly_the_inactive_roots(self) -> None:
        self.assertEqual(
            sorted(self.delta["inactive_boundary_reasons"]),
            sorted(registry.FULL_INACTIVE_COMPONENT_IDS),
        )

    def test_fixed_row_formula_is_a_consequence_of_each_selection(self) -> None:
        # Parent: seven owner locks, seven schemas, one component schema, 38
        # manifests. FULL: six applicable owner locks, six schemas, one
        # component schema, 39 manifests.
        self.assertEqual(registry.E2E_SELECTION.fixed_row_count, 53)
        self.assertEqual(registry.FULL_SELECTION.fixed_row_count, 52)
        self.assertEqual(tuple(registry.fixed_index_rows(registry.E2E_SELECTION)), E2E_FIXED_ROWS_GOLDEN)
        self.assertEqual(tuple(registry.fixed_index_rows(registry.FULL_SELECTION)), FULL_FIXED_ROWS_GOLDEN)

    def test_the_inherited_seven_owner_shape_applies_only_if_all_seven_are_accepted(self) -> None:
        """The canonical 54-row clause is conditional, and its condition is false here."""

        clause = self.delta["when_inherited_seven_owner_lock_index_applies"]
        self.assertEqual(
            clause["required_fixed_index_row_count_before_native_lock_deduplication"], 54
        )
        hypothetical = dataclasses.replace(
            registry.FULL_SELECTION,
            owner_locks=registry.E2E_OWNER_LOCKS,
            not_applicable_owner_locks=(),
        )
        self.assertEqual(hypothetical.fixed_row_count, 54)
        # Apple development signing is not accepted under FULL, so the seven-
        # owner condition does not hold and the applicable set is six.
        self.assertEqual(len(registry.FULL_SELECTION.owner_locks), 6)
        self.assertNotIn(
            registry.APPLE_SIGNING_LOCK, registry.FULL_SELECTION.owner_paths
        )

    def test_full_owner_rows_reuse_inherited_owner_paths(self) -> None:
        inherited = {path for path, _ in registry.E2E_OWNER_LOCKS}
        for path, _schema in registry.FULL_OWNER_LOCKS:
            with self.subTest(path=path):
                self.assertIn(path, inherited)

    def test_only_the_two_dec_030_schemas_differ_from_the_parent_pairing(self) -> None:
        parent = dict(registry.E2E_OWNER_LOCKS)
        differing = {
            path: schema
            for path, schema in registry.FULL_OWNER_LOCKS
            if parent[path] != schema
        }
        self.assertEqual(
            differing,
            {
                registry.RUN_CONTEXT_LOCK: registry.RUN_CONTEXT_FULL_SCHEMA,
                registry.ANDROID_QUALIFICATION_LOCK: registry.ANDROID_QUALIFICATION_FULL_SCHEMA,
            },
        )


class NotApplicableOwnerLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked = materialize(self.root, registry.SELECTED)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_apple_signing_is_named_not_applicable_with_its_missing_input(self) -> None:
        rows = registry.validate_not_applicable_owner_locks(self.root)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["path"], registry.APPLE_SIGNING_LOCK)
        self.assertEqual(row["applicability"], "NOT_APPLICABLE")
        self.assertIn("APPLE_DEVELOPMENT_SIGNING_IDENTITY", row["missing_input"])
        self.assertIn("DEC_030", row["reason"])

    def test_its_absence_rejects_no_full_index(self) -> None:
        self.assertFalse((self.root / registry.APPLE_SIGNING_LOCK).exists())
        result = registry.validate_repository(self.root, self.tracked)
        self.assertEqual(result["component_manifests"], 39)
        self.assertNotIn(
            registry.APPLE_SIGNING_LOCK,
            {path for path, _ in registry.fixed_index_rows()},
        )

    def test_a_fabricated_not_applicable_owner_lock_is_refused(self) -> None:
        target = self.root / registry.APPLE_SIGNING_LOCK
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b'{"status":"ACCEPTED_QUALIFICATION_INPUT"}')
        with self.assertRaisesRegex(
            registry.RegistryError, "NOT_APPLICABLE_OWNER_LOCK_FABRICATED"
        ):
            registry.validate_repository(self.root, self.tracked)

    def test_the_parent_selection_still_requires_apple_signing(self) -> None:
        self.assertIn(registry.APPLE_SIGNING_LOCK, registry.E2E_SELECTION.owner_paths)
        self.assertEqual(registry.E2E_SELECTION.not_applicable_owner_locks, ())


class E2eSelectedSetStillValidatesTests(unittest.TestCase):
    """AC7: the parent rules stay valid for an E2E-selected manifest set."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked = materialize(self.root, registry.E2E_SELECTION)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_an_e2e_selected_set_validates_with_its_own_facts(self) -> None:
        result = registry.validate_repository(self.root, self.tracked, registry.E2E_SELECTION)
        self.assertEqual(result["profile_id"], "onboarding-synthetic-v1")
        self.assertEqual(result["execution_overlay"], "SYNTHETIC_E2E_V1")
        self.assertEqual(result["component_manifests"], 38)
        self.assertEqual(result["active_components"], 29)
        self.assertEqual(result["inactive_components"], 9)
        self.assertEqual(result["fixed_index_rows"], 53)
        self.assertEqual(result["not_applicable_owner_locks"], [])

    def test_an_e2e_selected_set_is_refused_by_the_full_selection(self) -> None:
        with self.assertRaises(registry.RegistryError):
            registry.validate_repository(self.root, self.tracked, registry.FULL_SELECTION)

    def test_removing_one_manifest_still_fails_the_e2e_selection(self) -> None:
        tracked = dict(self.tracked)
        tracked.pop(registry.E2E_SELECTION.components[0].path)
        with self.assertRaisesRegex(registry.RegistryError, "manifest set mismatch"):
            registry.validate_repository(self.root, tracked, registry.E2E_SELECTION)


class LockConsumptionTests(unittest.TestCase):
    """AC2: a declared lock must name a build path that actually reads it."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked = materialize(self.root, registry.SELECTED)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_every_active_component_names_a_real_consuming_build_path(self) -> None:
        rows = registry.validate_lock_consumption(self.root, self.tracked)
        active = [row for row in registry.SELECTED.components if row.active]
        # One consuming build path per declared native lock, not per component:
        # a component that consumes two locks must name a build path for both.
        self.assertEqual(len(rows), sum(len(component.native_locks) for component in active))
        by_component: dict[str, list[str]] = {}
        for row in rows:
            by_component.setdefault(row["component_id"], []).append(row["lock_path"])
        self.assertEqual(sorted(by_component), sorted(row.component_id for row in active))
        for component in active:
            with self.subTest(component=component.component_id):
                self.assertEqual(
                    sorted(by_component[component.component_id]),
                    sorted(component.native_locks),
                )

    def test_standalone_android_verifier_depends_on_its_strict_gradle_lock(self) -> None:
        lock = self.root / registry.ANDROID_VERIFIER_LOCK
        self.assertNotIn(registry.ANDROID_VERIFIER_LOCK, self.tracked)
        script = self.root / registry.ANDROID_APK_BUILD
        script.write_text(script.read_text(encoding="utf-8").replace(
            "--dependency-verification strict", "--dependency-verification lenient"
        ), encoding="utf-8")
        with self.assertRaisesRegex(registry.RegistryError, "NATIVE_LOCK_NOT_CONSUMED: APP-VERIFIER APK build"):
            registry.validate_lock_consumption(self.root, self.tracked)
        shutil.copyfile(REPOSITORY_ROOT / registry.ANDROID_APK_BUILD, script)
        lock.unlink()
        with self.assertRaisesRegex(registry.RegistryError, "NATIVE_LOCK_NOT_CONSUMED: APP-VERIFIER requires tracked"):
            registry.validate_lock_consumption(self.root, self.tracked)

    def test_the_six_delta_roots_resolve_locked_dependencies_through_the_build(self) -> None:
        rows = {
            row.component_id: row
            for row in registry.LOCK_CONSUMPTION
            if row.component_id in registry.FULL_DELTA_COMPONENT_IDS
            and row.lock_path == registry.GRADLE_LOCK
        }
        self.assertEqual(len(rows), 6)
        registered = registry.registered_gradle_project_directories(self.root)
        for component_id, row in sorted(rows.items()):
            with self.subTest(component=component_id):
                self.assertEqual(row.consumer_kind, registry.GRADLE_RESOLVED_DEPENDENCY)
                self.assertEqual(row.lock_path, registry.GRADLE_LOCK)
                component_root = row.consumer_path.rsplit("/", 1)[0]
                self.assertIn(component_root, registered)
                text = (self.root / row.consumer_path).read_text(encoding="utf-8")
                self.assertIsNotNone(registry._EXTERNAL_COORDINATE.search(text))

    def test_a_claimed_but_unconsumed_lock_is_refused_with_its_typed_reason(self) -> None:
        selection = dataclasses.replace(
            registry.SELECTED,
            components=tuple(
                registry.Component(item.component_id, item.path, item.active, (registry.NPM_LOCK,))
                if item.component_id == "SVC-CATALOG"
                else item
                for item in registry.SELECTED.components
            ),
        )
        with self.assertRaisesRegex(
            registry.RegistryError, "NATIVE_LOCK_CLAIMED_BUT_NOT_CONSUMED"
        ):
            registry.validate_lock_consumption(self.root, self.tracked, selection)

    def test_an_unregistered_build_root_descriptor_is_refused(self) -> None:
        settings = self.root / registry.SETTINGS_PATH
        settings.write_text(
            settings.read_text(encoding="utf-8").replace(
                'project(":svc-preg").projectDir = file("services/provider-registry")',
                'project(":svc-preg").projectDir = file("services/unregistered-elsewhere")',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            registry.RegistryError, "UNREGISTERED_BUILD_ROOT_DESCRIPTOR"
        ):
            registry.validate_lock_consumption(self.root, self.tracked)

    def test_a_descriptor_without_a_resolvable_coordinate_is_refused(self) -> None:
        descriptor = self.root / "services/catalogue/build.gradle.kts"
        descriptor.write_text(
            descriptor.read_text(encoding="utf-8")
            .replace("componentRuntime(libs.kotlin.stdlib)", "")
            .replace("componentRuntime(libs.json.canonicalization)", "")
            .replace('componentRuntime("tools.jackson.core:jackson-databind:3.1.4")', ""),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(registry.RegistryError, "NATIVE_LOCK_NOT_CONSUMED"):
            registry.validate_lock_consumption(self.root, self.tracked)

    def test_a_consumer_that_no_longer_reads_the_component_is_refused(self) -> None:
        consumer = self.root / "infra/iam/src/main/kotlin/bg/openwallet/infra/iam/Canon.kt"
        consumer.write_text(
            consumer.read_text(encoding="utf-8").replace("packages/contracts", "packages/elsewhere"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(registry.RegistryError, "NATIVE_LOCK_NOT_CONSUMED"):
            registry.validate_lock_consumption(self.root, self.tracked)

    def test_an_absent_consumer_path_is_refused(self) -> None:
        (self.root / "adapters/payment-sca/build.gradle.kts").unlink()
        with self.assertRaisesRegex(
            registry.RegistryError, "NATIVE_LOCK_CONSUMER_PATH_ABSENT"
        ):
            registry.validate_lock_consumption(self.root, self.tracked)


class FullManifestRemovalTests(unittest.TestCase):
    """AC4: every moved literal still fails when one manifest is removed."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked = materialize(self.root, registry.SELECTED)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_removing_the_added_operator_portal_manifest_fails(self) -> None:
        tracked = dict(self.tracked)
        tracked.pop("apps/operator-portal/COMPONENT.yaml")
        (self.root / "apps/operator-portal/COMPONENT.yaml").unlink()
        with self.assertRaisesRegex(registry.RegistryError, "manifest set mismatch"):
            registry.validate_repository(self.root, tracked)

    def test_removing_one_component_from_the_declaration_breaks_the_row_count(self) -> None:
        selection = dataclasses.replace(
            registry.SELECTED, components=registry.SELECTED.components[:-1]
        )
        self.assertEqual(selection.fixed_row_count, 51)
        with self.assertRaisesRegex(registry.RegistryError, "manifest set mismatch"):
            registry.validate_repository(self.root, self.tracked, selection)


if __name__ == "__main__":
    unittest.main()
