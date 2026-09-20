#!/usr/bin/env python3

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


# The exact repository-owned per-component native-lock attribution. It is
# restated here so that an unintended edit to the declaration in
# component_registry.py fails a test instead of silently redefining which
# dependency provenance belongs to which component.
DECLARED_ATTRIBUTION_GOLDEN = (
    ("ADP-IDPROOF", ("gradle/verification-metadata.xml",)),
    ("ADP-INCIDENT-NOTIF", ("gradle/verification-metadata.xml",)),
    ("ADP-MATCH", ()),
    ("ADP-NOTIF", ()),
    ("ADP-PROVIDER-NOTIF", ()),
    ("ADP-QTSP", ()),
    ("ADP-REG", ("gradle/verification-metadata.xml",)),
    ("ADP-RP-ACCESS-CA", ("gradle/verification-metadata.xml",)),
    ("ADP-RP-REGCERT-CA", ()),
    ("ADP-SCA", ()),
    ("ADP-SUPPORT", ("gradle/verification-metadata.xml",)),
    ("APP-AND", ("gradle/verification-metadata.xml",)),
    ("APP-IOS", ("gradle/verification-metadata.xml",)),
    ("APP-SELFCARE", ("package-lock.json",)),
    ("APP-VERIFIER", ("package-lock.json",)),
    ("OPS-EVIDENCE", ("gradle/verification-metadata.xml",)),
    ("OPS-IAM", ("gradle/verification-metadata.xml",)),
    ("OPS-KEYS", ("gradle/verification-metadata.xml",)),
    ("OPS-OBS", ("gradle/verification-metadata.xml",)),
    ("OPS-PLATFORM", ("scripts/build/requirements.lock",)),
    ("PKG-CONTRACTS", ("gradle/verification-metadata.xml",)),
    ("PKG-POLICY", ("gradle/verification-metadata.xml",)),
    ("PKG-RP-SDK", ("package-lock.json",)),
    ("PKG-TESTKIT", ("scripts/build/requirements.lock",)),
    ("SVC-ATTEST", ("gradle/verification-metadata.xml",)),
    ("SVC-CATALOG", ()),
    ("SVC-INCIDENT", ("gradle/verification-metadata.xml",)),
    ("SVC-PID", ("gradle/verification-metadata.xml",)),
    ("SVC-PREG", ()),
    ("SVC-RPREG", ("gradle/verification-metadata.xml",)),
    ("SVC-STATUS", ("gradle/verification-metadata.xml",)),
    ("SVC-TLOG", ("gradle/verification-metadata.xml",)),
    ("SVC-TRUST", ("gradle/verification-metadata.xml",)),
    ("SVC-VAL", ("gradle/verification-metadata.xml",)),
    ("SVC-VERIFIER", ("gradle/verification-metadata.xml",)),
    ("SVC-WIT", ("gradle/verification-metadata.xml",)),
    ("SVC-WP", ("gradle/verification-metadata.xml",)),
    ("SVC-WUS", ()),
)

TRACKED_NATIVE_LOCKS = (
    "gradle/verification-metadata.xml",
    "package-lock.json",
    "scripts/build/requirements.lock",
)


class ComponentRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        schema_source = Path(__file__).resolve().parents[2] / registry.SCHEMA_PATH
        schema_target = self.root / registry.SCHEMA_PATH
        schema_target.parent.mkdir(parents=True)
        shutil.copyfile(schema_source, schema_target)
        self.tracked = {registry.SCHEMA_PATH: "100644"}
        for lock in TRACKED_NATIVE_LOCKS:
            target = self.root / lock
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"{}")
            self.tracked[lock] = "100644"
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

    def test_declared_attribution_matches_the_exact_golden_mapping(self) -> None:
        actual = tuple(
            (component.component_id, tuple(component.native_locks))
            for component in registry.COMPONENTS
        )
        self.assertEqual(actual, DECLARED_ATTRIBUTION_GOLDEN)
        self.assertEqual(registry.validate_declaration(), set(TRACKED_NATIVE_LOCKS))

    def test_misattributed_valid_native_lock_swap_rejects(self) -> None:
        """The reported attack: swap two components' individually valid locks.

        PKG-CONTRACTS is a Gradle component and APP-SELFCARE is an npm one.
        Exchanging their locks keeps every row individually valid, keeps the
        exact 38/29/9 counts, and keeps the global native-lock union identical,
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
        """A mapping derived from all 38 manifests collectively would accept this.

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
        """Exhaustive attribution proof over all 38 components and 3 locks."""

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

    def test_declaration_rejects_active_component_without_declared_lock(self) -> None:
        components = tuple(
            registry.Component(item.component_id, item.path, item.active, ())
            if item.component_id == "SVC-PID"
            else item
            for item in registry.COMPONENTS
        )
        with patch.object(registry, "COMPONENTS", components):
            with self.assertRaisesRegex(registry.RegistryError, "active component declares no native lock"):
                registry.validate_declaration()

    def test_declaration_rejects_inactive_component_with_declared_lock(self) -> None:
        components = tuple(
            registry.Component(item.component_id, item.path, item.active, ("package-lock.json",))
            if item.component_id == "SVC-CATALOG"
            else item
            for item in registry.COMPONENTS
        )
        with patch.object(registry, "COMPONENTS", components):
            with self.assertRaisesRegex(registry.RegistryError, "inactive component must declare no native lock"):
                registry.validate_declaration()

    def test_declaration_rejects_shared_kind_declared_lock(self) -> None:
        components = tuple(
            registry.Component(
                item.component_id, item.path, item.active, ("scripts/build/toolchains.lock.json",)
            )
            if item.component_id == "SVC-PID"
            else item
            for item in registry.COMPONENTS
        )
        with patch.object(registry, "COMPONENTS", components):
            with self.assertRaisesRegex(registry.RegistryError, "declared native lock has a shared kind"):
                registry.validate_declaration()

    def test_declaration_rejects_unsorted_or_duplicate_declared_locks(self) -> None:
        for locks in (
            ("scripts/build/requirements.lock", "package-lock.json"),
            ("package-lock.json", "package-lock.json"),
        ):
            components = tuple(
                registry.Component(item.component_id, item.path, item.active, locks)
                if item.component_id == "SVC-PID"
                else item
                for item in registry.COMPONENTS
            )
            with patch.object(registry, "COMPONENTS", components):
                with self.assertRaisesRegex(
                    registry.RegistryError, "declared native locks are not sorted unique"
                ):
                    registry.validate_declaration()

    def test_declaration_is_enforced_by_full_repository_validation(self) -> None:
        components = tuple(
            registry.Component(item.component_id, item.path, item.active, ())
            if item.component_id == "SVC-PID"
            else item
            for item in registry.COMPONENTS
        )
        with patch.object(registry, "COMPONENTS", components):
            with self.assertRaisesRegex(registry.RegistryError, "active component declares no native lock"):
                registry.validate_repository(self.root, self.tracked)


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
                    branch["properties"]["execution_overlays"]["items"] = {
                        "const": registry.FULL_OVERLAY,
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


if __name__ == "__main__":
    unittest.main()
