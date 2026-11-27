#!/usr/bin/env python3
"""Validate the B10 component registry and tracked native-lock closure."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable


PROFILE_ID = "onboarding-synthetic-v1"
OVERLAY = "SYNTHETIC_E2E_V1"
FULL_PROFILE_ID = "synthetic-full-v1"
FULL_OVERLAY = "SYNTHETIC_FULL_V1"
SCHEMA_PATH = "packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json"
SCHEMA_SHA256 = "af8b1f588850e97994b68aeac8d424e7bc02a32d119907eeaf0dc2b10af5369b"
EXCLUDED_PREFIXES = (".git/", "automation/", "backlog/", "baseline/", "docs/", "upstream/")
RECURSIVE_ROOTS = (
    "adapters/", "apps/", "build-logic/", "gradle/", "infra/", "integration/",
    "packages/", "scripts/build/", "scripts/release/", "services/",
)
NATIVE_BASENAMES = {
    "Package.resolved", "go.sum", "go.work.sum", "gradle.lockfile",
    "package-lock.json", "requirements.lock", "verification-metadata.xml",
}
COMPONENT_ID = re.compile(r"^(?:APP|SVC|ADP|PKG|OPS)-[A-Z][A-Z0-9-]*$")
SAFE_PATH = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))(?!.*\\)[A-Za-z0-9._/-]+$")


# The three native dependency locks this profile currently tracks. They are
# named here so that the per-component attribution below reads as an explicit
# repository-owned decision rather than as a repeated literal.
GRADLE_LOCK = "gradle/verification-metadata.xml"
ANDROID_VERIFIER_DIR = "apps/verifier/android"
ANDROID_VERIFIER_LOCK = f"{ANDROID_VERIFIER_DIR}/gradle/verification-metadata.xml"
ANDROID_VERIFIER_SETTINGS = f"{ANDROID_VERIFIER_DIR}/settings.gradle.kts"
ANDROID_APK_BUILD = "scripts/demo/build-android-apks.sh"
NPM_LOCK = "package-lock.json"
PYTHON_LOCK = "scripts/build/requirements.lock"
# The two Go checksum files BGOW-001.130 adds with the SPIRE KeyManager module
# registration: the module's own closure and the workspace-wide checksums the
# root `go.work` resolution needs beyond it.
GO_WORKSPACE_LOCK = "go.work.sum"
SPIRE_GO_LOCK = "infra/iam/spire-keymanager/go.sum"
NO_LOCKS: tuple[str, ...] = ()


@dataclass(frozen=True)
class Component:
    component_id: str
    path: str
    active: bool
    native_locks: tuple[str, ...]


# This tuple is the sole authority for which native dependency lock belongs to
# which component. It is a repository-owned declaration: no COMPONENT.yaml, and
# no function of any set of COMPONENT.yaml files, contributes to it.
#
# validate_manifest pins every manifest field against the row below and
# load_jcs requires exact RFC-8785 octets, so the only COMPONENT.yaml that
# validates for a component is canonical_bytes(expected_manifest(component)).
# A manifest therefore carries no information of its own: it cannot assert an
# attribution, correct or otherwise. This is why the hazard is removed rather
# than merely detected. What remains guarded is this declaration itself, which
# is reviewable in one place instead of spread across 38 tracked files.
PARENT_COMPONENTS = (
    Component("ADP-IDPROOF", "adapters/identity-proofing/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("ADP-INCIDENT-NOTIF", "adapters/incident-notifications/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("ADP-MATCH", "adapters/identity-matching/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-NOTIF", "adapters/notifications/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-PROVIDER-NOTIF", "adapters/provider-notifications/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-QTSP", "adapters/qtsp/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-REG", "adapters/authentic-sources/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("ADP-RP-ACCESS-CA", "adapters/rp-access-ca/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("ADP-RP-REGCERT-CA", "adapters/rp-registration-ca/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-SCA", "adapters/payment-sca/COMPONENT.yaml", False, NO_LOCKS),
    Component("ADP-SUPPORT", "adapters/support-reporting/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("APP-AND", "apps/android-wallet/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("APP-IOS", "apps/ios-wallet/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("APP-SELFCARE", "apps/selfcare-portal/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("APP-VERIFIER", "apps/verifier/COMPONENT.yaml", True, (NPM_LOCK,)),
    Component("OPS-EVIDENCE", "infra/evidence/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("OPS-IAM", "infra/iam/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("OPS-KEYS", "infra/key-management/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("OPS-OBS", "infra/observability/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("OPS-PLATFORM", "infra/platform/COMPONENT.yaml", True, (PYTHON_LOCK,)),
    Component("PKG-CONTRACTS", "packages/contracts/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("PKG-POLICY", "packages/policy-model/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("PKG-RP-SDK", "packages/rp-sdk/COMPONENT.yaml", True, (NPM_LOCK,)),
    Component("PKG-TESTKIT", "packages/testkit/COMPONENT.yaml", True, (PYTHON_LOCK,)),
    Component("SVC-ATTEST", "services/attestation-provider/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-CATALOG", "services/catalogue/COMPONENT.yaml", False, NO_LOCKS),
    Component("SVC-INCIDENT", "services/incident-orchestration/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-PID", "services/pid-provider/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-PREG", "services/provider-registry/COMPONENT.yaml", False, NO_LOCKS),
    Component("SVC-RPREG", "services/rp-registry/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-STATUS", "services/status-service/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-TLOG", "services/transparency-service/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-TRUST", "services/trust-publication/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-VAL", "services/validation-service/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-VERIFIER", "services/verifier/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-WIT", "services/witness-service/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-WP", "services/wallet-provider/COMPONENT.yaml", True, (GRADLE_LOCK,)),
    Component("SVC-WUS", "services/wallet-unit-services/COMPONENT.yaml", False, NO_LOCKS),
)

KEY_PROVIDER_LOCK = "infra/key-management/locks/synthetic-key-provider-v1.lock.json"
RUN_CONTEXT_LOCK = "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json"
RUN_TRANSPORT_LOCK = "infra/platform/local/locks/synthetic-run-transport-v1.lock.json"
ANDROID_QUALIFICATION_LOCK = "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json"
APPLE_SIGNING_LOCK = "integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json"
TOOLCHAINS_LOCK = "scripts/build/toolchains.lock.json"
RELEASE_TRUST_LOCK = "scripts/release/supply-chain/trivy-trust-lock.json"

_GENERATED = "packages/contracts/generated/implementation-locks"
KEY_PROVIDER_SCHEMA = f"{_GENERATED}/synthetic-key-provider-v1.schema.json"
RUN_CONTEXT_SCHEMA = f"{_GENERATED}/synthetic-release-run-context-v1.schema.json"
RUN_CONTEXT_FULL_SCHEMA = f"{_GENERATED}/synthetic-release-run-context-full-v1.schema.json"
RUN_TRANSPORT_SCHEMA = f"{_GENERATED}/synthetic-run-transport-v1.schema.json"
ANDROID_QUALIFICATION_SCHEMA = f"{_GENERATED}/android-qualification-v1.schema.json"
ANDROID_QUALIFICATION_FULL_SCHEMA = f"{_GENERATED}/android-qualification-full-v1.schema.json"
APPLE_SIGNING_SCHEMA = f"{_GENERATED}/apple-development-signing-v1.schema.json"
TOOLCHAINS_SCHEMA = f"{_GENERATED}/toolchains.schema.json"
RELEASE_TRUST_SCHEMA = f"{_GENERATED}/trivy-trust-lock.schema.json"

# The seven owner implementation locks the parent SYNTHETIC_E2E_V1 selection
# requires, in path order, each paired with exactly one owner lock schema.
E2E_OWNER_LOCKS = (
    (KEY_PROVIDER_LOCK, KEY_PROVIDER_SCHEMA),
    (RUN_CONTEXT_LOCK, RUN_CONTEXT_SCHEMA),
    (RUN_TRANSPORT_LOCK, RUN_TRANSPORT_SCHEMA),
    (ANDROID_QUALIFICATION_LOCK, ANDROID_QUALIFICATION_SCHEMA),
    (APPLE_SIGNING_LOCK, APPLE_SIGNING_SCHEMA),
    (TOOLCHAINS_LOCK, TOOLCHAINS_SCHEMA),
    (RELEASE_TRUST_LOCK, RELEASE_TRUST_SCHEMA),
)

# The SYNTHETIC_FULL_V1 applicable owner locks. Every path is the inherited
# owner path; only the two schemas DEC-030 replaces differ. Apple development
# signing is NOT here: DEC-030 clause 6 caps iOS at web rendering over
# IOSWalletCore, so no simulator, archive, install or Apple-signed artefact
# exists to qualify. It is carried below as an explicitly not-applicable input
# rather than silently dropped or fabricated.
FULL_OWNER_LOCKS = (
    (KEY_PROVIDER_LOCK, KEY_PROVIDER_SCHEMA),
    (RUN_CONTEXT_LOCK, RUN_CONTEXT_FULL_SCHEMA),
    (RUN_TRANSPORT_LOCK, RUN_TRANSPORT_SCHEMA),
    (ANDROID_QUALIFICATION_LOCK, ANDROID_QUALIFICATION_FULL_SCHEMA),
    (TOOLCHAINS_LOCK, TOOLCHAINS_SCHEMA),
    (RELEASE_TRUST_LOCK, RELEASE_TRUST_SCHEMA),
)


@dataclass(frozen=True)
class NotApplicableOwnerLock:
    """An owner lock a selection does not require, and the input it lacks."""

    path: str
    schema_path: str
    missing_input: str
    reason: str


FULL_NOT_APPLICABLE_OWNER_LOCKS = (
    NotApplicableOwnerLock(
        APPLE_SIGNING_LOCK,
        APPLE_SIGNING_SCHEMA,
        "APPLE_DEVELOPMENT_SIGNING_IDENTITY_AND_QUALIFIED_MACOS_RUNNER_OUTPUT",
        "DEC_030_IOS_CEILING_IS_WEB_RENDERING_OVER_IOSWalletCore_WITH_NO_SIMULATOR_ARCHIVE_DEVICE_OR_PLATFORM_CLAIM",
    ),
)

# The whole repository-owned owner-lock namespace, across both selections. A
# path in this namespace is never reclassified as a discovered native lock
# merely because the current selection does not require it.
OWNER_LOCK_NAMESPACE_PATHS = frozenset(
    {path for path, _ in E2E_OWNER_LOCKS} | {path for path, _ in FULL_OWNER_LOCKS}
)
OWNER_LOCK_NAMESPACE_SCHEMAS = frozenset(
    {schema for _, schema in E2E_OWNER_LOCKS} | {schema for _, schema in FULL_OWNER_LOCKS}
)


class RegistryError(ValueError):
    pass


# ---------------------------------------------------------------------------
# The SYNTHETIC_FULL_V1 component_registry_delta, transcribed from
# baseline/test-profiles/synthetic-full-v1.yaml and applied by its own declared
# merge rule (INHERIT_BY_COMPONENT_ID_APPLY_ONLY_LISTED_ACTIVATION_OVERRIDES_
# AND_ADDITIONS). The effective registry is COMPUTED from the parent rows and
# this delta, so the 39/35/4 cardinalities are a consequence of the canonical
# delta rather than a second hand-typed list that can drift away from it.
# ---------------------------------------------------------------------------
FULL_ACTIVATION_OVERRIDES = (
    ("ADP-MATCH", "adapters/identity-matching/COMPONENT.yaml"),
    ("ADP-PROVIDER-NOTIF", "adapters/provider-notifications/COMPONENT.yaml"),
    ("ADP-SCA", "adapters/payment-sca/COMPONENT.yaml"),
    ("SVC-CATALOG", "services/catalogue/COMPONENT.yaml"),
    ("SVC-PREG", "services/provider-registry/COMPONENT.yaml"),
)
FULL_ADDED_COMPONENTS = (
    ("APP-OPERATOR", "apps/operator-portal/COMPONENT.yaml"),
)
# The per-component native-lock attribution for the six components the FULL
# delta adds or activates. Like the parent attribution above this is a
# repository-owned declaration that no manifest contributes to. Each row is
# the lock the component's registered build root actually resolves through:
# all six are Gradle projects in the shared settings registration, so all six
# consume the Gradle dependency verification metadata. Frontend workspace
# registration stays with BGOW-001.130 and new coordinates with BGOW-001.82.
FULL_NATIVE_LOCK_ATTRIBUTION = {
    "ADP-MATCH": (GRADLE_LOCK,),
    "ADP-PROVIDER-NOTIF": (GRADLE_LOCK,),
    "ADP-SCA": (GRADLE_LOCK,),
    "APP-OPERATOR": (GRADLE_LOCK,),
    "SVC-CATALOG": (GRADLE_LOCK,),
    "SVC-PREG": (GRADLE_LOCK,),
}
# The native locks the FULL registration adds to components the parent
# selection already activates. BGOW-001.130 registers the operator-portal
# frontend, the PKG-TESTKIT mailbox viewer and the iOS web rendering npm
# workspaces, the Android verifier Gradle project beside the existing verifier
# web application, and the SPIRE KeyManager Go module in the root Go workspace,
# so each of those components consumes one more repository-owned lock than the
# parent selection attributes to it. Like the rows above this is a
# repository-owned declaration that no manifest contributes to.
FULL_ADDITIONAL_NATIVE_LOCKS = {
    "APP-IOS": (NPM_LOCK,),
    "APP-OPERATOR": (NPM_LOCK,),
    "APP-VERIFIER": (GRADLE_LOCK,),
    "OPS-IAM": (GO_WORKSPACE_LOCK, SPIRE_GO_LOCK),
    "PKG-TESTKIT": (NPM_LOCK,),
}
FULL_INACTIVE_COMPONENT_IDS = ("ADP-NOTIF", "ADP-QTSP", "ADP-RP-REGCERT-CA", "SVC-WUS")


def _full_components(parent: tuple[Component, ...]) -> tuple[Component, ...]:
    """Apply the canonical FULL delta to the parent registry rows."""

    by_id = {component.component_id: component for component in parent}
    overrides = dict(FULL_ACTIVATION_OVERRIDES)
    if set(overrides) - set(by_id):
        raise RegistryError("FULL activation override names an unknown component")
    if set(dict(FULL_ADDED_COMPONENTS)) & set(by_id):
        raise RegistryError("FULL added component collides with an inherited component")
    if set(FULL_ADDITIONAL_NATIVE_LOCKS) - (set(by_id) | set(dict(FULL_ADDED_COMPONENTS))):
        raise RegistryError("FULL additional native lock names an unknown component")

    def locks(component_id: str, inherited: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(set(inherited) | set(FULL_ADDITIONAL_NATIVE_LOCKS.get(component_id, ()))))

    rows: list[Component] = []
    for component in parent:
        path = overrides.get(component.component_id)
        if path is None:
            rows.append(
                Component(
                    component.component_id,
                    component.path,
                    component.active,
                    locks(component.component_id, component.native_locks) if component.active
                    else component.native_locks,
                )
            )
            continue
        if path != component.path:
            raise RegistryError(
                f"{component.component_id}: FULL override renames the inherited path"
            )
        rows.append(
            Component(
                component.component_id,
                component.path,
                True,
                locks(component.component_id, FULL_NATIVE_LOCK_ATTRIBUTION[component.component_id]),
            )
        )
    for component_id, path in FULL_ADDED_COMPONENTS:
        rows.append(
            Component(
                component_id,
                path,
                True,
                locks(component_id, FULL_NATIVE_LOCK_ATTRIBUTION[component_id]),
            )
        )
    rows.sort(key=lambda component: component.component_id)
    inactive = tuple(row.component_id for row in rows if not row.active)
    if inactive != FULL_INACTIVE_COMPONENT_IDS:
        raise RegistryError(f"FULL inactive component set drift: {list(inactive)}")
    return tuple(rows)


@dataclass(frozen=True)
class Selection:
    """One explicit build/deployment profile selection and its closed registry.

    ``baseline/test-profiles`` declares ``select_at: BUILD_AND_DEPLOYMENT`` with
    ``runtime_fallback: PROHIBITED``, so the selection is a build-time constant
    and NOT something read back out of a manifest: a manifest cannot select the
    profile it is then validated against.
    """

    profile_id: str
    overlay: str
    components: tuple[Component, ...]
    owner_locks: tuple[tuple[str, str], ...]
    not_applicable_owner_locks: tuple[NotApplicableOwnerLock, ...]

    @property
    def total(self) -> int:
        return len(self.components)

    @property
    def active(self) -> int:
        return sum(component.active for component in self.components)

    @property
    def inactive(self) -> int:
        return self.total - self.active

    @property
    def fixed_row_count(self) -> int:
        """Owner locks + their schemas + one component schema + manifests."""

        return 2 * len(self.owner_locks) + 1 + self.total

    @property
    def owner_paths(self) -> frozenset[str]:
        return frozenset(path for path, _ in self.owner_locks)

    @property
    def owner_schemas(self) -> frozenset[str]:
        return frozenset(schema for _, schema in self.owner_locks)


E2E_SELECTION = Selection(PROFILE_ID, OVERLAY, PARENT_COMPONENTS, E2E_OWNER_LOCKS, ())
FULL_SELECTION = Selection(
    FULL_PROFILE_ID,
    FULL_OVERLAY,
    _full_components(PARENT_COMPONENTS),
    FULL_OWNER_LOCKS,
    FULL_NOT_APPLICABLE_OWNER_LOCKS,
)
SELECTIONS = {E2E_SELECTION.profile_id: E2E_SELECTION, FULL_SELECTION.profile_id: FULL_SELECTION}

# The explicit build/deployment selection. BGOW-001.81 performs the FULL
# topology switch the parent registry's comment reserved for it; the parent
# selection above stays valid and is still exercised for an E2E-selected set.
SELECTED = FULL_SELECTION
SELECTED_PROFILE_ID = SELECTED.profile_id
SELECTED_OVERLAY = SELECTED.overlay
COMPONENTS = SELECTED.components
OWNER_LOCKS = SELECTED.owner_locks
OWNER_PATHS = set(OWNER_LOCK_NAMESPACE_PATHS)
OWNER_SCHEMAS = set(OWNER_LOCK_NAMESPACE_SCHEMAS)


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RegistryError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def load_jcs(path: Path) -> dict[str, object]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise RegistryError(f"cannot read {path}: {error}") from error
    if raw.startswith(b"\xef\xbb\xbf"):
        raise RegistryError(f"BOM is prohibited: {path}")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object, parse_constant=lambda value: (_ for _ in ()).throw(RegistryError(f"non-finite number: {value}")))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RegistryError(f"invalid JSON/YAML-JSON subset at {path}: {error}") from error
    if not isinstance(value, dict):
        raise RegistryError(f"manifest must be an object: {path}")
    if raw != canonical_bytes(value):
        raise RegistryError(f"manifest is not exact RFC-8785 JCS bytes: {path}")
    return value


def load_json_strict(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RegistryError(f"cannot load strict JSON from {path}: {error}") from error
    if not isinstance(value, dict):
        raise RegistryError(f"JSON root must be an object: {path}")
    return value


def validate_common_schema(path: Path, selection: Selection | None = None) -> dict[str, object]:
    selection = SELECTED if selection is None else selection
    try:
        schema_bytes = path.read_bytes()
    except OSError as error:
        raise RegistryError(f"cannot read component manifest schema: {error}") from error
    if hashlib.sha256(schema_bytes).hexdigest() != SCHEMA_SHA256:
        raise RegistryError("component manifest schema digest drift")
    schema = load_json_strict(path)
    fields = {"schema_version", "component_id", "profile_id", "execution_overlays", "implementation_locks"}
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema" or schema.get("additionalProperties") is not False:
        raise RegistryError("component manifest schema dialect or closed-world rule drift")
    if schema.get("required") != ["schema_version", "component_id", "profile_id", "execution_overlays", "implementation_locks"]:
        raise RegistryError("component manifest schema required-field order drift")
    properties = schema.get("properties")
    if not isinstance(properties, dict) or set(properties) != fields:
        raise RegistryError("component manifest schema property set drift")
    if properties.get("schema_version") != {"const": 1, "type": "integer"}:
        raise RegistryError("component manifest schema version rule drift")
    # The common schema now admits either selectable profile. The build has
    # already chosen one, so what this validates is that the SELECTED pairing
    # is one of the schema's exact branches -- not that the schema happens to
    # mention the selected profile somewhere. A schema that listed the profile
    # and the overlay as two independent enums would pass a "mentions it"
    # check while admitting a mixed pair, which is the document this build is
    # not allowed to accept.
    if properties.get("profile_id") != {
        "enum": [PROFILE_ID, FULL_PROFILE_ID],
        "type": "string",
    }:
        raise RegistryError("component manifest schema profile rule drift")
    if properties.get("execution_overlays", {}).get("items") != {
        "enum": [OVERLAY, FULL_OVERLAY],
        "type": "string",
    }:
        raise RegistryError("component manifest schema overlay rule drift")
    branches = schema.get("oneOf")
    if not isinstance(branches, list) or len(branches) != 2:
        raise RegistryError("component manifest schema selection branch drift")
    selected = [
        branch
        for branch in branches
        if isinstance(branch, dict)
        and branch.get("properties", {}).get("profile_id")
        == {"const": selection.profile_id, "type": "string"}
    ]
    if len(selected) != 1:
        raise RegistryError("component manifest schema selected-profile branch drift")
    if selected[0]["properties"].get("execution_overlays", {}).get("items") != {
        "const": selection.overlay,
        "type": "string",
    }:
        raise RegistryError("component manifest schema selected-overlay pairing drift")
    if sorted(selected[0].get("properties", {})) != sorted(fields):
        raise RegistryError("component manifest schema branch property set drift")
    def reject_remote_refs(value: object) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "$ref" and (not isinstance(child, str) or not child.startswith("#")):
                    raise RegistryError("component manifest schema remote reference is prohibited")
                reject_remote_refs(child)
        elif isinstance(value, list):
            for child in value:
                reject_remote_refs(child)
    reject_remote_refs(schema)
    return schema


def validate_schema_instance(schema: dict[str, object], value: object, location: str = "$") -> None:
    expected_type = schema.get("type")
    matches_type = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
    }
    if isinstance(expected_type, str) and not matches_type.get(expected_type, False):
        raise RegistryError(f"{location}: schema type {expected_type} rejected instance")
    if "const" in schema and value != schema["const"]:
        raise RegistryError(f"{location}: schema const rejected instance")
    enum = schema.get("enum")
    if isinstance(enum, list) and value not in enum:
        raise RegistryError(f"{location}: schema enum rejected instance")
    if isinstance(value, str):
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, value) is None:
            raise RegistryError(f"{location}: schema pattern rejected instance")
        maximum = schema.get("maxLength")
        if isinstance(maximum, int) and len(value) > maximum:
            raise RegistryError(f"{location}: schema maxLength rejected instance")
    if isinstance(value, dict):
        required = schema.get("required", [])
        if isinstance(required, list) and any(key not in value for key in required):
            raise RegistryError(f"{location}: schema required fields rejected instance")
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            raise RegistryError(f"{location}: malformed schema properties")
        if schema.get("additionalProperties") is False and not set(value).issubset(properties):
            raise RegistryError(f"{location}: schema additionalProperties rejected instance")
        for key, child in value.items():
            child_schema = properties.get(key)
            if isinstance(child_schema, dict):
                validate_schema_instance(child_schema, child, f"{location}.{key}")
    if isinstance(value, list):
        minimum = schema.get("minItems")
        maximum = schema.get("maxItems")
        if isinstance(minimum, int) and len(value) < minimum:
            raise RegistryError(f"{location}: schema minItems rejected instance")
        if isinstance(maximum, int) and len(value) > maximum:
            raise RegistryError(f"{location}: schema maxItems rejected instance")
        if schema.get("uniqueItems") is True:
            encoded = [canonical_bytes(item) for item in value]
            if len(encoded) != len(set(encoded)):
                raise RegistryError(f"{location}: schema uniqueItems rejected instance")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, child in enumerate(value):
                validate_schema_instance(item_schema, child, f"{location}[{index}]")
    # oneOf LAST. Every branch repeats the shared constraints, so checking it
    # first turned "this member is unknown" into "no branch matched" and hid
    # which constraint the document actually broke. Running it after the shared
    # checks means a document only reaches it once it is otherwise valid, and
    # then the only thing left for it to say is the one thing it knows: the
    # profile and the overlay do not belong to the same selection.
    branches = schema.get("oneOf")
    if isinstance(branches, list):
        matched = 0
        for branch in branches:
            if not isinstance(branch, dict):
                raise RegistryError(f"{location}: malformed schema oneOf branch")
            try:
                validate_schema_instance(branch, value, location)
            except RegistryError:
                continue
            matched += 1
        if matched != 1:
            raise RegistryError(
                f"{location}: schema oneOf matched {matched} branches"
            )


def normalized_path(value: object) -> str:
    if not isinstance(value, str) or not value or unicodedata.normalize("NFC", value) != value or SAFE_PATH.fullmatch(value) is None:
        raise RegistryError(f"invalid normalized repository path: {value!r}")
    if PurePosixPath(value).as_posix() != value or value.startswith("./") or "//" in value:
        raise RegistryError(f"non-canonical repository path: {value!r}")
    return value


def is_native_lock(path: str) -> bool:
    # The standalone verifier has its own Gradle closure. Its lock is checked
    # with the APK build path, outside the sealed component lock inventory.
    if path == ANDROID_VERIFIER_LOCK:
        return False
    if path in OWNER_LOCK_NAMESPACE_PATHS or any(path == prefix[:-1] or path.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
        return False
    in_scope = "/" not in path or any(path.startswith(prefix) for prefix in RECURSIVE_ROOTS)
    if not in_scope:
        return False
    name = PurePosixPath(path).name
    return (
        name in NATIVE_BASENAMES
        or name.endswith((".lock", ".lock.hcl", ".lock.json", ".lock.yaml", ".lock.yml", "-lock.yaml", "-lock.yml"))
        or ("gradle/dependency-locks/" in path and name.endswith(".lockfile"))
    )


def index_kind(path: str, selection: Selection | None = None) -> str | None:
    selection = SELECTED if selection is None else selection
    if path in OWNER_LOCK_NAMESPACE_PATHS:
        return "OWNER_IMPLEMENTATION_LOCK"
    if path in OWNER_LOCK_NAMESPACE_SCHEMAS:
        return "OWNER_LOCK_SCHEMA"
    if path == SCHEMA_PATH:
        return "COMPONENT_MANIFEST_SCHEMA"
    if path in {component.path for component in selection.components}:
        return "COMPONENT_MANIFEST"
    if is_native_lock(path):
        return "NATIVE_LOCK"
    return None


def fixed_index_rows(selection: Selection | None = None) -> list[tuple[str, str]]:
    """Return the selection's fixed (path, kind) rows in path order.

    The row count is a CONSEQUENCE of the selection -- its applicable owner
    locks, their one schema each, the one common component-manifest schema and
    its component manifests -- not a retyped literal. The parent selection
    yields 7+7+1+38 = 53 rows and the FULL selection 6+6+1+39 = 52.
    """

    selection = SELECTED if selection is None else selection
    rows = [(path, "OWNER_IMPLEMENTATION_LOCK") for path, _ in selection.owner_locks]
    rows.extend((schema, "OWNER_LOCK_SCHEMA") for _, schema in selection.owner_locks)
    rows.append((SCHEMA_PATH, "COMPONENT_MANIFEST_SCHEMA"))
    rows.extend((component.path, "COMPONENT_MANIFEST") for component in selection.components)
    rows.sort()
    expected = selection.fixed_row_count
    if len(rows) != expected or len({path for path, _ in rows}) != expected:
        raise RegistryError(
            f"fixed implementation-lock registry is not exactly {expected} unique rows"
        )
    if any(index_kind(path, selection) != kind for path, kind in rows):
        raise RegistryError("fixed implementation-lock classification precedence drift")
    return rows


def git_index(root: Path, selection: Selection | None = None) -> dict[str, str]:
    selection = SELECTED if selection is None else selection
    command = ["git", "-C", str(root), "ls-files", "--stage", "-z"]
    output = subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout
    result: dict[str, str] = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", 1)
        mode, _object_id, stage = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        # The registry deliberately owns only its exact fixed rows plus native
        # locks under the declared implementation roots. Repository documents
        # and backlog entries may legitimately use wider Git path syntax and
        # must not become accidental inputs to this closed registry.
        if index_kind(path, selection) is None:
            continue
        if stage != "0" or path in result:
            raise RegistryError(f"unmerged or duplicate Git-index path: {path}")
        normalized_path(path)
        result[path] = mode
    return result


def require_tracked_regular(root: Path, tracked: dict[str, str], path: str) -> None:
    if tracked.get(path) not in {"100644", "100755"}:
        raise RegistryError(f"path is not a tracked regular file: {path}")
    candidate = root / path
    try:
        mode = candidate.lstat().st_mode
    except OSError as error:
        raise RegistryError(f"tracked path is missing: {path}: {error}") from error
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise RegistryError(f"path is symlink or non-regular: {path}")


def expected_manifest(component: Component, selection: Selection | None = None) -> dict[str, object]:
    """Render the exact manifest that the declared registration authorizes."""

    selection = SELECTED if selection is None else selection
    return {
        "schema_version": 1,
        "component_id": component.component_id,
        "profile_id": selection.profile_id,
        "execution_overlays": [selection.overlay] if component.active else [],
        "implementation_locks": [
            {"path": path, "lock_kind": "NATIVE_LOCK"} for path in component.native_locks
        ],
    }


def validate_declaration(selection: Selection | None = None) -> set[str]:
    """Validate the manifest-independent per-component native-lock mapping.

    This inspects only the repository-owned selection declaration. It reads no
    manifest, so a manifest cannot influence the mapping it is checked against.
    """

    selection = SELECTED if selection is None else selection
    declared: set[str] = set()
    for component in selection.components:
        locks = list(component.native_locks)
        if locks != sorted(set(locks)):
            raise RegistryError(f"{component.path}: declared native locks are not sorted unique")
        for path in locks:
            normalized_path(path)
            if index_kind(path, selection) != "NATIVE_LOCK":
                raise RegistryError(f"{component.path}: declared native lock has a shared kind: {path}")
        if component.active and not locks:
            raise RegistryError(f"{component.path}: active component declares no native lock")
        if not component.active and locks:
            raise RegistryError(f"{component.path}: inactive component must declare no native lock")
        declared.update(locks)
    return declared


# ---------------------------------------------------------------------------
# Native-lock consumption. A declared native-lock row must name a lock the
# component ACTUALLY consumes through a defined build path, not merely a lock
# that exists somewhere in the repository. Each row below names one tracked
# repository file and one exact anchor in it, so the claim is decided against
# real bytes and a claimed-but-unconsumed lock is refused by name.
# ---------------------------------------------------------------------------
GRADLE_RESOLVED_DEPENDENCY = "GRADLE_RESOLVED_DEPENDENCY"
GRADLE_REGISTERED_PROJECT = "GRADLE_REGISTERED_PROJECT"
GRADLE_BUILD_TREE_CONSUMER = "GRADLE_BUILD_TREE_CONSUMER"
NPM_ROOT_WORKSPACE_SCRIPT = "NPM_ROOT_WORKSPACE_SCRIPT"
PYTHON_PINNED_INTERPRETER = "PYTHON_PINNED_INTERPRETER"
GO_WORKSPACE_MODULE = "GO_WORKSPACE_MODULE"

CONSUMER_KINDS = frozenset(
    {
        # The component root is a Gradle project registered in the shared
        # settings file and its own build file resolves an external coordinate.
        # gradle/verification-metadata.xml is the only admission for that
        # resolution, so the build path reads the lock on every run.
        GRADLE_RESOLVED_DEPENDENCY,
        # The component root is a registered Gradle project compiled by the
        # pinned build-image toolchain inside the same verified build tree.
        GRADLE_REGISTERED_PROJECT,
        # The component owns no Gradle descriptor; its bytes are read and
        # verified by a named registered Gradle project, so the component is
        # built and checked inside the tree that verification metadata admits.
        GRADLE_BUILD_TREE_CONSUMER,
        # The component's build and test path is a root npm script, which npm
        # resolves only through the tracked package lock.
        NPM_ROOT_WORKSPACE_SCRIPT,
        # The component's build path is Python executed by the interpreter
        # environment installed from the tracked requirements lock.
        PYTHON_PINNED_INTERPRETER,
        # The component owns a module the root Go workspace uses, so every
        # sealed Go resolution reads the checksum files that admit its closure
        # and refuses a coordinate they do not name.
        GO_WORKSPACE_MODULE,
    }
)

SETTINGS_PATH = "settings.gradle.kts"
ROOT_PACKAGE_JSON = "package.json"
ROOT_GO_WORK = "go.work"
MAKEFILE = "Makefile"
_EXTERNAL_COORDINATE = re.compile(r'libs\.[A-Za-z]|"[A-Za-z0-9._-]+:[A-Za-z0-9._-]+:[0-9]')


@dataclass(frozen=True)
class LockConsumption:
    component_id: str
    lock_path: str
    consumer_kind: str
    consumer_path: str
    anchor: str


def _gradle_project(component_id: str, root: str, lock: str, *, resolves: bool) -> LockConsumption:
    return LockConsumption(
        component_id,
        lock,
        GRADLE_RESOLVED_DEPENDENCY if resolves else GRADLE_REGISTERED_PROJECT,
        f"{root}/build.gradle.kts",
        "dependencies {" if resolves else "K2JVMCompiler",
    )


LOCK_CONSUMPTION: tuple[LockConsumption, ...] = (
    _gradle_project("ADP-IDPROOF", "adapters/identity-proofing", GRADLE_LOCK, resolves=False),
    _gradle_project("ADP-INCIDENT-NOTIF", "adapters/incident-notifications", GRADLE_LOCK, resolves=False),
    _gradle_project("ADP-MATCH", "adapters/identity-matching", GRADLE_LOCK, resolves=True),
    _gradle_project("ADP-PROVIDER-NOTIF", "adapters/provider-notifications", GRADLE_LOCK, resolves=True),
    _gradle_project("ADP-REG", "adapters/authentic-sources", GRADLE_LOCK, resolves=False),
    _gradle_project("ADP-RP-ACCESS-CA", "adapters/rp-access-ca", GRADLE_LOCK, resolves=True),
    _gradle_project("ADP-SCA", "adapters/payment-sca", GRADLE_LOCK, resolves=True),
    _gradle_project("ADP-SUPPORT", "adapters/support-reporting", GRADLE_LOCK, resolves=False),
    _gradle_project("APP-AND", "apps/android-wallet", GRADLE_LOCK, resolves=False),
    LockConsumption(
        "APP-IOS", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "integration/mobile/ios-qualification/build.gradle.kts", "apps/ios-wallet",
    ),
    LockConsumption(
        "APP-IOS", NPM_LOCK, NPM_ROOT_WORKSPACE_SCRIPT, ROOT_PACKAGE_JSON, "apps/ios-wallet",
    ),
    _gradle_project("APP-OPERATOR", "apps/operator-portal", GRADLE_LOCK, resolves=True),
    LockConsumption(
        "APP-OPERATOR", NPM_LOCK, NPM_ROOT_WORKSPACE_SCRIPT, ROOT_PACKAGE_JSON, "apps/operator-portal",
    ),
    LockConsumption(
        "APP-SELFCARE", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "integration/accessibility/build.gradle.kts", 'observableRepositoryRoot.resolve("apps/selfcare-portal/static")',
    ),
    LockConsumption(
        "APP-VERIFIER", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "integration/mobile/android-qualification/src/main/kotlin/bg/openwallet/integration/androidqualification/Inputs.kt",
        '"ANDROID_VERIFIER" to "apps/verifier"',
    ),
    LockConsumption(
        "APP-VERIFIER", NPM_LOCK, NPM_ROOT_WORKSPACE_SCRIPT, ROOT_PACKAGE_JSON, "apps/verifier",
    ),
    _gradle_project("OPS-EVIDENCE", "infra/evidence", GRADLE_LOCK, resolves=False),
    _gradle_project("OPS-IAM", "infra/iam", GRADLE_LOCK, resolves=False),
    LockConsumption(
        "OPS-IAM", GO_WORKSPACE_LOCK, GO_WORKSPACE_MODULE, ROOT_GO_WORK,
        "./infra/iam/spire-keymanager",
    ),
    LockConsumption(
        "OPS-IAM", SPIRE_GO_LOCK, GO_WORKSPACE_MODULE, ROOT_GO_WORK,
        "./infra/iam/spire-keymanager",
    ),
    _gradle_project("OPS-KEYS", "infra/key-management", GRADLE_LOCK, resolves=True),
    _gradle_project("OPS-OBS", "infra/observability", GRADLE_LOCK, resolves=False),
    LockConsumption(
        "OPS-PLATFORM", PYTHON_LOCK, PYTHON_PINNED_INTERPRETER,
        "scripts/platform/admission.py", "infra/platform",
    ),
    LockConsumption(
        "PKG-CONTRACTS", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "infra/iam/src/main/kotlin/bg/openwallet/infra/iam/Canon.kt", "packages/contracts",
    ),
    LockConsumption(
        "PKG-POLICY", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "services/rp-registry/src/test/kotlin/bg/openwallet/rpreg/TestSupport.kt", "packages/policy-model",
    ),
    LockConsumption(
        "PKG-RP-SDK", NPM_LOCK, NPM_ROOT_WORKSPACE_SCRIPT, ROOT_PACKAGE_JSON, "packages/rp-sdk",
    ),
    LockConsumption(
        "PKG-TESTKIT", NPM_LOCK, NPM_ROOT_WORKSPACE_SCRIPT, ROOT_PACKAGE_JSON, "packages/testkit",
    ),
    LockConsumption(
        "PKG-TESTKIT", PYTHON_LOCK, PYTHON_PINNED_INTERPRETER,
        "scripts/build/test_g2_semantic_lab.py", "packages/testkit",
    ),
    _gradle_project("SVC-ATTEST", "services/attestation-provider", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-CATALOG", "services/catalogue", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-INCIDENT", "services/incident-orchestration", GRADLE_LOCK, resolves=False),
    _gradle_project("SVC-PID", "services/pid-provider", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-PREG", "services/provider-registry", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-RPREG", "services/rp-registry", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-STATUS", "services/status-service", GRADLE_LOCK, resolves=True),
    LockConsumption(
        "SVC-TLOG", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt",
        "services/transparency-service",
    ),
    _gradle_project("SVC-TRUST", "services/trust-publication", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-VAL", "services/validation-service", GRADLE_LOCK, resolves=True),
    _gradle_project("SVC-VERIFIER", "services/verifier", GRADLE_LOCK, resolves=False),
    LockConsumption(
        "SVC-WIT", GRADLE_LOCK, GRADLE_BUILD_TREE_CONSUMER,
        "integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt",
        "services/witness-service",
    ),
    _gradle_project("SVC-WP", "services/wallet-provider", GRADLE_LOCK, resolves=True),
)


# The consumption rows that apply to each selection. A component the selection
# calls inactive has no build root and therefore no consuming build path, so
# the parent selection's table is the FULL table minus exactly the components
# the FULL delta adds or activates, and minus the individual locks the FULL
# registration adds to components the parent already activates.
FULL_DELTA_COMPONENT_IDS = frozenset(FULL_NATIVE_LOCK_ATTRIBUTION)
FULL_ONLY_CONSUMPTION = frozenset(
    (component_id, lock)
    for component_id, locks in FULL_ADDITIONAL_NATIVE_LOCKS.items()
    for lock in locks
)
LOCK_CONSUMPTION_BY_PROFILE: dict[str, tuple[LockConsumption, ...]] = {
    FULL_PROFILE_ID: LOCK_CONSUMPTION,
    PROFILE_ID: tuple(
        row
        for row in LOCK_CONSUMPTION
        if row.component_id not in FULL_DELTA_COMPONENT_IDS
        and (row.component_id, row.lock_path) not in FULL_ONLY_CONSUMPTION
    ),
}


def registered_gradle_project_directories(root: Path) -> set[str]:
    """Return the project directories the shared settings registration names."""

    try:
        text = (root / SETTINGS_PATH).read_text(encoding="utf-8")
    except OSError as error:
        raise RegistryError(f"cannot read {SETTINGS_PATH}: {error}") from error
    return set(re.findall(r'projectDir\s*=\s*file\("([^"]+)"\)', text))


def all_tracked_files(root: Path) -> set[str] | None:
    """Return every tracked path, or None where there is no usable Git index.

    The sealed build mounts the work tree without usable Git metadata, and the
    registry unit tests build repository-shaped scratch trees. In both cases
    the consuming build path is still checked against real bytes below; only
    the additional "and it is tracked" assertion is unavailable.
    """

    command = ["git", "-C", str(root), "ls-files", "-z"]
    try:
        completed = subprocess.run(command, check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    paths = {record.decode("utf-8") for record in completed.stdout.split(b"\0") if record}
    return paths or None


def validate_lock_consumption(
    root: Path, tracked: dict[str, str], selection: Selection | None = None
) -> list[dict[str, str]]:
    """Bind every declared native-lock row to a real consuming build path.

    A lock that merely exists is not consumption. Each active component's
    declared locks must be exactly the locks its rows here name, each row must
    point at a tracked repository file, and that file must carry the anchor the
    row claims. Anything else is refused with its own typed reason.
    """

    selection = SELECTED if selection is None else selection
    active = {
        component.component_id: component
        for component in selection.components
        if component.active
    }
    table = LOCK_CONSUMPTION_BY_PROFILE.get(selection.profile_id)
    if table is None:
        raise RegistryError(f"no native-lock consumption table for {selection.profile_id}")
    rows = [row for row in table if row.component_id in active]
    inactive_claim = sorted({row.component_id for row in table} - set(active))
    if inactive_claim:
        raise RegistryError(
            f"NATIVE_LOCK_CONSUMPTION_FOR_INACTIVE_COMPONENT: {inactive_claim}"
        )
    registered = registered_gradle_project_directories(root)
    repository_files = all_tracked_files(root)
    rendered: list[dict[str, str]] = []
    for component_id, component in sorted(active.items()):
        declared = tuple(component.native_locks)
        claimed = tuple(row.lock_path for row in rows if row.component_id == component_id)
        if sorted(claimed) != sorted(declared):
            raise RegistryError(
                f"NATIVE_LOCK_CLAIMED_BUT_NOT_CONSUMED: {component_id} declares "
                f"{list(declared)} but names consuming build paths for {list(claimed)}"
            )
    for row in sorted(rows, key=lambda item: (item.component_id, item.lock_path)):
        if row.consumer_kind not in CONSUMER_KINDS:
            raise RegistryError(f"unknown lock consumer kind: {row.consumer_kind}")
        candidate = root / row.consumer_path
        if candidate.is_symlink() or not candidate.is_file():
            raise RegistryError(
                f"NATIVE_LOCK_CONSUMER_PATH_ABSENT: {row.component_id}:{row.consumer_path}"
            )
        if repository_files is not None and row.consumer_path not in repository_files:
            raise RegistryError(
                f"NATIVE_LOCK_CONSUMER_PATH_UNTRACKED: {row.component_id}:{row.consumer_path}"
            )
        try:
            text = (root / row.consumer_path).read_text(encoding="utf-8")
        except OSError as error:
            raise RegistryError(
                f"NATIVE_LOCK_CONSUMER_PATH_UNREADABLE: {row.component_id}:{row.consumer_path}: {error}"
            ) from error
        if row.anchor not in text:
            raise RegistryError(
                f"NATIVE_LOCK_NOT_CONSUMED: {row.component_id} claims {row.lock_path} through "
                f"{row.consumer_path}, which does not contain {row.anchor!r}"
            )
        component_root = PurePosixPath(active[row.component_id].path).parent.as_posix()
        if row.consumer_kind in {GRADLE_RESOLVED_DEPENDENCY, GRADLE_REGISTERED_PROJECT}:
            if row.consumer_path != f"{component_root}/build.gradle.kts":
                raise RegistryError(
                    f"UNREGISTERED_BUILD_ROOT_DESCRIPTOR: {row.component_id} descriptor is not at its root"
                )
            if component_root not in registered:
                raise RegistryError(
                    f"UNREGISTERED_BUILD_ROOT_DESCRIPTOR: {component_root} is absent from {SETTINGS_PATH}"
                )
        if row.consumer_kind == GRADLE_RESOLVED_DEPENDENCY and _EXTERNAL_COORDINATE.search(text) is None:
            raise RegistryError(
                f"NATIVE_LOCK_NOT_CONSUMED: {row.component_id} declares no resolvable external coordinate"
            )
        if row.consumer_kind == GRADLE_BUILD_TREE_CONSUMER:
            owner = _owning_registered_project(row.consumer_path, registered)
            if owner is None:
                raise RegistryError(
                    f"UNREGISTERED_BUILD_ROOT_DESCRIPTOR: {row.consumer_path} is outside every "
                    f"registered Gradle project"
                )
        if row.component_id == "APP-VERIFIER" and row.lock_path == GRADLE_LOCK:
            validate_android_verifier_lock_consumption(root, repository_files)
        rendered.append(
            {
                "component_id": row.component_id,
                "lock_path": row.lock_path,
                "consumer_kind": row.consumer_kind,
                "consumer_path": row.consumer_path,
            }
        )
    return rendered


def validate_android_verifier_lock_consumption(root: Path, tracked: set[str] | None) -> None:
    paths = (ANDROID_VERIFIER_LOCK, ANDROID_VERIFIER_SETTINGS, ANDROID_APK_BUILD)
    for path in paths:
        candidate = root / path
        if candidate.is_symlink() or not candidate.is_file() or (tracked is not None and path not in tracked):
            raise RegistryError(f"NATIVE_LOCK_NOT_CONSUMED: APP-VERIFIER requires tracked {path}")
    apk_build = (root / ANDROID_APK_BUILD).read_text(encoding="utf-8").splitlines()
    settings = (root / ANDROID_VERIFIER_SETTINGS).read_text(encoding="utf-8")
    if (
        f'verifier="$root/{ANDROID_VERIFIER_DIR}"' not in apk_build
        or '"$gradle" "${build_args[@]}" --dependency-verification strict --project-dir "$verifier" :assembleDebug'
        not in apk_build
        or 'check(file("gradle/verification-metadata.xml").isFile)' not in settings
        or "gradle.startParameter.dependencyVerificationMode == DependencyVerificationMode.STRICT" not in settings
    ):
        raise RegistryError("NATIVE_LOCK_NOT_CONSUMED: APP-VERIFIER APK build must verify standalone Gradle dependencies")


def _owning_registered_project(path: str, registered: set[str]) -> str | None:
    candidates = [
        directory
        for directory in registered
        if path == directory or path.startswith(f"{directory}/")
    ]
    return max(candidates, key=len) if candidates else None


def validate_manifest(
    value: dict[str, object],
    component: Component,
    native_locks: set[str],
    selection: Selection | None = None,
) -> set[str]:
    selection = SELECTED if selection is None else selection
    expected_fields = {"schema_version", "component_id", "profile_id", "execution_overlays", "implementation_locks"}
    if set(value) != expected_fields:
        raise RegistryError(f"{component.path}: exact manifest fields changed")
    if value.get("schema_version") != 1 or isinstance(value.get("schema_version"), bool):
        raise RegistryError(f"{component.path}: schema_version must be integer 1")
    if value.get("profile_id") != selection.profile_id or value.get("component_id") != component.component_id:
        raise RegistryError(f"{component.path}: component/profile binding mismatch")
    if COMPONENT_ID.fullmatch(component.component_id) is None:
        raise RegistryError(f"invalid canonical component id: {component.component_id}")
    overlays = value.get("execution_overlays")
    locks = value.get("implementation_locks")
    if not isinstance(overlays, list) or not isinstance(locks, list):
        raise RegistryError(f"{component.path}: overlays and locks must be arrays")
    expected_overlays = [selection.overlay] if component.active else []
    if overlays != expected_overlays:
        raise RegistryError(f"{component.path}: activation/overlay mismatch")
    if component.active and not locks:
        raise RegistryError(f"{component.path}: active component requires a native lock")
    if not component.active and locks:
        raise RegistryError(f"{component.path}: inactive component locks must be empty")
    registered: list[str] = []
    for row in locks:
        if not isinstance(row, dict) or set(row) != {"path", "lock_kind"} or row.get("lock_kind") != "NATIVE_LOCK":
            raise RegistryError(f"{component.path}: invalid native-lock row")
        lock_path = normalized_path(row.get("path"))
        if lock_path not in native_locks or index_kind(lock_path, selection) != "NATIVE_LOCK":
            raise RegistryError(f"{component.path}: undeclared/shared-kind native lock: {lock_path}")
        registered.append(lock_path)
    if registered != sorted(set(registered)):
        raise RegistryError(f"{component.path}: native locks are not sorted unique")
    # Membership in the repository-wide discovered lock set and equality of the
    # global lock union are both permutation-invariant, so neither can see a
    # swap between two components that each register an individually valid
    # lock. Attribution is therefore decided only against the declaration.
    expected_locks = list(component.native_locks)
    if registered != expected_locks:
        raise RegistryError(
            f"{component.path}: native-lock attribution mismatch; "
            f"declared={expected_locks}, manifest={registered}"
        )
    return set(registered)


def scan_untracked_inputs(root: Path, tracked: set[str]) -> None:
    recursive_roots = [root / prefix[:-1] for prefix in RECURSIVE_ROOTS]
    root_manifest = root / "COMPONENT.yaml"
    manifest_candidates = [root_manifest] if root_manifest.exists() else []
    for search_root in recursive_roots:
        if search_root.exists():
            manifest_candidates.extend(search_root.rglob("COMPONENT.yaml"))
    for candidate in manifest_candidates:
        relative = candidate.relative_to(root).as_posix()
        if relative not in tracked:
            raise RegistryError(f"untracked component manifest: {relative}")
    for search_root in [root, *recursive_roots]:
        if not search_root.exists():
            continue
        iterator: Iterable[Path] = search_root.iterdir() if search_root == root else search_root.rglob("*")
        for candidate in iterator:
            try:
                relative = candidate.relative_to(root).as_posix()
            except ValueError:
                continue
            if candidate.is_file() and is_native_lock(relative) and relative not in tracked:
                raise RegistryError(f"untracked recognized native lock: {relative}")


def validate_not_applicable_owner_locks(root: Path, selection: Selection | None = None) -> list[dict[str, str]]:
    """Report the selection's not-applicable owner locks and refuse a fabricated one.

    An input this selection cannot produce is neither required nor quietly
    dropped: it is named here with the exact input it is missing, so its
    ABSENCE rejects no index of this selection while a file appearing at that
    owner path is refused instead of accepted as evidence.
    """

    selection = SELECTED if selection is None else selection
    rows: list[dict[str, str]] = []
    for owner in selection.not_applicable_owner_locks:
        if owner.path in selection.owner_paths:
            raise RegistryError(
                f"owner lock {owner.path} is both applicable and not applicable"
            )
        candidate = root / owner.path
        if candidate.exists() or candidate.is_symlink():
            raise RegistryError(
                f"NOT_APPLICABLE_OWNER_LOCK_FABRICATED: {owner.path} is not an input of "
                f"{selection.profile_id}; missing input {owner.missing_input}"
            )
        rows.append(
            {
                "path": owner.path,
                "schema_path": owner.schema_path,
                "applicability": "NOT_APPLICABLE",
                "missing_input": owner.missing_input,
                "reason": owner.reason,
            }
        )
    return rows


def validate_repository(
    root: Path,
    tracked: dict[str, str] | None = None,
    selection: Selection | None = None,
) -> dict[str, object]:
    selection = SELECTED if selection is None else selection
    components = selection.components
    if tuple(component.component_id for component in components) != tuple(sorted(component.component_id for component in components)):
        raise RegistryError("canonical component registry is not component-ID ordered")
    if len({component.component_id for component in components}) != len(components):
        raise RegistryError("canonical component registry repeats a component id")
    if len({component.path for component in components}) != len(components):
        raise RegistryError("canonical component registry repeats a component path")
    fixed_index_rows(selection)
    validate_declaration(selection)
    not_applicable = validate_not_applicable_owner_locks(root, selection)
    tracked = git_index(root, selection) if tracked is None else tracked
    require_tracked_regular(root, tracked, SCHEMA_PATH)
    common_schema = validate_common_schema(root / SCHEMA_PATH, selection)
    expected_manifests = {component.path for component in components}
    tracked_manifests = {path for path in tracked if path.endswith("/COMPONENT.yaml") or path == "COMPONENT.yaml"}
    if tracked_manifests != expected_manifests:
        missing = sorted(expected_manifests - tracked_manifests)
        unknown = sorted(tracked_manifests - expected_manifests)
        raise RegistryError(f"component manifest set mismatch; missing={missing}, unknown={unknown}")
    native_locks = {path for path in tracked if is_native_lock(path)}
    for path in native_locks:
        require_tracked_regular(root, tracked, path)
    registered: set[str] = set()
    for component in components:
        require_tracked_regular(root, tracked, component.path)
        value = load_jcs(root / component.path)
        validate_schema_instance(common_schema, value)
        registered.update(validate_manifest(value, component, native_locks, selection))
    if registered != native_locks:
        raise RegistryError(f"native-lock registration drift; missing={sorted(native_locks - registered)}, unknown={sorted(registered - native_locks)}")
    scan_untracked_inputs(root, set(tracked))
    return {
        "schema_version": 1,
        "profile_id": selection.profile_id,
        "execution_overlay": selection.overlay,
        "active_components": selection.active,
        "inactive_components": selection.inactive,
        "component_manifests": selection.total,
        "fixed_index_rows": selection.fixed_row_count,
        "native_locks": sorted(native_locks),
        "not_applicable_owner_locks": not_applicable,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        result = validate_repository(root)
        # The consuming build paths are a repository-wide fact, so they are
        # checked here rather than inside validate_repository: the sealed
        # content closure re-validates the registry over a mirror that
        # deliberately holds only registry inputs, and a check that cannot see
        # a build descriptor there must not pretend to have evaluated one.
        result["native_lock_consumption"] = validate_lock_consumption(
            root, git_index(root)
        )
    except (RegistryError, subprocess.CalledProcessError) as error:
        print(f"component registry error: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    if args.json:
        print(canonical_bytes(result).decode("utf-8"))
    else:
        print(
            f"Component registry OK for {result['profile_id']}: "
            f"{result['component_manifests']} manifests "
            f"({result['active_components']} active/{result['inactive_components']} inactive), "
            f"{result['fixed_index_rows']} fixed rows, {len(result['native_locks'])} native locks, "
            f"{len(result['native_lock_consumption'])} consuming build paths, "
            f"{len(result['not_applicable_owner_locks'])} not-applicable owner locks."
        )


if __name__ == "__main__":
    main()
