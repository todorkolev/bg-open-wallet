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
# The build/deployment profile selection. baseline/test-profiles declares
# `select_at: BUILD_AND_DEPLOYMENT` with `runtime_fallback: PROHIBITED`, so this
# is a build-time constant and NOT something read back out of a manifest: a
# manifest cannot select the profile it is then validated against. This build
# still selects the parent profile; BGOW-001.81 owns moving it, together with
# the registry topology that move implies.
SELECTED_PROFILE_ID = PROFILE_ID
SELECTED_OVERLAY = OVERLAY
SCHEMA_PATH = "packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json"
SCHEMA_SHA256 = "2df1bbb9ef2dba6503cf40e1ab51a642c2e724e4027854a5779df6f12c29d416"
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
NPM_LOCK = "package-lock.json"
PYTHON_LOCK = "scripts/build/requirements.lock"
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
COMPONENTS = (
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
    Component("APP-SELFCARE", "apps/selfcare-portal/COMPONENT.yaml", True, (NPM_LOCK,)),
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

OWNER_LOCKS = (
    ("infra/key-management/locks/synthetic-key-provider-v1.lock.json", "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json"),
    ("infra/platform/local/locks/synthetic-release-run-context-v1.lock.json", "packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json"),
    ("infra/platform/local/locks/synthetic-run-transport-v1.lock.json", "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"),
    ("integration/mobile/android-qualification/locks/android-qualification-v1.lock.json", "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json"),
    ("integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json", "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json"),
    ("scripts/build/toolchains.lock.json", "packages/contracts/generated/implementation-locks/toolchains.schema.json"),
    ("scripts/release/supply-chain/trivy-trust-lock.json", "packages/contracts/generated/implementation-locks/trivy-trust-lock.schema.json"),
)
OWNER_PATHS = {row[0] for row in OWNER_LOCKS}
OWNER_SCHEMAS = {row[1] for row in OWNER_LOCKS}


class RegistryError(ValueError):
    pass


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


def validate_common_schema(path: Path) -> dict[str, object]:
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
        == {"const": SELECTED_PROFILE_ID, "type": "string"}
    ]
    if len(selected) != 1:
        raise RegistryError("component manifest schema selected-profile branch drift")
    if selected[0]["properties"].get("execution_overlays", {}).get("items") != {
        "const": SELECTED_OVERLAY,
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
    if path in OWNER_PATHS or any(path == prefix[:-1] or path.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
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


def index_kind(path: str) -> str | None:
    if path in OWNER_PATHS:
        return "OWNER_IMPLEMENTATION_LOCK"
    if path in OWNER_SCHEMAS:
        return "OWNER_LOCK_SCHEMA"
    if path == SCHEMA_PATH:
        return "COMPONENT_MANIFEST_SCHEMA"
    if path in {component.path for component in COMPONENTS}:
        return "COMPONENT_MANIFEST"
    if is_native_lock(path):
        return "NATIVE_LOCK"
    return None


def fixed_index_rows() -> list[tuple[str, str]]:
    rows = [(path, "OWNER_IMPLEMENTATION_LOCK") for path, _ in OWNER_LOCKS]
    rows.extend((schema, "OWNER_LOCK_SCHEMA") for _, schema in OWNER_LOCKS)
    rows.append((SCHEMA_PATH, "COMPONENT_MANIFEST_SCHEMA"))
    rows.extend((component.path, "COMPONENT_MANIFEST") for component in COMPONENTS)
    rows.sort()
    if len(rows) != 53 or len({path for path, _ in rows}) != 53:
        raise RegistryError("fixed implementation-lock registry is not exactly 53 unique rows")
    if any(index_kind(path) != kind for path, kind in rows):
        raise RegistryError("fixed implementation-lock classification precedence drift")
    return rows


def git_index(root: Path) -> dict[str, str]:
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
        if index_kind(path) is None:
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


def expected_manifest(component: Component) -> dict[str, object]:
    """Render the exact manifest that the declared registration authorizes."""

    return {
        "schema_version": 1,
        "component_id": component.component_id,
        "profile_id": SELECTED_PROFILE_ID,
        "execution_overlays": [SELECTED_OVERLAY] if component.active else [],
        "implementation_locks": [
            {"path": path, "lock_kind": "NATIVE_LOCK"} for path in component.native_locks
        ],
    }


def validate_declaration() -> set[str]:
    """Validate the manifest-independent per-component native-lock mapping.

    This inspects only the repository-owned COMPONENTS declaration. It reads no
    manifest, so a manifest cannot influence the mapping it is checked against.
    """

    declared: set[str] = set()
    for component in COMPONENTS:
        locks = list(component.native_locks)
        if locks != sorted(set(locks)):
            raise RegistryError(f"{component.path}: declared native locks are not sorted unique")
        for path in locks:
            normalized_path(path)
            if index_kind(path) != "NATIVE_LOCK":
                raise RegistryError(f"{component.path}: declared native lock has a shared kind: {path}")
        if component.active and not locks:
            raise RegistryError(f"{component.path}: active component declares no native lock")
        if not component.active and locks:
            raise RegistryError(f"{component.path}: inactive component must declare no native lock")
        declared.update(locks)
    return declared


def validate_manifest(value: dict[str, object], component: Component, native_locks: set[str]) -> set[str]:
    expected_fields = {"schema_version", "component_id", "profile_id", "execution_overlays", "implementation_locks"}
    if set(value) != expected_fields:
        raise RegistryError(f"{component.path}: exact manifest fields changed")
    if value.get("schema_version") != 1 or isinstance(value.get("schema_version"), bool):
        raise RegistryError(f"{component.path}: schema_version must be integer 1")
    if value.get("profile_id") != SELECTED_PROFILE_ID or value.get("component_id") != component.component_id:
        raise RegistryError(f"{component.path}: component/profile binding mismatch")
    if COMPONENT_ID.fullmatch(component.component_id) is None:
        raise RegistryError(f"invalid canonical component id: {component.component_id}")
    overlays = value.get("execution_overlays")
    locks = value.get("implementation_locks")
    if not isinstance(overlays, list) or not isinstance(locks, list):
        raise RegistryError(f"{component.path}: overlays and locks must be arrays")
    expected_overlays = [SELECTED_OVERLAY] if component.active else []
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
        if lock_path not in native_locks or index_kind(lock_path) != "NATIVE_LOCK":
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


def validate_repository(root: Path, tracked: dict[str, str] | None = None) -> dict[str, object]:
    if len(COMPONENTS) != 38 or sum(component.active for component in COMPONENTS) != 29:
        raise RegistryError("canonical component registry cardinality drift")
    if tuple(component.component_id for component in COMPONENTS) != tuple(sorted(component.component_id for component in COMPONENTS)):
        raise RegistryError("canonical component registry is not component-ID ordered")
    fixed_index_rows()
    validate_declaration()
    tracked = git_index(root) if tracked is None else tracked
    require_tracked_regular(root, tracked, SCHEMA_PATH)
    common_schema = validate_common_schema(root / SCHEMA_PATH)
    expected_manifests = {component.path for component in COMPONENTS}
    tracked_manifests = {path for path in tracked if path.endswith("/COMPONENT.yaml") or path == "COMPONENT.yaml"}
    if tracked_manifests != expected_manifests:
        missing = sorted(expected_manifests - tracked_manifests)
        unknown = sorted(tracked_manifests - expected_manifests)
        raise RegistryError(f"component manifest set mismatch; missing={missing}, unknown={unknown}")
    native_locks = {path for path in tracked if is_native_lock(path)}
    for path in native_locks:
        require_tracked_regular(root, tracked, path)
    registered: set[str] = set()
    for component in COMPONENTS:
        require_tracked_regular(root, tracked, component.path)
        value = load_jcs(root / component.path)
        validate_schema_instance(common_schema, value)
        registered.update(validate_manifest(value, component, native_locks))
    if registered != native_locks:
        raise RegistryError(f"native-lock registration drift; missing={sorted(native_locks - registered)}, unknown={sorted(registered - native_locks)}")
    scan_untracked_inputs(root, set(tracked))
    return {
        "schema_version": 1,
        "profile_id": SELECTED_PROFILE_ID,
        "active_components": 29,
        "inactive_components": 9,
        "component_manifests": 38,
        "fixed_index_rows": 53,
        "native_locks": sorted(native_locks),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = validate_repository(args.root.resolve())
    except (RegistryError, subprocess.CalledProcessError) as error:
        print(f"component registry error: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    if args.json:
        print(canonical_bytes(result).decode("utf-8"))
    else:
        print(f"Component registry OK: 38 manifests (29 active/9 inactive), 53 fixed rows, {len(result['native_locks'])} native locks.")


if __name__ == "__main__":
    main()
