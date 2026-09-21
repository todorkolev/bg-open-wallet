"""The release implementation-lock index.

The index formula is PROFILE-CONDITIONAL, because the applicable input set is
the set the selected profile can actually accept.

For an E2E-selected set it is the inherited one: the seven owner implementation
locks, their seven owner lock schemas, the one common component-manifest schema
and all 38 component manifests -- 53 fixed rows before native-lock
deduplication -- plus every recognized tracked native lock.

For a FULL-selected set DEC-030 clause 6 caps iOS at web rendering over
IOSWalletCore, so no simulator, archive, install or Apple-signed artefact
exists to qualify and Apple development signing is an explicitly
not-applicable input naming the input it lacks. The applicable set is the
remaining six owner locks at their inherited owner paths, each paired with
exactly one schema, the one common component-manifest schema and all 39
effective component manifests -- 52 fixed rows -- plus every recognized tracked
native lock. The inherited seven-owner shape would yield 54 rows over 39
manifests, and the canonical profile states it only "when the inherited
seven-owner lock index applies", which under FULL it does not.

This module validates an index and computes the exact required path set. It
writes no index instance: the profile names BGOW-001.44 as the E2E index
owner, and the owner locks do not exist yet. Entry NX-09 records that.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

from dataclasses import dataclass

from . import canonical
from .artifact_set import (
    EXECUTION_OVERLAY,
    FULL_EXECUTION_OVERLAY,
    FULL_PROFILE_ID,
    PROFILE_ID,
)
from .canonical import CanonicalError

INDEX_PATH = "infra/platform/release/synthetic-e2e-v1-lock-index.json"
FULL_INDEX_PATH = "infra/platform/release/synthetic-full-v1-lock-index.json"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
INDEX_OWNER_TASK = "BGOW-001.44"
INDEX_MAXIMUM_BYTES = 1048576
INDEX_MEDIA_TYPE = "application/vnd.bg-open-wallet.implementation-lock-index.v1+jcs"

INDEX_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "execution_overlay",
    "versions_lock_sha256",
    "locks",
)
INDEX_ROW_EXACT_FIELDS = ("path", "sha256", "lock_kind")

LOCK_KINDS = (
    "OWNER_IMPLEMENTATION_LOCK",
    "OWNER_LOCK_SCHEMA",
    "COMPONENT_MANIFEST_SCHEMA",
    "COMPONENT_MANIFEST",
    "NATIVE_LOCK",
)
# Classification precedence: the first kind that applies wins, which is why an
# owner-lock path is never also discovered as a native lock.
CLASSIFICATION_PRECEDENCE = LOCK_KINDS

COMPONENT_MANIFEST_SCHEMA_PATH = (
    "packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json"
)
FIXED_ROW_COUNT = 53
COMPONENT_MANIFEST_COUNT = 38
FULL_FIXED_ROW_COUNT = 52
FULL_COMPONENT_MANIFEST_COUNT = 39
# The count the canonical profile states for the case where all seven
# inherited owner locks ARE accepted over the FULL component set. It is a
# conditional clause, not this selection's formula.
FULL_INHERITED_SEVEN_OWNER_ROW_COUNT = 54

OWNER_LOCK_ROW_EXACT_FIELDS = (
    "path",
    "schema_path",
    "producer_task",
    "release_acceptance_task",
    "lock_kind",
    "accepted_status",
)
# A FULL owner row keeps ``producer_task`` equal to its paired schema's
# ``owner_task`` and binds release acceptance separately. Toolchains is
# accepted by two tasks, so the FULL field is a task LIST rather than the
# parent's single value; every other field keeps the inherited shape.
FULL_OWNER_LOCK_ROW_EXACT_FIELDS = (
    "path",
    "schema_path",
    "producer_task",
    "release_acceptance_tasks",
    "lock_kind",
    "accepted_status",
)
NOT_APPLICABLE_OWNER_LOCK_ROW_EXACT_FIELDS = (
    "path",
    "schema_path",
    "applicability",
    "missing_input",
    "reason",
)

REQUIRED_OWNER_LOCKS: tuple[dict[str, str], ...] = (
    {
        "path": "infra/key-management/locks/synthetic-key-provider-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json",
        "producer_task": "BGOW-001.22",
        "release_acceptance_task": "BGOW-001.22",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_KEY_PROVIDER_INPUT",
    },
    {
        "path": "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json",
        "producer_task": "BGOW-001.50",
        "release_acceptance_task": "BGOW-001.50",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_RELEASE_RUN_CONTEXT",
    },
    {
        "path": "infra/platform/local/locks/synthetic-run-transport-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
        "producer_task": "BGOW-001.05",
        "release_acceptance_task": "BGOW-001.05",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_TRANSPORT_INPUT",
    },
    {
        "path": "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json",
        "producer_task": "BGOW-001.48",
        "release_acceptance_task": "BGOW-001.48",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_QUALIFICATION_INPUT",
    },
    {
        "path": "integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json",
        "producer_task": "BGOW-001.49",
        "release_acceptance_task": "BGOW-001.49",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_QUALIFICATION_INPUT",
    },
    {
        "path": "scripts/build/toolchains.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/toolchains.schema.json",
        "producer_task": "BGOW-001.02",
        "release_acceptance_task": "BGOW-001.02",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_FOUNDATION_INPUT",
    },
    {
        "path": "scripts/release/supply-chain/trivy-trust-lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/trivy-trust-lock.schema.json",
        "producer_task": "BGOW-001.04",
        "release_acceptance_task": "BGOW-001.44",
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_RELEASE_TRUST_INPUT",
    },
)


FULL_REQUIRED_OWNER_LOCKS: tuple[dict[str, Any], ...] = (
    {
        "path": "infra/key-management/locks/synthetic-key-provider-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json",
        "producer_task": "BGOW-001.22",
        "release_acceptance_tasks": ["BGOW-001.85"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_KEY_PROVIDER_INPUT",
    },
    {
        "path": "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-release-run-context-full-v1.schema.json",
        "producer_task": "BGOW-001.128",
        "release_acceptance_tasks": ["BGOW-001.128"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_RELEASE_RUN_CONTEXT",
    },
    {
        "path": "infra/platform/local/locks/synthetic-run-transport-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
        "producer_task": "BGOW-001.05",
        "release_acceptance_tasks": ["BGOW-001.85"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_TRANSPORT_INPUT",
    },
    {
        "path": "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/android-qualification-full-v1.schema.json",
        "producer_task": "BGOW-001.142",
        "release_acceptance_tasks": ["BGOW-001.142"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_QUALIFICATION_INPUT",
    },
    {
        "path": "scripts/build/toolchains.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/toolchains.schema.json",
        "producer_task": "BGOW-001.02",
        "release_acceptance_tasks": ["BGOW-001.02", "BGOW-001.82"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_FOUNDATION_INPUT",
    },
    {
        "path": "scripts/release/supply-chain/trivy-trust-lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/trivy-trust-lock.schema.json",
        "producer_task": "BGOW-001.04",
        "release_acceptance_tasks": ["BGOW-001.149"],
        "lock_kind": "OWNER_IMPLEMENTATION_LOCK",
        "accepted_status": "ACCEPTED_RELEASE_TRUST_INPUT",
    },
)

FULL_NOT_APPLICABLE_OWNER_LOCKS: tuple[dict[str, str], ...] = (
    {
        "path": "integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json",
        "schema_path": "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json",
        "applicability": "NOT_APPLICABLE",
        "missing_input": "APPLE_DEVELOPMENT_SIGNING_IDENTITY_AND_QUALIFIED_MACOS_RUNNER_OUTPUT",
        "reason": "DEC_030_IOS_CEILING_IS_WEB_RENDERING_OVER_IOSWalletCore_WITH_NO_SIMULATOR_ARCHIVE_DEVICE_OR_PLATFORM_CLAIM",
    },
)


@dataclass(frozen=True)
class LockIndexProfile:
    """One explicitly selected lock-index input set and its fixed formula."""

    profile_id: str
    execution_overlay: str
    index_path: str
    owner_locks: tuple[dict[str, Any], ...]
    owner_row_fields: tuple[str, ...]
    not_applicable_owner_locks: tuple[dict[str, str], ...]
    component_manifest_count: int
    registry_selection_profile_id: str

    @property
    def fixed_row_count(self) -> int:
        return 2 * len(self.owner_locks) + 1 + self.component_manifest_count

    @property
    def acceptance_tasks(self) -> dict[str, tuple[str, ...]]:
        field = (
            "release_acceptance_tasks"
            if "release_acceptance_tasks" in self.owner_row_fields
            else "release_acceptance_task"
        )
        result: dict[str, tuple[str, ...]] = {}
        for row in self.owner_locks:
            value = row[field]
            result[row["path"]] = tuple(value) if isinstance(value, list) else (value,)
        return result


E2E_LOCK_INDEX = LockIndexProfile(
    PROFILE_ID,
    EXECUTION_OVERLAY,
    INDEX_PATH,
    REQUIRED_OWNER_LOCKS,
    OWNER_LOCK_ROW_EXACT_FIELDS,
    (),
    COMPONENT_MANIFEST_COUNT,
    PROFILE_ID,
)
FULL_LOCK_INDEX = LockIndexProfile(
    FULL_PROFILE_ID,
    FULL_EXECUTION_OVERLAY,
    FULL_INDEX_PATH,
    FULL_REQUIRED_OWNER_LOCKS,
    FULL_OWNER_LOCK_ROW_EXACT_FIELDS,
    FULL_NOT_APPLICABLE_OWNER_LOCKS,
    FULL_COMPONENT_MANIFEST_COUNT,
    FULL_PROFILE_ID,
)
LOCK_INDEX_PROFILES = {
    E2E_LOCK_INDEX.profile_id: E2E_LOCK_INDEX,
    FULL_LOCK_INDEX.profile_id: FULL_LOCK_INDEX,
}
# The explicit build/deployment selection, mirroring the component registry.
SELECTED_LOCK_INDEX = FULL_LOCK_INDEX


def check_owner_lock_table(profile: LockIndexProfile | None = None) -> None:
    """Assert one selection's owner-lock table shape and its fixed formula."""

    profile = E2E_LOCK_INDEX if profile is None else profile
    paths = [row["path"] for row in profile.owner_locks]
    canonical.require_ascending_unique(paths, "required owner locks")
    schemas = [row["schema_path"] for row in profile.owner_locks]
    if len(set(schemas)) != len(schemas):
        raise CanonicalError("required owner locks share an owner lock schema")
    for row in profile.owner_locks:
        if set(row) != set(profile.owner_row_fields):
            raise CanonicalError(f"owner lock row {row.get('path')!r} has the wrong field set")
        if row["lock_kind"] != "OWNER_IMPLEMENTATION_LOCK":
            raise CanonicalError(f"owner lock row {row['path']!r} has the wrong kind")
    for row in profile.not_applicable_owner_locks:
        if set(row) != set(NOT_APPLICABLE_OWNER_LOCK_ROW_EXACT_FIELDS):
            raise CanonicalError(
                f"not-applicable owner lock row {row.get('path')!r} has the wrong field set"
            )
        if row["applicability"] != "NOT_APPLICABLE" or not row["missing_input"]:
            raise CanonicalError(
                f"not-applicable owner lock row {row['path']!r} does not name its missing input"
            )
        if row["path"] in set(paths):
            raise CanonicalError(
                f"owner lock {row['path']!r} is both applicable and not applicable"
            )
    fixed = len(profile.owner_locks) + len(schemas) + 1 + profile.component_manifest_count
    if fixed != profile.fixed_row_count:
        raise CanonicalError(
            f"the fixed index formula yields {fixed} rows, {profile.profile_id} requires "
            f"{profile.fixed_row_count}"
        )
    if profile.index_path in set(paths) | set(schemas):
        raise CanonicalError("the index must exclude its own path from discovery")


check_owner_lock_table(E2E_LOCK_INDEX)
check_owner_lock_table(FULL_LOCK_INDEX)
if E2E_LOCK_INDEX.fixed_row_count != FIXED_ROW_COUNT:
    raise CanonicalError("the inherited fixed index row count drifted")
if FULL_LOCK_INDEX.fixed_row_count != FULL_FIXED_ROW_COUNT:
    raise CanonicalError("the FULL fixed index row count drifted")
if (
    2 * len(REQUIRED_OWNER_LOCKS) + 1 + FULL_COMPONENT_MANIFEST_COUNT
    != FULL_INHERITED_SEVEN_OWNER_ROW_COUNT
):
    raise CanonicalError("the conditional seven-owner FULL row count drifted")


def fixed_rows(
    component_manifest_paths: list[str], profile: LockIndexProfile | None = None
) -> list[tuple[str, str]]:
    """Return the selection's fixed (path, kind) rows in path order."""

    profile = E2E_LOCK_INDEX if profile is None else profile
    if len(component_manifest_paths) != profile.component_manifest_count:
        raise CanonicalError(
            f"expected {profile.component_manifest_count} component manifests, "
            f"got {len(component_manifest_paths)}"
        )
    rows = [(row["path"], "OWNER_IMPLEMENTATION_LOCK") for row in profile.owner_locks]
    rows += [(row["schema_path"], "OWNER_LOCK_SCHEMA") for row in profile.owner_locks]
    rows.append((COMPONENT_MANIFEST_SCHEMA_PATH, "COMPONENT_MANIFEST_SCHEMA"))
    rows += [(path, "COMPONENT_MANIFEST") for path in component_manifest_paths]
    rows.sort()
    if len({path for path, _ in rows}) != profile.fixed_row_count:
        raise CanonicalError("the fixed index rows are not unique")
    return rows


def validate_lock_index(
    raw: bytes,
    *,
    repository_root: Path | None = None,
    profile: LockIndexProfile | None = None,
) -> dict[str, Any]:
    """Validate an index against the independently discovered repository bytes."""

    profile = E2E_LOCK_INDEX if profile is None else profile
    if len(raw) > INDEX_MAXIMUM_BYTES:
        raise CanonicalError(f"lock index exceeds {INDEX_MAXIMUM_BYTES} stored octets")
    value = canonical.load_canonical(raw, "lock index")
    obj = canonical.require_exact_fields(value, INDEX_EXACT_FIELDS, "lock index")
    canonical.require_const(obj["schema_version"], 1, "lock index.schema_version")
    canonical.require_const(obj["profile_id"], profile.profile_id, "lock index.profile_id")
    canonical.require_const(
        obj["execution_overlay"], profile.execution_overlay, "lock index.execution_overlay"
    )
    base = REPOSITORY_ROOT if repository_root is None else repository_root
    versions_raw = (base / "baseline/versions.lock").read_bytes()
    canonical.require_const(
        obj["versions_lock_sha256"],
        canonical.sha256_hex(versions_raw),
        "lock index.versions_lock_sha256",
    )

    locks = obj["locks"]
    if not isinstance(locks, list) or len(locks) < profile.fixed_row_count:
        raise CanonicalError(
            f"lock index.locks: expected at least the {profile.fixed_row_count} fixed rows"
        )
    paths = []
    for index, row in enumerate(locks):
        label = f"lock index.locks[{index}]"
        entry = canonical.require_exact_fields(row, INDEX_ROW_EXACT_FIELDS, label)
        path = entry["path"]
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in path.split("/"):
            raise CanonicalError(f"{label}.path: not a safe repository-relative path")
        if path == profile.index_path:
            raise CanonicalError(f"{label}.path: the index may not index itself")
        canonical.require_bare_digest(entry["sha256"], f"{label}.sha256")
        if entry["lock_kind"] not in LOCK_KINDS:
            raise CanonicalError(f"{label}.lock_kind: {entry['lock_kind']!r} is not an allowed kind")
        paths.append(path)
    canonical.require_ascending_unique(paths, "lock index.locks")

    expected = expected_repository_rows(base, profile)
    if locks != expected:
        declared = {(row["path"], row["lock_kind"], row["sha256"]) for row in locks}
        required = {(row["path"], row["lock_kind"], row["sha256"]) for row in expected}
        missing = sorted(required - declared)
        unknown = sorted(declared - required)
        raise CanonicalError(
            f"lock index: rows differ from repository discovery; missing={missing}, unknown={unknown}"
        )
    return obj


def expected_repository_rows(
    repository_root: Path | None = None, profile: LockIndexProfile | None = None
) -> list[dict[str, str]]:
    """Derive path, kind and digest rows from the real component registry."""

    profile = E2E_LOCK_INDEX if profile is None else profile
    base = REPOSITORY_ROOT if repository_root is None else repository_root
    registry = _component_registry()
    selection = registry.SELECTIONS[profile.registry_selection_profile_id]
    try:
        result = registry.validate_repository(base, selection=selection)
        tracked = registry.git_index(base, selection)
        rows = list(registry.fixed_index_rows(selection))
    except Exception as error:
        raise CanonicalError(f"lock index: component registry rejected repository: {error}") from error
    if len(rows) != profile.fixed_row_count:
        raise CanonicalError(
            f"lock index: the registry produced {len(rows)} fixed rows, "
            f"{profile.profile_id} requires {profile.fixed_row_count}"
        )
    rows.extend((path, "NATIVE_LOCK") for path in result["native_locks"])
    rows.sort()
    owner_by_path = {row["path"]: row for row in profile.owner_locks}
    rendered: list[dict[str, str]] = []
    for path, kind in rows:
        if path not in tracked:
            raise CanonicalError(f"lock index: required tracked input is absent: {path}")
        candidate = base / path
        if not candidate.is_file() or candidate.is_symlink():
            raise CanonicalError(f"lock index: input is not a regular file: {path}")
        # Repository state cannot exempt an owner lock from content admission:
        # tracked bytes in an unborn repository are no less candidate-controlled
        # than the same bytes after the first commit.
        if path in owner_by_path:
            validate_owner_lock_contents(base, owner_by_path[path])
        rendered.append(
            {"path": path, "sha256": canonical.sha256_hex(candidate.read_bytes()), "lock_kind": kind}
        )
    return rendered

_ZERO_DIGEST = re.compile(r"^(?:sha256:)?0{64}$")
_UNRESOLVED = re.compile(r"(?:^|[-_ ])(?:pending|placeholder|todo|tbd|unresolved)(?:$|[-_ ])", re.I)


def validate_owner_lock_contents(repository_root: Path, owner: dict[str, Any]) -> dict[str, Any]:
    """Validate one owner lock's canonical bytes, committed schema and accepted state.

    This deliberately runs before an owner lock is admitted to the index.  A
    schema-valid shell with a zero digest or an unresolved marker is not an
    implementation lock and must never become trusted merely because it hashes.
    """

    path = owner["path"]
    schema_path = owner["schema_path"]
    schema_raw = (repository_root / schema_path).read_bytes()
    try:
        schema = json.loads(schema_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CanonicalError(f"owner lock {path}: OWNER_SCHEMA_INVALID: {error}") from error
    # The producer is DERIVED from the paired schema rather than retyped, and
    # the derivation runs BEFORE the lock bytes are read: a row that claims a
    # producer the committed schema does not own is refused before any of its
    # bytes can be admitted.
    schema_owner = schema.get("properties", {}).get("owner_task", {}).get("const")
    if schema_owner != owner["producer_task"]:
        raise CanonicalError(
            f"owner lock {path}: OWNER_PRODUCER_TASK_MISMATCH: row claims "
            f"{owner['producer_task']}, schema {schema_path} owns {schema_owner}"
        )
    raw = (repository_root / path).read_bytes()
    maximum = schema.get("x-bgow-maximum-bytes")
    if isinstance(maximum, int) and len(raw) > maximum:
        raise CanonicalError(f"owner lock {path}: OWNER_LOCK_SIZE_EXCEEDED")
    try:
        value = canonical.load_canonical(raw, f"owner lock {path}")
        if path == "scripts/release/supply-chain/trivy-trust-lock.json":
            from .supply_chain import validate_trivy_trust_lock

            value = validate_trivy_trust_lock(raw, repository_root)
        else:
            _component_registry().validate_schema_instance(schema, value)
    except Exception as error:
        raise CanonicalError(f"owner lock {path}: OWNER_SCHEMA_REJECTED: {error}") from error
    if not isinstance(value, dict):
        raise CanonicalError(f"owner lock {path}: OWNER_SCHEMA_REJECTED: root is not an object")
    if value.get("status") != owner["accepted_status"]:
        raise CanonicalError(
            f"owner lock {path}: OWNER_STATUS_NOT_ACCEPTED: expected {owner['accepted_status']}"
        )
    _reject_unresolved_owner_value(value, path, "$")
    return value


def _reject_unresolved_owner_value(value: Any, path: str, location: str) -> None:
    if isinstance(value, dict):
        for name, child in value.items():
            _reject_unresolved_owner_value(child, path, f"{location}.{name}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_unresolved_owner_value(child, path, f"{location}[{index}]")
    elif isinstance(value, str):
        if _ZERO_DIGEST.fullmatch(value):
            raise CanonicalError(f"owner lock {path}: OWNER_ZERO_DIGEST at {location}")
        if _UNRESOLVED.search(value):
            raise CanonicalError(f"owner lock {path}: OWNER_UNRESOLVED_VALUE at {location}")


def _component_registry() -> Any:
    path = REPOSITORY_ROOT / "scripts/build/component_registry.py"
    spec = importlib.util.spec_from_file_location("_bgow_component_registry", path)
    if spec is None or spec.loader is None:
        raise CanonicalError("lock index: cannot load the component registry")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
