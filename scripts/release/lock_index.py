"""The release implementation-lock index.

The index is the seven owner implementation locks, their seven owner lock
schemas, the one common component-manifest schema and all 38 component
manifests -- 53 fixed rows before native-lock deduplication -- plus every
recognized tracked native lock, each with its exact file SHA-256 and kind.

This module validates an index and computes the exact required path set. It
does not write ``infra/platform/release/synthetic-e2e-v1-lock-index.json``:
the profile names BGOW-001.44 as that file's owner, and six of the seven
owner locks do not exist yet. Entry NX-09 records that.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

from . import canonical
from .artifact_set import EXECUTION_OVERLAY, PROFILE_ID
from .canonical import CanonicalError

INDEX_PATH = "infra/platform/release/synthetic-e2e-v1-lock-index.json"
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

OWNER_LOCK_ROW_EXACT_FIELDS = (
    "path",
    "schema_path",
    "producer_task",
    "release_acceptance_task",
    "lock_kind",
    "accepted_status",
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


def check_owner_lock_table() -> None:
    """Assert the owner-lock table shape and the 53-row fixed formula."""

    paths = [row["path"] for row in REQUIRED_OWNER_LOCKS]
    canonical.require_ascending_unique(paths, "required owner locks")
    schemas = [row["schema_path"] for row in REQUIRED_OWNER_LOCKS]
    if len(set(schemas)) != len(schemas):
        raise CanonicalError("required owner locks share an owner lock schema")
    for row in REQUIRED_OWNER_LOCKS:
        if set(row) != set(OWNER_LOCK_ROW_EXACT_FIELDS):
            raise CanonicalError(f"owner lock row {row.get('path')!r} has the wrong field set")
        if row["lock_kind"] != "OWNER_IMPLEMENTATION_LOCK":
            raise CanonicalError(f"owner lock row {row['path']!r} has the wrong kind")
    fixed = len(REQUIRED_OWNER_LOCKS) + len(schemas) + 1 + COMPONENT_MANIFEST_COUNT
    if fixed != FIXED_ROW_COUNT:
        raise CanonicalError(
            f"the fixed index formula yields {fixed} rows, the profile requires {FIXED_ROW_COUNT}"
        )
    if INDEX_PATH in set(paths) | set(schemas):
        raise CanonicalError("the index must exclude its own path from discovery")


check_owner_lock_table()


def fixed_rows(component_manifest_paths: list[str]) -> list[tuple[str, str]]:
    """Return the 53 fixed (path, kind) rows in path order."""

    if len(component_manifest_paths) != COMPONENT_MANIFEST_COUNT:
        raise CanonicalError(
            f"expected {COMPONENT_MANIFEST_COUNT} component manifests, got {len(component_manifest_paths)}"
        )
    rows = [(row["path"], "OWNER_IMPLEMENTATION_LOCK") for row in REQUIRED_OWNER_LOCKS]
    rows += [(row["schema_path"], "OWNER_LOCK_SCHEMA") for row in REQUIRED_OWNER_LOCKS]
    rows.append((COMPONENT_MANIFEST_SCHEMA_PATH, "COMPONENT_MANIFEST_SCHEMA"))
    rows += [(path, "COMPONENT_MANIFEST") for path in component_manifest_paths]
    rows.sort()
    if len({path for path, _ in rows}) != FIXED_ROW_COUNT:
        raise CanonicalError("the fixed index rows are not unique")
    return rows


def validate_lock_index(raw: bytes, *, repository_root: Path | None = None) -> dict[str, Any]:
    """Validate an index against the independently discovered repository bytes."""

    if len(raw) > INDEX_MAXIMUM_BYTES:
        raise CanonicalError(f"lock index exceeds {INDEX_MAXIMUM_BYTES} stored octets")
    value = canonical.load_canonical(raw, "lock index")
    obj = canonical.require_exact_fields(value, INDEX_EXACT_FIELDS, "lock index")
    canonical.require_const(obj["schema_version"], 1, "lock index.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "lock index.profile_id")
    canonical.require_const(
        obj["execution_overlay"], EXECUTION_OVERLAY, "lock index.execution_overlay"
    )
    base = REPOSITORY_ROOT if repository_root is None else repository_root
    versions_raw = (base / "baseline/versions.lock").read_bytes()
    canonical.require_const(
        obj["versions_lock_sha256"],
        canonical.sha256_hex(versions_raw),
        "lock index.versions_lock_sha256",
    )

    locks = obj["locks"]
    if not isinstance(locks, list) or len(locks) < FIXED_ROW_COUNT:
        raise CanonicalError(
            f"lock index.locks: expected at least the {FIXED_ROW_COUNT} fixed rows"
        )
    paths = []
    for index, row in enumerate(locks):
        label = f"lock index.locks[{index}]"
        entry = canonical.require_exact_fields(row, INDEX_ROW_EXACT_FIELDS, label)
        path = entry["path"]
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in path.split("/"):
            raise CanonicalError(f"{label}.path: not a safe repository-relative path")
        if path == INDEX_PATH:
            raise CanonicalError(f"{label}.path: the index may not index itself")
        canonical.require_bare_digest(entry["sha256"], f"{label}.sha256")
        if entry["lock_kind"] not in LOCK_KINDS:
            raise CanonicalError(f"{label}.lock_kind: {entry['lock_kind']!r} is not an allowed kind")
        paths.append(path)
    canonical.require_ascending_unique(paths, "lock index.locks")

    expected = expected_repository_rows(base)
    if locks != expected:
        declared = {(row["path"], row["lock_kind"], row["sha256"]) for row in locks}
        required = {(row["path"], row["lock_kind"], row["sha256"]) for row in expected}
        missing = sorted(required - declared)
        unknown = sorted(declared - required)
        raise CanonicalError(
            f"lock index: rows differ from repository discovery; missing={missing}, unknown={unknown}"
        )
    return obj


def expected_repository_rows(repository_root: Path | None = None) -> list[dict[str, str]]:
    """Derive path, kind and digest rows from the real component registry."""

    base = REPOSITORY_ROOT if repository_root is None else repository_root
    registry = _component_registry()
    try:
        result = registry.validate_repository(base)
        tracked = registry.git_index(base)
        rows = list(registry.fixed_index_rows())
    except Exception as error:
        raise CanonicalError(f"lock index: component registry rejected repository: {error}") from error
    rows.extend((path, "NATIVE_LOCK") for path in result["native_locks"])
    rows.sort()
    owner_by_path = {row["path"]: row for row in REQUIRED_OWNER_LOCKS}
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


def validate_owner_lock_contents(repository_root: Path, owner: dict[str, str]) -> dict[str, Any]:
    """Validate one owner lock's canonical bytes, committed schema and accepted state.

    This deliberately runs before an owner lock is admitted to the index.  A
    schema-valid shell with a zero digest or an unresolved marker is not an
    implementation lock and must never become trusted merely because it hashes.
    """

    path = owner["path"]
    schema_path = owner["schema_path"]
    raw = (repository_root / path).read_bytes()
    schema_raw = (repository_root / schema_path).read_bytes()
    try:
        schema = json.loads(schema_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CanonicalError(f"owner lock {path}: OWNER_SCHEMA_INVALID: {error}") from error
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
