"""Repository-enforced regressions for the BGOW-001.04 release tooling.

``verify-foundation.sh`` runs ``unittest discover -s scripts/build -p 'test_*.py'``,
so everything here runs inside ``make verify`` without changing that script's
required-input list. That is the only reason this module lives under
``scripts/build`` rather than beside the code it exercises: without it the
task's Definition of Done would have nothing to attach to, because the Makefile
and the verification script are outside this task's declared paths.

The module carries five separable obligations, one per class.

1. ``CanonicalizerOracleTests`` -- the package's RFC 8785 implementation must
   agree byte for byte with ``scripts/contracts/foundation.py``, the
   repository's own canonical serializer, including on inputs where the common
   ``json.dumps(sort_keys=True)`` shortcut and JCS disagree.
2. ``ProfileDriftTests`` -- every literal transcribed into the package must
   still equal what ``baseline/test-profiles/onboarding-synthetic-v1.yaml``
   says. A transcription that drifts from its canonical source fails here.
3. ``PositiveFixtureTests`` -- the committed positive fixtures validate.
4. ``NegativeFixtureTests`` -- every committed negative fixture is rejected,
   and the registry that names them must cover the fixture directory exactly.
   A fixture deleted, added or silently repaired fails rather than passes.
5. ``NotExecutableRecordTests`` -- the committed record of what this gate could
   not execute names a real producing task for every entry.

These tests read committed bytes and committed fixtures. They open no socket.
The lock-index regression creates an isolated temporary Git index because the
production validator intentionally derives tracked inputs through the real
component registry; it never changes the live worktree.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import ctypes
import ctypes.util
import gzip
import hashlib
import io
import inspect
import json
import functools
import gc
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unicodedata
import zipfile
from pathlib import Path
from typing import Any, Callable, Mapping
from unittest import mock

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts"))
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "contracts"))

import foundation  # noqa: E402  (path is prepared immediately above)
import component_registry  # noqa: E402
import yaml  # noqa: E402

from release import archives  # noqa: E402
from release import ac1_properties  # noqa: E402
from release import artifact_set as artifact_set_module  # noqa: E402
from release import canonical  # noqa: E402
from release import crypto as release_crypto  # noqa: E402
from release import cut_record  # noqa: E402
from release import evidence  # noqa: E402
from release import lock_index  # noqa: E402
from release import mobile_assessment  # noqa: E402
from release import oci  # noqa: E402
from release import publication  # noqa: E402
from release import release_identity as identity_module  # noqa: E402
from release import security_exit  # noqa: E402
from release import supply_chain  # noqa: E402
from release import trust_capsule  # noqa: E402
from release.canonical import CanonicalError  # noqa: E402

SUPPLY_CHAIN_WORKFLOW = REPOSITORY_ROOT / ".github/workflows/supply-chain.yml"
IMPLEMENTATION_WORKFLOW = REPOSITORY_ROOT / ".github/workflows/implementation.yml"
WORKFLOW_DIRECTORY = REPOSITORY_ROOT / ".github/workflows"

FIXTURES = REPOSITORY_ROOT / "infra/platform/release/fixtures"
RECORD = REPOSITORY_ROOT / "scripts/release/NOT-EXECUTABLE-AT-THIS-GATE.md"
SECURITY_EXIT_RECORD = REPOSITORY_ROOT / "scripts/release/SECURITY-EXIT.json"
MACHINE_PROFILE = REPOSITORY_ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
FULL_MACHINE_PROFILE = REPOSITORY_ROOT / "baseline/test-profiles/synthetic-full-v1.yaml"
BACKLOG_TASKS = REPOSITORY_ROOT / "backlog/tasks"
CONTRACT_VECTORS = (
    REPOSITORY_ROOT
    / "packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json"
)

# The repository's own owner-task pattern, as scripts/contracts/foundation.py
# OWNER_TASK_RE and full_control_specs._TASK_ID already spell it. Two digits was
# a narrower restatement that predates the three-digit ordinals now in the
# backlog; every use below still additionally requires the id to be a real
# Backlog.md task.
TASK_ID = re.compile(r"\ABGOW-\d{3}\.\d{2,3}\Z")
CRITERION = re.compile(r"\AAC#[1-8]\Z")
ENTRY_ID = re.compile(r"\ANX-\d{2}\Z")
NOT_EXECUTABLE_TABLE_SHA256 = (
    "9910875c2c6a3fb3e5f619d1d0fda53e1d6c7e88eac9f3c6529c24a247f2719f"
)
PINNED_AC1_LEDGER_SHA256 = "9210a5fee93ec316936a3391324a0278d16ffd96f0049e4c481cfc42a8d68ad6"
PINNED_AC1_PROPERTY_IDS = frozenset(
    """
OCI_MANIFEST_MEDIA_TYPE
OCI_MANIFEST_SCHEMA_VERSION
OCI_MANIFEST_EXACT_MEMBERS
OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES
OCI_DIGEST_ONLY_RESOLUTION
OCI_DESCRIPTOR_EXACT_FIELDS
OCI_DESCRIPTOR_DIGEST_FORM
OCI_DESCRIPTOR_NONNEGATIVE_SIZE
OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE
OCI_CONFIG_DESCRIPTOR_CARDINALITY
OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE
OCI_LAYER_MEDIA_TYPE_ALLOWLIST
OCI_LAYER_DIGEST_UNIQUE
OCI_CLOSURE_LAYER_SET_EXACT
OCI_CONFIG_DUPLICATE_MEMBER_NAMES_REJECTED
OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS
OCI_CONFIG_PLATFORM_OS
OCI_CONFIG_PLATFORM_ARCHITECTURE
OCI_CONFIG_HISTORY_EMPTY
OCI_CONFIG_OBJECT_EXACT_FIELDS
OCI_CONFIG_USER
OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT
OCI_CONFIG_CMD_EMPTY
OCI_CONFIG_WORKING_DIR
OCI_CONFIG_ENV_EMPTY
OCI_CONFIG_LABEL_EXACT_FIELDS
OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT
OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION
OCI_LABEL_ARTIFACT_ID_EQUALS_ROW
OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE
OCI_CONFIG_ROOTFS_EXACT_FIELDS
OCI_ROOTFS_TYPE_LAYERS
OCI_DIFF_ID_CARDINALITY_AND_ORDER
OCI_DIFF_ID_FORM
OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES
OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE
OCI_CHANGESET_MANIFEST_ORDER
OCI_LAYER_ABSOLUTE_PATH
OCI_LAYER_BACKSLASH_OR_NUL_PATH
OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH
OCI_LAYER_PATH_UTF8
OCI_LAYER_WHITEOUT_SCOPE
OCI_LAYER_SAFE_ENTRY_TYPE
OCI_LAYER_UNPRIVILEGED_MODE
OCI_LAYER_WORLD_WRITABLE
OCI_LAYER_DUPLICATE_PATH_WITHIN_LAYER
OCI_LAYER_NON_DIRECTORY_PARENT
OCI_LAYER_NON_DIRECTORY_REPLACES_PARENT
OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH
OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555
OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH
OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444
OCI_EMBEDDED_PROFILE_EXACT_BYTES
OCI_EMBEDDED_PROFILE_DIGEST
OCI_COSIGN_DSSE_SIGNATURE
OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST
ARCHIVE_PATH_ABSOLUTE_BACKSLASH_OR_NUL
ARCHIVE_PATH_NFC
ARCHIVE_PATH_TRAVERSAL_COMPONENT
ARCHIVE_DUPLICATE_PATH
ARCHIVE_CASE_COLLIDING_PATH
ARCHIVE_CONTAINMENT_BY_RESOLVED_COMPONENTS
ARCHIVE_SYMLINK_RELATIVE_TARGET
ARCHIVE_SYMLINK_WITHIN_ROOT
ARCHIVE_SYMLINK_CYCLE
ARCHIVE_SAFETY_FROM_PARSED_OCTETS
IPA_SINGLE_PAYLOAD_APP_BUNDLE
ZIP_METHOD_ALLOWLIST
ZIP64_PROHIBITED
ZIP_ENCRYPTION_PROHIBITED
ZIP_MULTIDISK_PROHIBITED
ZIP_OVERLAPPING_ENTRY_RANGES
ZIP_LOCAL_CENTRAL_HEADER_IDENTITY
ZIP_DATA_DESCRIPTOR_CONSISTENCY
ZIP_NO_PREPENDED_OR_TRAILING_BYTES
USTAR_MAGIC_AND_VERSION
USTAR_TYPEFLAG_ALLOWLIST
USTAR_BLOCK_ALIGNMENT
USTAR_HEADER_CHECKSUM
USTAR_ASCII_OCTAL_NUMERIC_FIELD
USTAR_BASE256_NUMERIC_FIELD
USTAR_NUMERIC_FIELD_PADDING_AND_TERMINATOR
USTAR_HEADER_FIELD_UTF8
USTAR_NAME_PREFIX_SPLIT
USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS
USTAR_ZERO_PADDING_AFTER_PAYLOAD
USTAR_NO_HEADER_AFTER_ZERO_BLOCK
USTAR_TERMINATION_TWO_ZERO_BLOCKS
USTAR_NO_TRAILING_OCTETS
SIMULATOR_ROOT_ENTRY_FIRST
SIMULATOR_ENTRY_UNDER_ROOT
SIMULATOR_ENTRY_ORDER_ASCENDING
SIMULATOR_PARENT_DIRECTORY_BEFORE_CHILD
SIMULATOR_HEADER_NORMALIZATION
SIMULATOR_DIRECTORY_MODE_0755
SIMULATOR_SYMLINK_MODE_0777
SIMULATOR_REGULAR_MODE_0755_OR_0644
SIMULATOR_ENTRY_TYPE_ALLOWLIST
IPA_STORED_FILE_MAXIMUM_BYTES
IPA_ENTRY_COUNT_MAXIMUM
IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES
IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES
IPA_COMPRESSION_RATIO_MAXIMUM
IPA_PATH_UTF8_MAXIMUM_BYTES
IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES
IPA_PATH_DEPTH_MAXIMUM
IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM
SIMULATOR_STORED_FILE_MAXIMUM_BYTES
SIMULATOR_ENTRY_COUNT_MAXIMUM
SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES
SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES
SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES
SIMULATOR_PATH_DEPTH_MAXIMUM
SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM
OCI_MANIFEST_MAXIMUM_BYTES
OCI_CONFIG_MAXIMUM_BYTES
OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM
OCI_LAYER_MAXIMUM_COMPRESSED_BYTES
OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES
OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES
    """.split()
)

# The four obligations the task singles out as unreachable at this gate. Naming
# them here means a record that quietly drops one fails, instead of shrinking.
REQUIRED_RECORD_SUBJECTS = {
    "channel-aware publication surface": "NX-04",
    "remote byte validation": "NX-08",
    "physical iOS path": "NX-06",
    "real signing": "NX-01",
}

_ACTIVE_DELETION_PROOF: str | None = None
_ACTIVE_DELETION_ENFORCEMENT_REACHED = False
_ACTIVE_MAPPING_PROOF: str | None = None
_ACTIVE_NEGATIVE_CASE_SCOPE: object | None = None
_ACTIVE_NEGATIVE_CASE_EVIDENCE: dict[str, str] = {}
_ACTIVE_AC1_DELETION_PROOF: str | None = None
_ACTIVE_AC1_SURFACE_PROOF: str | None = None
_ACTIVE_AC1_OBLIGATION_PROOF: str | None = None
_ACTIVE_AC1_TARGET_SWEEP: tuple[str, str, str] | None = None
_ACTIVE_AC1_FIXTURE_SHA256: str | None = None
_ACTIVE_AC1_REACHABILITY_TEST: str | None = None
_ACTIVE_AC1_CASE_PROPERTY: str | None = None
_ACTIVE_AC1_TARGET_SWEEP_ROW: str | None = None
_ACTIVE_VALIDATION_SURFACES: list[str] = []
_OBSERVED_AC1_DECISION_SURFACES: set[str] = set()
_OBSERVED_AC1_DECISION_LANES: set[str] = set()
_OBSERVED_AC1_OBLIGATION_FIXTURES: dict[tuple[str, str], set[str]] = {}
_OBSERVED_AC1_TARGET_SWEEP_FAILURES: dict[str, set[str]] = {}
_OBSERVED_AC1_TARGET_SWEEP_REACHED = False
_OBSERVED_AC1_TARGET_TEST_REACHABILITY: dict[str, set[tuple[str, str]]] = {}
DELETION_ASSERTION_PREFIX = "BGOW_NAMED_DELETION_ASSERTION"
AC1_DELETION_ASSERTION_PREFIX = "BGOW_AC1_DELETION_ASSERTION"
_NO_EXPECTED_VALUE = object()
MACH_O_FIXTURE = b"\xcf\xfa\xed\xfe" + (b"\0" * 28)


# AC#1 rows whose appendix pins a literal scalar, ordered/member set,
# allowlist, or cardinality.  Digest/signature relations whose concrete value
# comes from another artifact remain deletion-proofed, but are not silently
# recast as values read from the profile.  This is intentionally explicit: an
# unclassifiable row is a failing review finding, not an exemption.
AC1_VALUE_PINNED_IDS = frozenset(
    {
        "OCI_MANIFEST_MEDIA_TYPE",
        "OCI_MANIFEST_SCHEMA_VERSION",
        "OCI_MANIFEST_EXACT_MEMBERS",
        "OCI_CONFIG_DESCRIPTOR_CARDINALITY",
        "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE",
        "OCI_LAYER_MEDIA_TYPE_ALLOWLIST",
        "OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS",
        "OCI_CONFIG_PLATFORM_OS",
        "OCI_CONFIG_PLATFORM_ARCHITECTURE",
        "OCI_CONFIG_HISTORY_EMPTY",
        "OCI_CONFIG_OBJECT_EXACT_FIELDS",
        "OCI_CONFIG_USER",
        "OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT",
        "OCI_CONFIG_CMD_EMPTY",
        "OCI_CONFIG_WORKING_DIR",
        "OCI_CONFIG_ENV_EMPTY",
        "OCI_CONFIG_LABEL_EXACT_FIELDS",
        "OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT",
        "OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION",
        "OCI_LABEL_ARTIFACT_ID_EQUALS_ROW",
        "OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE",
        "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
        "OCI_ROOTFS_TYPE_LAYERS",
        "OCI_DIFF_ID_CARDINALITY_AND_ORDER",
        "OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH",
        "OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555",
        "OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH",
        "OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444",
        "IPA_SINGLE_PAYLOAD_APP_BUNDLE",
        "ZIP_METHOD_ALLOWLIST",
        "USTAR_MAGIC_AND_VERSION",
        "USTAR_TYPEFLAG_ALLOWLIST",
        "USTAR_TERMINATION_TWO_ZERO_BLOCKS",
        "SIMULATOR_ROOT_ENTRY_FIRST",
        "SIMULATOR_HEADER_NORMALIZATION",
        "SIMULATOR_DIRECTORY_MODE_0755",
        "SIMULATOR_SYMLINK_MODE_0777",
        "SIMULATOR_ENTRY_TYPE_ALLOWLIST",
        "IPA_STORED_FILE_MAXIMUM_BYTES",
        "IPA_ENTRY_COUNT_MAXIMUM",
        "IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
        "IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
        "IPA_COMPRESSION_RATIO_MAXIMUM",
        "IPA_PATH_UTF8_MAXIMUM_BYTES",
        "IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
        "IPA_PATH_DEPTH_MAXIMUM",
        "IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM",
        "SIMULATOR_STORED_FILE_MAXIMUM_BYTES",
        "SIMULATOR_ENTRY_COUNT_MAXIMUM",
        "SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
        "SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
        "SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
        "SIMULATOR_PATH_DEPTH_MAXIMUM",
        "SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM",
        "OCI_MANIFEST_MAXIMUM_BYTES",
        "OCI_CONFIG_MAXIMUM_BYTES",
        "OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM",
        "OCI_LAYER_MAXIMUM_COMPRESSED_BYTES",
        "OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES",
        "OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES",
    }
)


def covers_abuse_cases(*identifiers: str):
    """Attach independently inspectable security-exit coverage to one test."""

    unknown = set(identifiers) - security_exit.APPLICABLE_ABUSE_CASES
    if unknown:
        raise AssertionError(f"unknown security-exit abuse cases: {sorted(unknown)}")

    def decorate(function):
        @functools.wraps(function)
        def wrapped(self, *args, **kwargs):
            return function(self, *args, **kwargs)

        wrapped._bgow_abuse_cases = frozenset(identifiers)
        return wrapped

    return decorate


def _negative_case_id(fixture: bytes, expected_rejection: str) -> str:
    """Derive identity only from exact input bytes and expected rejection."""

    if not isinstance(fixture, bytes):
        raise AssertionError("a mapped negative fixture must be exact bytes")
    identity = canonical.canonicalize(
        {
            "expected_rejection": expected_rejection,
            "fixture_sha256": hashlib.sha256(fixture).hexdigest(),
        }
    )
    return f"sha256:{hashlib.sha256(identity).hexdigest()}"


def _ac1_deletion_is_active(property_id: str) -> bool:
    return (
        _ACTIVE_AC1_DELETION_PROOF == property_id
        or _ACTIVE_AC1_TARGET_SWEEP is not None
    )


def _record_ac1_target_sweep_failure(
    property_id: str, fixture: bytes, message: str
) -> bool:
    """Record one observed row consequence with the deleted obligation."""

    if (
        _ACTIVE_AC1_TARGET_SWEEP is None
        or not _ACTIVE_DELETION_ENFORCEMENT_REACHED
    ):
        return False
    owner, obligation, _target = _ACTIVE_AC1_TARGET_SWEEP
    fixture_digest = f"sha256:{hashlib.sha256(fixture).hexdigest()}"
    marker = (
        f"{AC1_DELETION_ASSERTION_PREFIX}:{property_id}:"
        f"{obligation}:{fixture_digest}: {message}"
    )
    _OBSERVED_AC1_TARGET_SWEEP_FAILURES.setdefault(property_id, set()).add(marker)
    if property_id == owner:
        _OBSERVED_AC1_OBLIGATION_FIXTURES.setdefault(
            (owner, obligation), set()
        ).add(fixture_digest)
    return True


def _manifest_last_writer_value(fixture: bytes) -> bytes | None:
    values = canonical.load_canonical(fixture, "manifest-order fixture")
    layers = [
        [
            {
                "path": "same",
                "type": "REGULAR_FILE",
                "mode": 0o644,
                "content": value.encode("utf-8"),
            }
        ]
        for value in values
    ]
    filesystem = oci._apply_manifest_changesets_in_order(layers)  # type: ignore[attr-defined]
    if filesystem is None:
        return None
    return filesystem["/same"]["content"]


def _mapped_rejection(
    test_case: unittest.TestCase,
    abuse_case: str,
    *,
    fixture: bytes,
    expected_rejection: str,
    operation: Callable[[bytes], Any],
    expected_value: Any = _NO_EXPECTED_VALUE,
    ac1_property: str | None = None,
) -> None:
    """Run the exact fixture and admit only its independently named rejection.

    The helper, rather than the mapped test body, invokes ``operation`` with
    the exact bytes whose digest forms the case identity.  During deletion it
    scopes enforcement reach to this invocation.  An earlier enforcement call,
    an unrelated assertion, or a neighbouring validator rejection therefore
    cannot acquire the named-failure marker.
    """

    global _ACTIVE_AC1_CASE_PROPERTY, _ACTIVE_AC1_FIXTURE_SHA256
    global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE

    if abuse_case not in security_exit.APPLICABLE_ABUSE_CASES:
        raise AssertionError(f"unknown mapped abuse case {abuse_case!r}")
    case_id = _negative_case_id(fixture, expected_rejection)
    proof_case = True
    if _ACTIVE_MAPPING_PROOF == abuse_case or _ACTIVE_DELETION_PROOF == abuse_case:
        prior = _ACTIVE_NEGATIVE_CASE_EVIDENCE.setdefault(abuse_case, case_id)
        if prior != case_id:
            # A mapped method may exercise more than one variant.  The first
            # exact fixture is the record-bound case; later variants remain
            # ordinary regressions and cannot replace it during this proof.
            proof_case = False

    security_deletion_active = _ACTIVE_DELETION_PROOF == abuse_case and proof_case
    ac1_deletion_active = (
        ac1_property is not None and _ac1_deletion_is_active(ac1_property)
    )
    ac1_surface_active = (
        ac1_property is not None and _ACTIVE_AC1_SURFACE_PROOF == ac1_property
    )
    ac1_reachability_active = (
        ac1_property is not None and _ACTIVE_AC1_REACHABILITY_TEST is not None
    )
    deletion_active = security_deletion_active or ac1_deletion_active
    scope = object()
    if deletion_active or ac1_surface_active or ac1_reachability_active:
        _ACTIVE_NEGATIVE_CASE_SCOPE = scope
        _ACTIVE_AC1_CASE_PROPERTY = ac1_property
        _ACTIVE_AC1_FIXTURE_SHA256 = f"sha256:{hashlib.sha256(fixture).hexdigest()}"
        if _ACTIVE_AC1_TARGET_SWEEP is not None:
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = False

    caught: CanonicalError | None = None
    actual = _NO_EXPECTED_VALUE
    try:
        try:
            actual = operation(fixture)
        except CanonicalError as error:
            caught = error
        except Exception as error:
            message = (
                f"exact negative fixture {case_id} raised {type(error).__name__}: "
                f"{error}"
            )
            if (
                ac1_property is not None
                and _record_ac1_target_sweep_failure(
                    ac1_property, fixture, message
                )
            ):
                return
            raise

        if expected_value is _NO_EXPECTED_VALUE:
            if caught is None:
                message = (
                    f"exact negative fixture {case_id} did not produce "
                    f"{expected_rejection!r}"
                )
                if (
                    ac1_property is not None
                    and _record_ac1_target_sweep_failure(
                        ac1_property, fixture, message
                    )
                ):
                    return
                if deletion_active and _ACTIVE_DELETION_ENFORCEMENT_REACHED:
                    prefix = (
                        AC1_DELETION_ASSERTION_PREFIX
                        if ac1_deletion_active
                        else DELETION_ASSERTION_PREFIX
                    )
                    identifier = ac1_property if ac1_deletion_active else abuse_case
                    raise test_case.failureException(
                        f"{prefix}:{identifier}:{case_id}: {message}"
                    )
                raise test_case.failureException(message)
            if re.search(expected_rejection, str(caught)) is None:
                message = (
                    f"exact negative fixture {case_id} produced neighbouring "
                    f"rejection {str(caught)!r}, expected {expected_rejection!r}"
                )
                if (
                    ac1_property is not None
                    and _record_ac1_target_sweep_failure(
                        ac1_property, fixture, message
                    )
                ):
                    return
                raise test_case.failureException(message)
        else:
            if caught is not None:
                message = (
                    f"exact negative fixture {case_id} raised neighbouring "
                    f"rejection {str(caught)!r}, expected value {expected_value!r}"
                )
                if (
                    ac1_property is not None
                    and _record_ac1_target_sweep_failure(
                        ac1_property, fixture, message
                    )
                ):
                    return
                raise test_case.failureException(message)
            if actual != expected_value:
                message = (
                    f"exact negative fixture {case_id} produced {actual!r}, "
                    f"expected rejection value {expected_value!r}"
                )
                if (
                    ac1_property is not None
                    and _record_ac1_target_sweep_failure(
                        ac1_property, fixture, message
                    )
                ):
                    return
                if deletion_active and _ACTIVE_DELETION_ENFORCEMENT_REACHED:
                    prefix = (
                        AC1_DELETION_ASSERTION_PREFIX
                        if ac1_deletion_active
                        else DELETION_ASSERTION_PREFIX
                    )
                    identifier = ac1_property if ac1_deletion_active else abuse_case
                    raise test_case.failureException(
                        f"{prefix}:{identifier}:{case_id}: {message}"
                    )
                raise test_case.failureException(message)
    finally:
        if (
            deletion_active or ac1_surface_active or ac1_reachability_active
        ) and _ACTIVE_NEGATIVE_CASE_SCOPE is scope:
            _ACTIVE_NEGATIVE_CASE_SCOPE = None
            _ACTIVE_AC1_CASE_PROPERTY = None
            _ACTIVE_AC1_FIXTURE_SHA256 = None


def _ac1_rejection(
    test_case: unittest.TestCase,
    property_id: str,
    *,
    fixture: bytes,
    expected_rejection: str,
    operation: Callable[[bytes], Any],
) -> None:
    """Bind one AC#1 clause to exact bytes and its own deletion marker."""

    global _ACTIVE_AC1_CASE_PROPERTY, _ACTIVE_AC1_FIXTURE_SHA256
    global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE

    if (
        property_id not in AC1_DELETION_PROOFS
        and property_id not in AC1_REPAIR_PROOFS
        and property_id not in AC1_EXECUTABLE_PROOFS
    ):
        raise AssertionError(f"unknown AC#1 deletion property {property_id!r}")
    deletion_active = _ac1_deletion_is_active(property_id)
    surface_active = _ACTIVE_AC1_SURFACE_PROOF == property_id
    reachability_active = _ACTIVE_AC1_REACHABILITY_TEST is not None
    scope = object()
    if deletion_active or surface_active or reachability_active:
        _ACTIVE_NEGATIVE_CASE_SCOPE = scope
        _ACTIVE_AC1_CASE_PROPERTY = property_id
        _ACTIVE_AC1_FIXTURE_SHA256 = f"sha256:{hashlib.sha256(fixture).hexdigest()}"
        if _ACTIVE_AC1_TARGET_SWEEP is not None:
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
    caught: CanonicalError | None = None
    try:
        try:
            operation(fixture)
        except CanonicalError as error:
            caught = error
        except Exception as error:
            message = (
                f"AC#1 property {property_id} raised {type(error).__name__}: "
                f"{error}"
            )
            if _record_ac1_target_sweep_failure(property_id, fixture, message):
                return
            raise
        if caught is None:
            message = (
                f"AC#1 property {property_id} admitted fixture "
                f"sha256:{hashlib.sha256(fixture).hexdigest()}"
            )
            if _record_ac1_target_sweep_failure(property_id, fixture, message):
                return
            if deletion_active and _ACTIVE_DELETION_ENFORCEMENT_REACHED:
                raise test_case.failureException(
                    f"{AC1_DELETION_ASSERTION_PREFIX}:{property_id}: {message}"
                )
            raise test_case.failureException(message)
        if re.search(expected_rejection, str(caught)) is None:
            message = (
                f"AC#1 property {property_id} produced neighbouring rejection "
                f"{str(caught)!r}, expected {expected_rejection!r}"
            )
            if _record_ac1_target_sweep_failure(property_id, fixture, message):
                return
            raise test_case.failureException(message)
    finally:
        if (
            deletion_active or surface_active or reachability_active
        ) and _ACTIVE_NEGATIVE_CASE_SCOPE is scope:
            _ACTIVE_NEGATIVE_CASE_SCOPE = None
            _ACTIVE_AC1_CASE_PROPERTY = None
            _ACTIVE_AC1_FIXTURE_SHA256 = None


def _ac1_expected_value(
    test_case: unittest.TestCase,
    property_id: str,
    *,
    fixture: bytes,
    expected_value: Any,
    operation: Callable[[bytes], Any],
) -> None:
    """Bind an AC#1 semantic property whose oracle is an admitted value."""

    global _ACTIVE_AC1_CASE_PROPERTY, _ACTIVE_AC1_FIXTURE_SHA256
    global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE

    if property_id not in AC1_EXECUTABLE_PROOFS:
        raise AssertionError(f"unknown AC#1 value property {property_id!r}")
    deletion_active = _ac1_deletion_is_active(property_id)
    surface_active = _ACTIVE_AC1_SURFACE_PROOF == property_id
    reachability_active = _ACTIVE_AC1_REACHABILITY_TEST is not None
    scope = object()
    if deletion_active or surface_active or reachability_active:
        _ACTIVE_NEGATIVE_CASE_SCOPE = scope
        _ACTIVE_AC1_CASE_PROPERTY = property_id
        _ACTIVE_AC1_FIXTURE_SHA256 = f"sha256:{hashlib.sha256(fixture).hexdigest()}"
        if _ACTIVE_AC1_TARGET_SWEEP is not None:
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
    try:
        try:
            actual = operation(fixture)
        except Exception as error:
            message = (
                f"AC#1 property {property_id} raised {type(error).__name__}: "
                f"{error}"
            )
            if _record_ac1_target_sweep_failure(property_id, fixture, message):
                return
            raise
        if actual != expected_value:
            message = (
                f"AC#1 property {property_id} produced {actual!r}, expected "
                f"{expected_value!r} for fixture "
                f"sha256:{hashlib.sha256(fixture).hexdigest()}"
            )
            if _record_ac1_target_sweep_failure(property_id, fixture, message):
                return
            if deletion_active and _ACTIVE_DELETION_ENFORCEMENT_REACHED:
                raise test_case.failureException(
                    f"{AC1_DELETION_ASSERTION_PREFIX}:{property_id}: {message}"
                )
            raise test_case.failureException(message)
    finally:
        if (
            deletion_active or surface_active or reachability_active
        ) and _ACTIVE_NEGATIVE_CASE_SCOPE is scope:
            _ACTIVE_NEGATIVE_CASE_SCOPE = None
            _ACTIVE_AC1_CASE_PROPERTY = None
            _ACTIVE_AC1_FIXTURE_SHA256 = None


def _ac1_public_artifact_decision_flip(
    test_case: unittest.TestCase,
    property_id: str,
    *,
    boundary_artifact: bytes,
    beyond_artifact: bytes,
    public_entrypoint: Callable[..., Any],
    operation: Callable[[bytes], Any],
    expected_rejection: str,
) -> None:
    """Require a profile-derived artifact mutation to flip public admission.

    Both exact byte strings are passed to the named public production entry
    point by ``operation``.  A helper call, helper reachability, or a rejection
    for a neighbouring reason cannot satisfy this oracle.
    """

    global _ACTIVE_AC1_CASE_PROPERTY, _ACTIVE_AC1_FIXTURE_SHA256
    global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE

    if property_id not in AC1_VALUE_PINNED_IDS:
        raise AssertionError(f"{property_id}: not classified as a value pin")
    if not isinstance(boundary_artifact, bytes) or not isinstance(
        beyond_artifact, bytes
    ):
        raise AssertionError(f"{property_id}: proof artifacts must be exact bytes")
    if boundary_artifact == beyond_artifact:
        raise AssertionError(f"{property_id}: boundary artifact was not mutated")
    if public_entrypoint.__name__.startswith("_") or not public_entrypoint.__name__.startswith(
        ("parse_", "validate_")
    ):
        raise AssertionError(
            f"{property_id}: {public_entrypoint.__qualname__} is not a public validator"
        )

    try:
        operation(boundary_artifact)
    except CanonicalError as error:
        raise test_case.failureException(
            f"{property_id}: public boundary artifact rejected: {error}"
        ) from error

    active = (
        _ac1_deletion_is_active(property_id)
        or _ACTIVE_AC1_SURFACE_PROOF == property_id
        or _ACTIVE_AC1_REACHABILITY_TEST is not None
    )
    scope = object()
    if active:
        _ACTIVE_NEGATIVE_CASE_SCOPE = scope
        _ACTIVE_AC1_CASE_PROPERTY = property_id
        _ACTIVE_AC1_FIXTURE_SHA256 = (
            f"sha256:{hashlib.sha256(beyond_artifact).hexdigest()}"
        )
        if _ACTIVE_AC1_TARGET_SWEEP is not None:
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
    try:
        try:
            operation(beyond_artifact)
        except CanonicalError as error:
            if re.search(expected_rejection, str(error)) is None:
                message = (
                    f"{property_id}: public artifact mutation reached a neighbouring "
                    f"decision {str(error)!r}, expected {expected_rejection!r}"
                )
                if _record_ac1_target_sweep_failure(
                    property_id, beyond_artifact, message
                ):
                    return
                raise test_case.failureException(message) from error
        except Exception as error:
            message = (
                f"{property_id}: public artifact mutation raised "
                f"{type(error).__name__}: {error}"
            )
            if _record_ac1_target_sweep_failure(
                property_id, beyond_artifact, message
            ):
                return
            raise
        else:
            message = (
                f"{property_id}: public artifact mutation did not change admission"
            )
            if _record_ac1_target_sweep_failure(
                property_id, beyond_artifact, message
            ):
                return
            raise test_case.failureException(message)
    finally:
        if active and _ACTIVE_NEGATIVE_CASE_SCOPE is scope:
            _ACTIVE_NEGATIVE_CASE_SCOPE = None
            _ACTIVE_AC1_CASE_PROPERTY = None
            _ACTIVE_AC1_FIXTURE_SHA256 = None


def _require_named_deletion_failure(
    result: unittest.TestResult,
    *,
    abuse_case: str,
    test: str,
    target: str,
    negative_case_id: str,
) -> None:
    """Accept only the mapped assertion failure, never an incidental error."""

    if result.errors:
        raise AssertionError(
            f"{test} errored incidentally after deleting {target}: {result.errors!r}"
        )
    if len(result.failures) != 1:
        raise AssertionError(
            f"{test} did not produce exactly its named assertion failure after "
            f"deleting {target}: {result.failures!r}"
        )
    marker = (
        f"{DELETION_ASSERTION_PREFIX}:{abuse_case}:{negative_case_id}"
    )
    if marker not in result.failures[0][1]:
        raise AssertionError(
            f"{test} failed outside the assertion named for {abuse_case}"
        )


def _require_deletion_enforcement_reached(
    reached: bool, *, test: str, target: str, negative_case_id: str
) -> None:
    if not reached:
        raise AssertionError(
            f"{test} never reached the deleted enforcement {target} for "
            f"{negative_case_id}"
        )


def discovered_abuse_case_coverage() -> dict[str, frozenset[str]]:
    discovered: dict[str, frozenset[str]] = {}
    for class_name, candidate in globals().items():
        if not isinstance(candidate, type) or not issubclass(candidate, unittest.TestCase):
            continue
        for method_name in dir(candidate):
            method = getattr(candidate, method_name)
            coverage = getattr(method, "_bgow_abuse_cases", None)
            if coverage is not None:
                discovered[f"{class_name}.{method_name}"] = coverage
    return discovered


# Independent mutation authority for every security-exit mapping.  A mapping
# is admitted only when its exact named test passes unchanged and fails after
# this one enforcement is removed.  This turns the record from an annotation
# claim into a property the suite decides on every run.
DELETION_PROOFS: dict[str, tuple[str, str]] = {
    "ANDROID_APK_TRAVERSAL": ("release.archives._reject_relative_traversal", "none"),
    "ARCHIVE_SYMLINK_CYCLE": ("release.archives._reject_symlink_cycles", "none"),
    "ARCHIVE_PATH_ESCAPE": ("release.archives._path_is_at_or_below", "true"),
    "ARCHIVE_USTAR_CONFUSION": (
        "release.archives._require_simulator_entry_under_root",
        "none",
    ),
    "ARTIFACT_SET_DRIFT": ("release.artifact_set._validate_row", "artifact_id"),
    "CUT_RECORD_FILENAME_EXEMPTION": ("release.cut_record._reject_committed_cut_record", "none"),
    "DEPENDENCY_LICENCE_OR_NOTICE_OMISSION": ("release.evidence._require_complete_licence_evidence", "none"),
    "EVIDENCE_BINDING_CYCLE": ("release.evidence._reject_binding_graph_cycles", "none"),
    "FEED_TIME_PROOF_SUBSTITUTION": ("release.publication._validate_feed_time_proof_bindings", "none"),
    "FEED_OBJECT_DIGEST_SUBSTITUTION": ("release.supply_chain._require_feed_object_digest", "none"),
    "GENERATED_SCHEMA_DISCOVERY_BYPASS": ("release.evidence._add_generated_schema_sources", "none"),
    "MOBSF_MALFORMED_FINDING": ("release.evidence._validate_generated_evidence_schema", "none"),
    "MOBSF_COORDINATED_LOCK_DRIFT": ("release.mobile_assessment.require_byte_identical_tool_row", "bytes"),
    "MOBSF_NONPASS_PUBLICATION": ("release.mobile_assessment._require_pass_outcome", "none"),
    "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE_SUBSTITUTION": ("release.oci._require_config_descriptor_media_type", "none"),
    "OCI_CONFIG_VALUE_DRIFT": ("release.oci._require_config_top_level_contract", "first_arg"),
    "OCI_COSIGN_SUBJECT_MANIFEST_SUBSTITUTION": ("release.oci._require_artifact_digest_matches_manifest_bytes", "none"),
    "OCI_DESCRIPTOR_OR_LAYER_SUBSTITUTION": ("release.oci._require_descriptor_bytes", "none"),
    "OCI_EMBEDDED_PROFILE_DIGEST_SUBSTITUTION": ("release.oci._require_embedded_profile_digest", "none"),
    "OCI_EMBEDDED_PROFILE_SUBSTITUTION": ("release.oci._require_embedded_profile_exact_bytes", "none"),
    "OCI_ENTRYPOINT_SYMLINK": ("release.oci._require_regular_entry_type", "none"),
    "OCI_LAYER_MEDIA_TYPE_NARROWING": ("release.oci._require_supported_layer_media_type", "none"),
    "OCI_MANIFEST_MEDIA_TYPE_SUBSTITUTION": ("release.oci._require_manifest_media_type", "none"),
    "OCI_MANIFEST_SCHEMA_VERSION_SUBSTITUTION": ("release.oci._require_manifest_schema_version", "none"),
    "OCI_PATH_TYPE_CONFLICT": ("release.oci._reject_non_directory_parent_replacement", "none"),
    "OCI_PRIVILEGED_MODE": ("release.oci._require_unprivileged_mode", "none"),
    "OCI_ROOTFS_TYPE_SUBSTITUTION": ("release.oci._require_rootfs_type", "none"),
    "OCI_SPECIAL_FILE_TYPE": ("release.oci._require_safe_entry_type", "none"),
    "OCI_TAR_TRAILING_NONZERO": ("release.archives._reject_nonzero_after_tar_terminator", "none"),
    "OSV_SCHEMA_OR_ENTRY_SUBSTITUTION": ("release.supply_chain._validate_json_schema", "none"),
    "OSV_SYMLINK_ENTRY": ("release.supply_chain._require_regular_zip_info", "none"),
    "PROJECT_OR_EXTERNAL_SIGNATURE_FORGERY": ("release.crypto.verify_project_jws", "none"),
    "PROTECTED_FETCH_PARTIAL_AUTHORIZATION": ("release.publication._require_protected_fetch_bindings", "none"),
    "PROTECTED_IPA_PUBLIC_DISCLOSURE": ("release.publication._protected_artifact_digests", "empty_frozenset"),
    "PROTECTED_MAPPING_BYTE_SUBSTITUTION": ("release.publication._require_workforce_mapping_digest", "none"),
    "PROTECTED_ROUTE_IDENTITY_SUBSTITUTION": ("release.publication._require_artifact_set_manifest_digest", "none"),
    "REMOTE_OBJECT_BYTE_SUBSTITUTION": ("release.publication._require_remote_object_digest", "none"),
    "RETRIEVAL_ARTIFACT_ID_SUBSTITUTION": ("release.publication._artifact_row_for_digest", "caller_artifact"),
    "RUN_ID_NONCANONICAL_ENCODING": ("release.canonical._require_canonical_run_id", "none"),
    "SECURITY_EXIT_MAPPING_OR_GATE_BYPASS": ("release.security_exit._require_complete_abuse_case_mapping", "none"),
    "SOURCE_COMMIT_FABRICATION": ("release.cut_record._require_source_commit_resolves", "none"),
    "TOE_CERTIFICATION_OVERCLAIM": ("release.evidence._reject_certification_claims", "none"),
    "TRANSPARENCY_PAYLOAD_OR_PROOF_SUBSTITUTION": ("release.release_identity._reject_missing_transparency_verification_material", "none"),
    "TRIVY_CANDIDATE_POLICY_BYPASS": ("release.supply_chain._reject_denied_trivy_candidate", "none"),
    "TRIVY_PUBLICATION_SELF_ORIGIN": ("release.publication._validate_role_bytes", "none"),
    "TRUST_HISTORY_GAP_OR_FORK": ("release.trust_capsule._require_projection_sequence", "none"),
    "TRUST_PAYLOAD_CONTRACT_SUBSTITUTION": ("release.trust_capsule._require_projection_payload_fields", "identity"),
    "TRUST_LEAF_CONTRACT_SUBSTITUTION": ("release.trust_capsule._require_canonical_leaf", "none"),
    "TRUST_KEY_HISTORY_SUBSTITUTION": ("release.trust_capsule._require_authenticated_non_projection_key_bindings", "none"),
    "TRUST_FINAL_TEARDOWN_SUBSTITUTION": ("release.trust_capsule._require_final_projection_terminal", "none"),
    "TRUST_SUCCESSOR_SIGNER_SUBSTITUTION": ("release.trust_capsule._validate_projection_signer_contract", "none"),
    "TYPED_CLOSURE_ROLE_SUBSTITUTION": ("release.publication._validate_role_bytes", "none"),
    "WITNESS_KEY_BODY_OR_TIME_SUBSTITUTION": ("release.release_identity._require_external_witness_key_id", "none"),
    "ZIP_HEADER_IDENTITY_SUBSTITUTION": ("release.archives._validate_zip_header_relations", "none"),
}

# These two public names are deliberately narrow cryptographic/byte-identity
# helpers rather than composite validators.  Every other deletion target must
# be private, so a row can never again erase a whole public admission path and
# accidentally credit neighbouring checks to the named property.
PUBLIC_SINGLE_PURPOSE_DELETION_HELPERS = frozenset(
    {
        "release.crypto.verify_project_jws",
        "release.mobile_assessment.require_byte_identical_tool_row",
    }
)

# AC#1 has more independently named properties than the security-exit abuse
# taxonomy.  This second authority keeps each swept clause deletion-resistant
# without overloading one abuse-case row to stand for all of its neighbours.
AC1_DELETION_PROOFS: dict[str, tuple[str, str, str]] = {
    "USTAR_HEADER_CHECKSUM": (
        "ArchiveSafetyTests.test_ac1_ustar_structural_individual_enforcements",
        "release.archives._verify_tar_checksum",
        "none",
    ),
    "USTAR_MAGIC_AND_VERSION": (
        "ArchiveSafetyTests.test_ac1_ustar_structural_individual_enforcements",
        "release.archives._require_ustar_header_format",
        "none",
    ),
    "USTAR_NO_HEADER_AFTER_ZERO_BLOCK": (
        "ArchiveSafetyTests.test_ac1_ustar_structural_individual_enforcements",
        "release.archives._reject_ustar_header_after_zero_block",
        "none",
    ),
    "USTAR_TERMINATION_TWO_ZERO_BLOCKS": (
        "ArchiveSafetyTests.test_ac1_ustar_structural_individual_enforcements",
        "release.archives._require_ustar_termination",
        "none",
    ),
    "USTAR_ZERO_PADDING_AFTER_PAYLOAD": (
        "ArchiveSafetyTests.test_ac1_ustar_structural_individual_enforcements",
        "release.archives._require_zero_tar_padding",
        "none",
    ),
    "APK_METHOD_ALLOWLIST": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._require_apk_method",
        "none",
    ),
    "APK_SYMLINK_PROHIBITION": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._reject_apk_symlink",
        "none",
    ),
    "ARCHIVE_SYMLINK_RELATIVE_TARGET": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._require_relative_symlink_target",
        "none",
    ),
    "ARCHIVE_SYMLINK_WITHIN_ROOT": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._require_symlink_within_roots",
        "none",
    ),
    "OCI_CONFIG_CMD_EMPTY": (
        "LockIndexAndOciTests.test_ac1_config_individual_enforcements",
        "release.oci._require_empty_runtime_cmd",
        "none",
    ),
    "OCI_CONFIG_ENV_EMPTY": (
        "LockIndexAndOciTests.test_ac1_config_individual_enforcements",
        "release.oci._require_empty_runtime_env",
        "none",
    ),
    "OCI_CONFIG_LABEL_EXACT_FIELDS": (
        "LockIndexAndOciTests.test_ac1_config_individual_enforcements",
        "release.oci._require_runtime_label_fields",
        "first_arg",
    ),
    "OCI_CONFIG_OBJECT_EXACT_FIELDS": (
        "LockIndexAndOciTests.test_ac1_config_individual_enforcements",
        "release.oci._require_runtime_config_fields",
        "first_arg",
    ),
    "OCI_CONFIG_ROOTFS_EXACT_FIELDS": (
        "LockIndexAndOciTests.test_ac1_config_individual_enforcements",
        "release.oci._require_rootfs_fields",
        "first_arg",
    ),
    "OCI_COSIGN_DSSE_SIGNATURE": (
        "LockIndexAndOciTests.test_ac1_cosign_signature_verification_is_not_subject_only",
        "release.oci._verify_cosign_dsse_signature",
        "none",
    ),
    "OCI_DESCRIPTOR_DIGEST_FORM": (
        "LockIndexAndOciTests.test_ac1_descriptor_and_changeset_individual_enforcements",
        "release.oci._require_descriptor_digest",
        "none",
    ),
    "OCI_DESCRIPTOR_EXACT_FIELDS": (
        "LockIndexAndOciTests.test_ac1_manifest_and_closure_structure_enforcements",
        "release.oci._require_descriptor_fields",
        "none",
    ),
    "OCI_DESCRIPTOR_NONNEGATIVE_SIZE": (
        "LockIndexAndOciTests.test_ac1_manifest_and_closure_structure_enforcements",
        "release.oci._require_nonnegative_descriptor_size",
        "none",
    ),
    "OCI_CLOSURE_LAYER_SET_EXACT": (
        "LockIndexAndOciTests.test_ac1_manifest_and_closure_structure_enforcements",
        "release.oci._require_exact_layer_blob_set",
        "none",
    ),
    "OCI_LAYER_DIGEST_UNIQUE": (
        "LockIndexAndOciTests.test_ac1_manifest_and_closure_structure_enforcements",
        "release.oci._require_unique_layer_digests",
        "none",
    ),
    "OCI_LAYER_LIST_NONEMPTY": (
        "LockIndexAndOciTests.test_ac1_manifest_and_closure_structure_enforcements",
        "release.oci._require_nonempty_layer_list",
        "none",
    ),
    "OCI_LAYER_ABSOLUTE_PATH": (
        "LockIndexAndOciTests.test_ac1_descriptor_and_changeset_individual_enforcements",
        "release.oci._require_relative_layer_path",
        "none",
    ),
    "OCI_LAYER_BACKSLASH_OR_NUL_PATH": (
        "LockIndexAndOciTests.test_ac1_descriptor_and_changeset_individual_enforcements",
        "release.oci._require_portable_layer_path",
        "none",
    ),
    "ARCHIVE_CASE_COLLIDING_PATH": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._reject_case_colliding_paths",
        "none",
    ),
    "ARCHIVE_PATH_NFC": (
        "ArchiveSafetyTests.test_ac1_archive_individual_enforcements",
        "release.archives._require_path_nfc",
        "none",
    ),
    "USTAR_ASCII_OCTAL_NUMERIC_FIELD": (
        "ArchiveSafetyTests.test_ac1_ustar_parser_individual_enforcements",
        "release.archives._reject_tar_non_octal",
        "none",
    ),
    "USTAR_BASE256_NUMERIC_FIELD": (
        "ArchiveSafetyTests.test_ac1_ustar_parser_individual_enforcements",
        "release.archives._reject_tar_base256",
        "none",
    ),
    "USTAR_TYPEFLAG_ALLOWLIST": (
        "ArchiveSafetyTests.test_ac1_ustar_parser_individual_enforcements",
        "release.archives._require_ustar_entry_type",
        "none",
    ),
}

AC1_REPAIR_PROOFS: dict[str, tuple[str, str, str]] = {
    "ZIP_NO_PREPENDED_OR_TRAILING_BYTES": (
        "ArchiveSafetyTests.test_ac1_outstanding_archive_rules_are_now_decided_from_octets",
        "release.archives._require_zip_exact_stored_extent",
        "none",
    ),
    "USTAR_NAME_PREFIX_SPLIT": (
        "ArchiveSafetyTests.test_ac1_outstanding_archive_rules_are_now_decided_from_octets",
        "release.archives._require_ustar_split",
        "none",
    ),
    "SIMULATOR_REGULAR_MODE_0755_OR_0644": (
        "ArchiveSafetyTests.test_ac1_outstanding_archive_rules_are_now_decided_from_octets",
        "release.archives._require_regular_mode",
        "none",
    ),
}

Q3_DELETION_PROOFS: dict[str, tuple[str, str, str]] = {
    "RELEASE_MANIFEST_DERIVED_ALIAS_RESOLUTION": (
        "SupplyChainAndClosureTests.test_release_manifest_aliases_cannot_hide_a_reverse_real_schema_edge",
        "release.evidence._resolve_digest_target",
        "none",
    ),
    "APKSIGNER_REGISTERED_NODE_IDENTITY": (
        "SupplyChainAndClosureTests.test_real_apksigner_schema_uses_one_registered_graph_node",
        "release.evidence._registered_schema_kind",
        "none",
    ),
    "TERMINAL_SCHEMA_OUTGOING_EDGE": (
        "SupplyChainAndClosureTests.test_terminal_guard_rejects_a_noncyclic_real_schema_outgoing_edge",
        "release.evidence._reject_terminal_binding_sources",
        "none",
    ),
}

# Executable AC#1 mutation instructions.  This is not a coverage record: the
# sweep below takes every ENFORCED appendix row as its authority, looks up an
# instruction only when it is about to run that row, executes the unchanged
# control, deletes the named enforcement, and requires the exact named case to
# fail.  A missing instruction therefore fails as a missing proof; prose or an
# integer cannot become truthy credit because the sweep attempts to execute it.
#
# Tuple fields are only executable inputs: test, enforcement target and
# deletion mode.  The test body itself names the appendix property in its
# failure marker; the table cannot rename an unrelated proof into coverage.
AC1_EXECUTABLE_PROOFS: dict[str, tuple[str, str, str]] = {}

for _identifier in (
    "OCI_CLOSURE_LAYER_SET_EXACT",
    "OCI_CONFIG_CMD_EMPTY",
    "OCI_CONFIG_ENV_EMPTY",
    "OCI_CONFIG_LABEL_EXACT_FIELDS",
    "OCI_CONFIG_OBJECT_EXACT_FIELDS",
    "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
    "OCI_COSIGN_DSSE_SIGNATURE",
    "OCI_DESCRIPTOR_DIGEST_FORM",
    "OCI_DESCRIPTOR_EXACT_FIELDS",
    "OCI_DESCRIPTOR_NONNEGATIVE_SIZE",
    "OCI_LAYER_ABSOLUTE_PATH",
    "OCI_LAYER_BACKSLASH_OR_NUL_PATH",
    "OCI_LAYER_DIGEST_UNIQUE",
    "ARCHIVE_PATH_NFC",
    "ARCHIVE_CASE_COLLIDING_PATH",
    "ARCHIVE_SYMLINK_RELATIVE_TARGET",
    "ARCHIVE_SYMLINK_WITHIN_ROOT",
    "USTAR_ASCII_OCTAL_NUMERIC_FIELD",
    "USTAR_BASE256_NUMERIC_FIELD",
    "USTAR_HEADER_CHECKSUM",
    "USTAR_MAGIC_AND_VERSION",
    "USTAR_NO_HEADER_AFTER_ZERO_BLOCK",
    "USTAR_TERMINATION_TWO_ZERO_BLOCKS",
    "USTAR_TYPEFLAG_ALLOWLIST",
    "USTAR_ZERO_PADDING_AFTER_PAYLOAD",
):
    AC1_EXECUTABLE_PROOFS[_identifier] = AC1_DELETION_PROOFS[_identifier]

for _property_id, (_abuse_case, _test) in {
    "ARCHIVE_CONTAINMENT_BY_RESOLVED_COMPONENTS": (
        "ARCHIVE_PATH_ESCAPE",
        "ArchiveSafetyTests.test_ipa_component_containment_check_is_independently_exercised",
    ),
    "ARCHIVE_PATH_TRAVERSAL_COMPONENT": (
        "ANDROID_APK_TRAVERSAL",
        "ArchiveSafetyTests.test_archive_traversal_rejects_on_both_pinned_surfaces",
    ),
    "ARCHIVE_SYMLINK_CYCLE": (
        "ARCHIVE_SYMLINK_CYCLE",
        "ArchiveSafetyTests.test_simulator_symlink_cycle_ac1_decision",
    ),
    "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE": (
        "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE_SUBSTITUTION",
        "LockIndexAndOciTests.test_oci_closure_requires_the_exact_config_descriptor_media_type",
    ),
    "OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE": (
        "OCI_DESCRIPTOR_OR_LAYER_SUBSTITUTION",
        "LockIndexAndOciTests.test_oci_layer_safety_is_derived_from_descriptor_bound_tar_bytes",
    ),
    "OCI_EMBEDDED_PROFILE_DIGEST": (
        "OCI_EMBEDDED_PROFILE_DIGEST_SUBSTITUTION",
        "LockIndexAndOciTests.test_default_oci_closure_binds_the_embedded_profile_digest",
    ),
    "OCI_EMBEDDED_PROFILE_EXACT_BYTES": (
        "OCI_EMBEDDED_PROFILE_SUBSTITUTION",
        "LockIndexAndOciTests.test_embedded_profile_exact_bytes_are_not_only_a_digest_string_check",
    ),
    "OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH": (
        "OCI_ENTRYPOINT_SYMLINK",
        "LockIndexAndOciTests.test_oci_closure_requires_a_regular_file_entrypoint",
    ),
    "OCI_LAYER_MEDIA_TYPE_ALLOWLIST": (
        "OCI_LAYER_MEDIA_TYPE_NARROWING",
        "PublicationRoutingTests.test_publication_accepts_every_profile_permitted_oci_layer_media_type",
    ),
    "OCI_LAYER_NON_DIRECTORY_REPLACES_PARENT": (
        "OCI_PATH_TYPE_CONFLICT",
        "LockIndexAndOciTests.test_oci_changeset_rejects_a_non_directory_as_an_entry_parent",
    ),
    "OCI_LAYER_SAFE_ENTRY_TYPE": (
        "OCI_SPECIAL_FILE_TYPE",
        "LockIndexAndOciTests.test_oci_layer_rejects_devices_fifos_and_hard_links",
    ),
    "OCI_LAYER_UNPRIVILEGED_MODE": (
        "OCI_PRIVILEGED_MODE",
        "LockIndexAndOciTests.test_oci_layer_rejects_setid_and_sticky_mode_bits",
    ),
    "OCI_MANIFEST_MEDIA_TYPE": (
        "OCI_MANIFEST_MEDIA_TYPE_SUBSTITUTION",
        "LockIndexAndOciTests.test_oci_closure_requires_the_exact_manifest_media_type",
    ),
    "OCI_MANIFEST_SCHEMA_VERSION": (
        "OCI_MANIFEST_SCHEMA_VERSION_SUBSTITUTION",
        "LockIndexAndOciTests.test_oci_closure_requires_manifest_schema_version_two",
    ),
    "OCI_ROOTFS_TYPE_LAYERS": (
        "OCI_ROOTFS_TYPE_SUBSTITUTION",
        "LockIndexAndOciTests.test_oci_closure_requires_rootfs_type_layers",
    ),
    "USTAR_NO_TRAILING_OCTETS": (
        "OCI_TAR_TRAILING_NONZERO",
        "ArchiveSafetyTests.test_simulator_rejects_every_octet_after_its_exact_terminator",
    ),
    "ZIP_LOCAL_CENTRAL_HEADER_IDENTITY": (
        "ZIP_HEADER_IDENTITY_SUBSTITUTION",
        "ArchiveSafetyTests.test_zip_local_and_central_headers_are_bound",
    ),
}.items():
    _target, _mode = DELETION_PROOFS[_abuse_case]
    if _property_id == "USTAR_NO_TRAILING_OCTETS":
        _target = "release.archives._require_no_trailing_ustar_octets"
        _mode = "none"
    if _property_id == "OCI_LAYER_SAFE_ENTRY_TYPE":
        _target = "release.oci._require_profile_safe_entry_type"
        _mode = "none"
    if _property_id == "ZIP_LOCAL_CENTRAL_HEADER_IDENTITY":
        _target = "release.archives._require_zip_local_central_header_identity"
        _mode = "none"
    AC1_EXECUTABLE_PROOFS[_property_id] = (
        _test,
        _target,
        _mode,
    )

AC1_EXECUTABLE_PROOFS.update(
    {
        property_id: (
            "LockIndexAndOciTests.test_ac1_oci_exact_values_are_exercised_from_the_profile",
            target,
            mode,
        )
        for property_id, target, mode in (
            ("OCI_MANIFEST_EXACT_MEMBERS", "release.oci._reject_prohibited_manifest_members", "none"),
            ("OCI_CONFIG_DUPLICATE_MEMBER_NAMES_REJECTED", "release.canonical._strict_object", "dict_pairs"),
            ("OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS", "release.oci._require_config_top_level_contract", "first_arg"),
            ("OCI_CONFIG_PLATFORM_OS", "release.oci._require_platform_os", "none"),
            ("OCI_CONFIG_PLATFORM_ARCHITECTURE", "release.oci._require_platform_architecture", "none"),
            ("OCI_CONFIG_HISTORY_EMPTY", "release.oci._require_empty_history", "none"),
            ("OCI_CONFIG_USER", "release.oci._require_runtime_user", "none"),
            ("OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT", "release.oci._require_entrypoint", "none"),
            ("OCI_CONFIG_WORKING_DIR", "release.oci._require_working_dir", "none"),
            ("OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT", "release.oci._require_revision_label", "none"),
            ("OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION", "release.oci._require_version_label", "none"),
            ("OCI_LABEL_ARTIFACT_ID_EQUALS_ROW", "release.oci._require_artifact_id_label", "none"),
            ("OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE", "release.oci._require_profile_digest_label", "none"),
            ("OCI_DIFF_ID_CARDINALITY_AND_ORDER", "release.oci._require_diff_id_cardinality", "none"),
            ("OCI_DIFF_ID_FORM", "release.oci._require_diff_id_form", "none"),
        )
    }
)

AC1_EXECUTABLE_PROOFS.update(
    {
        property_id: (
            "LockIndexAndOciTests.test_ac1_remaining_oci_rows_have_owned_enforcements",
            target,
            mode,
        )
        for property_id, target, mode in (
            ("OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES", "release.oci._require_artifact_digest_matches_manifest_bytes", "none"),
            ("OCI_CONFIG_DESCRIPTOR_CARDINALITY", "release.oci._require_config_descriptor_cardinality", "none"),
            ("OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES", "release.oci._require_diff_id_matches", "none"),
            ("OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE", "release.oci._uncompress_layer", "empty_ustar"),
            ("OCI_CHANGESET_MANIFEST_ORDER", "release.oci._apply_manifest_changesets_in_order", "none"),
            ("OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH", "release.oci._require_no_parent_components", "none"),
            ("OCI_LAYER_PATH_UTF8", "release.archives._tar_text", "text"),
            (
                "OCI_LAYER_WHITEOUT_SCOPE",
                "release.oci._classify_whiteout",
                "no_whiteout",
            ),
            ("OCI_LAYER_WORLD_WRITABLE", "release.oci._require_not_world_writable", "none"),
            ("OCI_LAYER_DUPLICATE_PATH_WITHIN_LAYER", "release.oci._reject_duplicate_layer_path", "none"),
            ("OCI_LAYER_NON_DIRECTORY_PARENT", "release.oci._require_directory_ancestors", "none"),
            ("OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555", "release.oci._require_entrypoint_root_owner", "none"),
            ("OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH", "release.oci._require_embedded_profile_regular", "none"),
            ("OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444", "release.oci._require_embedded_profile_root_owner", "none"),
            ("OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST", "release.release_identity._require_provenance_subject_digest", "none"),
        )
    }
)

AC1_EXECUTABLE_PROOFS.update(
    {
        property_id: (
            "ArchiveSafetyTests.test_ac1_archive_byte_structure_rows_have_owned_enforcements",
            target,
            mode,
        )
        for property_id, target, mode in (
            ("ARCHIVE_PATH_ABSOLUTE_BACKSLASH_OR_NUL", "release.archives._require_archive_path_spelling", "none"),
            ("ARCHIVE_DUPLICATE_PATH", "release.archives._reject_duplicate_paths", "none"),
            ("IPA_SINGLE_PAYLOAD_APP_BUNDLE", "release.archives._require_single_ipa_bundle", "none"),
            ("ZIP_METHOD_ALLOWLIST", "release.archives._require_ipa_zip_method", "none"),
            ("USTAR_BLOCK_ALIGNMENT", "release.archives._require_ustar_block_alignment", "none"),
            ("USTAR_HEADER_FIELD_UTF8", "release.archives._tar_text", "text"),
            ("USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS", "release.archives._require_ustar_payload_bounds", "none"),
            ("ZIP64_PROHIBITED", "release.archives._reject_zip64", "none"),
            ("ZIP_ENCRYPTION_PROHIBITED", "release.archives._reject_zip_encryption", "none"),
            ("ZIP_MULTIDISK_PROHIBITED", "release.archives._require_single_disk_zip", "none"),
            ("ZIP_OVERLAPPING_ENTRY_RANGES", "release.archives._require_nonoverlapping_zip_ranges", "none"),
            ("ZIP_DATA_DESCRIPTOR_CONSISTENCY", "release.archives._require_zip_data_descriptor_consistency", "none"),
        )
    }
)

AC1_EXECUTABLE_PROOFS["OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST"] = (
    "LockIndexAndOciTests.test_cosign_subject_digest_is_bound_to_exact_manifest_bytes",
    "release.release_identity._require_provenance_subject_digest",
    "none",
)

for _property_id in (
    "OCI_CONFIG_OBJECT_EXACT_FIELDS",
    "OCI_CONFIG_LABEL_EXACT_FIELDS",
    "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
):
    _test, _target, _mode = AC1_EXECUTABLE_PROOFS[_property_id]
    AC1_EXECUTABLE_PROOFS[_property_id] = (
        "LockIndexAndOciTests.test_ac1_oci_exact_values_are_exercised_from_the_profile",
        _target,
        _mode,
    )

AC1_EXECUTABLE_PROOFS["USTAR_HEADER_FIELD_UTF8"] = (
    "ArchiveSafetyTests.test_simulator_ustar_header_utf8_decision",
    "release.archives._tar_text",
    "text",
)

for _property_id, _target in (
    ("USTAR_BLOCK_ALIGNMENT", "release.archives._require_ustar_block_alignment"),
    ("USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS", "release.archives._require_ustar_payload_bounds"),
    ("USTAR_NO_HEADER_AFTER_ZERO_BLOCK", "release.archives._reject_ustar_header_after_zero_block"),
):
    AC1_EXECUTABLE_PROOFS[_property_id] = (
        "ArchiveSafetyTests.test_simulator_parser_checks_reach_the_simulator_decision",
        _target,
        "none",
    )

AC1_EXECUTABLE_PROOFS.update(
    {
        property_id: (
            "ArchiveSafetyTests.test_ac1_simulator_profile_values_have_row_owned_enforcements",
            target,
            "none",
        )
        for property_id, target in (
            ("SIMULATOR_ROOT_ENTRY_FIRST", "release.archives._require_simulator_root_entry"),
            ("SIMULATOR_ENTRY_UNDER_ROOT", "release.archives._require_simulator_entry_under_root"),
            ("SIMULATOR_ENTRY_ORDER_ASCENDING", "release.archives._require_simulator_entry_order"),
            ("SIMULATOR_PARENT_DIRECTORY_BEFORE_CHILD", "release.archives._require_simulator_parent_before_child"),
            ("SIMULATOR_HEADER_NORMALIZATION", "release.archives._require_simulator_header_normalization"),
            ("SIMULATOR_DIRECTORY_MODE_0755", "release.archives._require_simulator_directory_mode"),
            ("SIMULATOR_SYMLINK_MODE_0777", "release.archives._require_simulator_symlink_mode"),
            ("SIMULATOR_ENTRY_TYPE_ALLOWLIST", "release.archives._require_simulator_entry_type"),
        )
    }
)

AC1_EXECUTABLE_PROOFS.update(
    {
        property_id: (
            "LockIndexAndOciTests.test_ac1_profile_scalar_bounds_have_row_owned_enforcements",
            target,
            "none",
        )
        for property_id, target in (
            ("IPA_STORED_FILE_MAXIMUM_BYTES", "release.archives._require_ipa_stored_file_size"),
            ("IPA_ENTRY_COUNT_MAXIMUM", "release.archives._require_ipa_entry_count"),
            ("IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES", "release.archives._require_ipa_total_size"),
            ("IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES", "release.archives._require_ipa_single_entry_size"),
            ("IPA_COMPRESSION_RATIO_MAXIMUM", "release.archives._require_ipa_compression_ratio"),
            ("SIMULATOR_STORED_FILE_MAXIMUM_BYTES", "release.archives._require_simulator_stored_file_size"),
            ("SIMULATOR_ENTRY_COUNT_MAXIMUM", "release.archives._require_simulator_entry_count"),
            ("SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES", "release.archives._require_simulator_total_size"),
            ("SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES", "release.archives._require_simulator_single_entry_size"),
            ("OCI_MANIFEST_MAXIMUM_BYTES", "release.oci._require_manifest_maximum_bytes"),
            ("OCI_CONFIG_MAXIMUM_BYTES", "release.oci._require_config_maximum_bytes"),
            ("OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM", "release.oci._require_layer_descriptor_cardinality"),
            ("OCI_LAYER_MAXIMUM_COMPRESSED_BYTES", "release.oci._require_layer_compressed_size"),
            ("OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES", "release.oci._require_closure_compressed_size"),
            ("OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES", "release.oci._require_closure_uncompressed_size"),
            ("IPA_PATH_UTF8_MAXIMUM_BYTES", "release.archives._require_ipa_path_maximum"),
            ("IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES", "release.archives._require_ipa_path_component_maximum"),
            ("IPA_PATH_DEPTH_MAXIMUM", "release.archives._require_ipa_path_depth"),
            ("IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM", "release.archives._require_ipa_symlink_chain_depth"),
            ("SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES", "release.archives._require_simulator_path_component_maximum"),
            ("SIMULATOR_PATH_DEPTH_MAXIMUM", "release.archives._require_simulator_path_depth"),
            ("SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM", "release.archives._require_simulator_symlink_chain_depth"),
        )
    }
)


def _deleted_enforcement(mode: str):
    if mode == "none":
        return lambda *args, **kwargs: None
    if mode == "true":
        return lambda *args, **kwargs: True
    if mode == "bytes":
        return lambda *args, **kwargs: b""
    if mode == "empty_ustar":
        return lambda *args, **kwargs: b"\0" * 1024
    if mode == "text":
        return lambda *args, **kwargs: "valid"
    if mode == "no_whiteout":
        return lambda *args, **kwargs: (None, None)
    if mode == "empty_frozenset":
        return lambda *args, **kwargs: frozenset()
    if mode == "parse_raw":
        return lambda _kind, raw, *args, **kwargs: canonical.load_canonical(
            raw, "mutation raw"
        )
    if mode == "caller_artifact":
        return lambda admitted, _digest, artifact_id=None: next(
            row
            for row in admitted["artifacts"]
            if row["artifact_id"] == artifact_id
        )
    if mode == "artifact_id":
        # The third parameter is the explicitly selected artifact-set profile.
        # The deletion still removes exactly the enforcement it always did:
        # the row is returned unvalidated.
        return lambda row, _label, _profile=None: row["artifact_id"]
    if mode == "identity":
        return lambda value, _label: value
    if mode == "first_arg":
        return lambda value, *args, **kwargs: value
    if mode == "dict_pairs":
        return lambda pairs, *args, **kwargs: dict(pairs)
    if mode == "json_loads":
        return lambda raw, *args, **kwargs: json.loads(raw)
    if mode == "empty_digest":
        return lambda *args, **kwargs: "sha256:" + hashlib.sha256(b"").hexdigest()
    if mode == "parse_manifest":
        return lambda raw, *args, **kwargs: canonical.parse_strict(
            raw, "oci manifest deletion"
        )
    if mode == "regular_type":
        return lambda *args, **kwargs: "REGULAR_FILE"
    if mode == "ustar_entry_type":
        kinds = {
            b"\0": "REGULAR_FILE",
            b"0": "REGULAR_FILE",
            b"1": "HARD_LINK",
            b"2": "SYMBOLIC_LINK",
            b"3": "CHARACTER_DEVICE",
            b"4": "BLOCK_DEVICE",
            b"5": "DIRECTORY",
            b"6": "FIFO",
        }
        return lambda typeflag, *args, **kwargs: kinds.get(
            typeflag, "REGULAR_FILE"
        )
    if mode == "manifest_order":
        def apply_reversed(manifest_changesets, *args, **kwargs):
            filesystem = {}
            for layer_index, entries in enumerate(reversed(manifest_changesets)):
                oci._apply_layer(filesystem, entries, layer_index)
            return filesystem
        return apply_reversed
    raise AssertionError(f"unknown deletion-proof mode {mode!r}")


def _surface_for_decision_entrypoint(module: object, name: str) -> str | None:
    if module is oci:
        return "OCI"
    if module is archives:
        if "apk" in name:
            return "APK"
        if "ipa" in name:
            return "IPA"
        if "simulator" in name:
            return "SIM"
    return None


def _decision_entrypoints() -> tuple[tuple[object, str, str | None], ...]:
    """Derive public parse/admission entry points from the release modules."""

    rows: list[tuple[object, str, str | None]] = []
    for module in (archives, oci, publication):
        for name, function in inspect.getmembers(module, inspect.isfunction):
            if function.__module__ != module.__name__ or name.startswith("_"):
                continue
            if not name.startswith(("parse_", "validate_")):
                continue
            rows.append((module, name, _surface_for_decision_entrypoint(module, name)))
    return tuple(rows)


@contextlib.contextmanager
def _observe_decision_surfaces():
    """Trace the admission entry point enclosing the deleted enforcement."""

    with contextlib.ExitStack() as stack:
        for module, name, surface in _decision_entrypoints():
            original = getattr(module, name)

            @functools.wraps(original)
            def observed(*args, _original=original, _surface=surface, **kwargs):
                call_surface = _surface
                if (
                    _original.__module__ == archives.__name__
                    and _original.__name__ == "parse_ustar"
                    and kwargs.get("exact_two_zero_blocks") is True
                ):
                    call_surface = "SIM"
                if (
                    _original.__module__ == publication.__name__
                    and _original.__name__ == "validate_retrieval_response"
                    and kwargs.get("kind") == "artifact"
                ):
                    call_surface = {
                        "ios-wallet-physical-ipa": "IPA",
                        "ios-wallet-simulator-app-tar": "SIM",
                    }.get(kwargs.get("artifact_id"))
                if call_surface is not None:
                    _ACTIVE_VALIDATION_SURFACES.append(call_surface)
                try:
                    return _original(*args, **kwargs)
                finally:
                    if call_surface is not None:
                        popped = _ACTIVE_VALIDATION_SURFACES.pop()
                        if popped != call_surface:
                            raise AssertionError("validation-surface trace stack drifted")

            stack.enter_context(mock.patch.object(module, name, new=observed))
        yield


def _pinned_surfaces(profile_pin: str) -> frozenset[str]:
    surfaces: set[str] = set()
    if "oci_artifact_byte_contract" in profile_pin:
        surfaces.add("OCI")
    if re.search(r"(?:ios_artifact_byte_contracts\.)?physical\.", profile_pin):
        surfaces.add("IPA")
    if re.search(r"(?:ios_artifact_byte_contracts\.)?simulator\.", profile_pin):
        surfaces.add("SIM")
    return frozenset(surfaces)


def _tracked_deleted_enforcement(mode: str, target: str):
    deleted = _deleted_enforcement(mode)
    target_module, _, target_name = target.rpartition(".")
    original = getattr(sys.modules[target_module], target_name)

    def tracked(*args, **kwargs):
        global _ACTIVE_DELETION_ENFORCEMENT_REACHED
        global _OBSERVED_AC1_TARGET_SWEEP_REACHED
        if _ACTIVE_AC1_TARGET_SWEEP is not None and (
            _ACTIVE_NEGATIVE_CASE_SCOPE is None
            or _ACTIVE_AC1_CASE_PROPERTY != _ACTIVE_AC1_TARGET_SWEEP_ROW
        ):
            return original(*args, **kwargs)
        if _ACTIVE_NEGATIVE_CASE_SCOPE is not None:
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = True
            if _ACTIVE_AC1_TARGET_SWEEP is not None:
                _OBSERVED_AC1_TARGET_SWEEP_REACHED = True
            surface = (
                _ACTIVE_VALIDATION_SURFACES[-1]
                if _ACTIVE_VALIDATION_SURFACES
                else None
            )
            _OBSERVED_AC1_DECISION_SURFACES.add(surface or "UNCLASSIFIED")
        return deleted(*args, **kwargs)

    return tracked


def _tracked_control_enforcement(target: str, original: Callable[..., Any]):
    def tracked(*args, **kwargs):
        if _ACTIVE_AC1_SURFACE_PROOF is not None:
            surface = (
                _ACTIVE_VALIDATION_SURFACES[-1]
                if _ACTIVE_VALIDATION_SURFACES
                else None
            )
            if surface is not None:
                _OBSERVED_AC1_DECISION_SURFACES.add(surface)
            if _ACTIVE_AC1_OBLIGATION_PROOF is not None and surface is not None:
                _OBSERVED_AC1_DECISION_LANES.add(target)
        return original(*args, **kwargs)

    return tracked


def _tracked_reachability_enforcement(target: str, original: Callable[..., Any]):
    """Observe which unchanged registered tests can execute one target."""

    def tracked(*args, **kwargs):
        if (
            _ACTIVE_AC1_REACHABILITY_TEST is not None
            and _ACTIVE_NEGATIVE_CASE_SCOPE is not None
            and _ACTIVE_AC1_CASE_PROPERTY is not None
        ):
            _OBSERVED_AC1_TARGET_TEST_REACHABILITY.setdefault(
                target, set()
            ).add(
                (
                    _ACTIVE_AC1_REACHABILITY_TEST,
                    _ACTIVE_AC1_CASE_PROPERTY,
                )
            )
        return original(*args, **kwargs)

    return tracked


# The manager pins each obligation string directly on its AC1Property row.  This
# registry independently pins the deletion target for that exact string.  No
# rule text is parsed, no target count is inferred, and every row registers all
# of its targets explicitly.  The control below compares these two pinned sets
# exactly in both directions before executing any proof.
AC1_REGISTERED_DELETION_TARGETS: dict[
    str, dict[str, tuple[str, str]]
] = {
    'OCI_MANIFEST_MEDIA_TYPE': {
        'manifest.mediaType equals the exact OCI image-manifest media type cons': ('release.oci._require_manifest_media_type', 'none'),
    },
    'OCI_MANIFEST_SCHEMA_VERSION': {
        'schemaVersion equals the integer 2': ('release.oci._require_manifest_schema_version', 'none'),
    },
    'OCI_MANIFEST_EXACT_MEMBERS': {
        'artifactType absent from the manifest': ('release.oci._reject_manifest_artifact_type', 'none'),
        'subject absent from the manifest': ('release.oci._reject_manifest_subject', 'none'),
        'reject an image index or a nested manifest': ('release.oci._reject_manifest_index_or_nested_manifest', 'none'),
    },
    'OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES': {
        'artifact digest is SHA-256 recomputed over the exact stored image-mani': ('release.oci._require_artifact_digest_matches_manifest_bytes', 'none'),
    },
    'OCI_DESCRIPTOR_EXACT_FIELDS': {
        'descriptor carries no foreign or non-digest reference': ('release.oci._require_descriptor_fields', 'none'),
    },
    'OCI_DESCRIPTOR_DIGEST_FORM': {
        'descriptor digest string matches the pinned lexical form `sha256:` + 6': ('release.oci._require_descriptor_digest', 'none'),
    },
    'OCI_DESCRIPTOR_NONNEGATIVE_SIZE': {
        'size-is-integer-typed': ('release.oci._require_descriptor_size_integer', 'none'),
        'size-is-not-a-boolean': ('release.oci._reject_descriptor_size_boolean', 'none'),
        'size-is-non-negative': ('release.oci._require_descriptor_size_nonnegative', 'none'),
    },
    'OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE': {
        'declared descriptor size equals the size recomputed from the exact ref': ('release.oci._require_descriptor_size_matches_bytes', 'none'),
        'declared descriptor digest equals the digest recomputed from the exact': ('release.oci._require_descriptor_digest_matches_bytes', 'none'),
        'recomputation happens before the referenced bytes are used': ('release.oci._require_descriptor_bytes_before_use', 'none'),
    },
    'OCI_CONFIG_DESCRIPTOR_CARDINALITY': {
        'exactly one config descriptor in the manifest': ('release.oci._require_config_descriptor_cardinality', 'none'),
    },
    'OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE': {
        'manifest.config.mediaType equals the exact OCI image-config media type': ('release.oci._require_config_descriptor_media_type', 'none'),
    },
    'OCI_LAYER_MEDIA_TYPE_ALLOWLIST': {
        'layer media type is a member of the fixed three-value OCI layer allowl': ('release.oci._require_supported_layer_media_type', 'none'),
    },
    'OCI_LAYER_DIGEST_UNIQUE': {
        'Layer descriptor digests are pairwise unique': ('release.oci._require_unique_layer_digests', 'none'),
    },
    'OCI_CLOSURE_LAYER_SET_EXACT': {
        'supplied-layer-blob-set-equals-manifest-layer-descriptor-digest-set-ex': ('release.oci._require_exact_layer_blob_set', 'none'),
    },
    'OCI_CONFIG_DUPLICATE_MEMBER_NAMES_REJECTED': {
        'duplicate JSON member names anywhere in the config octets reject': ('release.canonical._strict_object', 'dict_pairs'),
        'the duplicate check runs before any field is consumed': ('release.oci._parse_config_before_field_use', 'json_loads'),
    },
    'OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS': {
        'all five named top-level members present': ('release.oci._require_config_top_level_members_present', 'none'),
        'no member outside those five — named optional': ('release.oci._reject_config_top_level_extra_members', 'none'),
    },
    'OCI_CONFIG_PLATFORM_OS': {
        "config.os equals exactly 'linux'": ('release.oci._require_platform_os', 'none'),
    },
    'OCI_CONFIG_PLATFORM_ARCHITECTURE': {
        '`config.architecture` equals the exact literal `amd64`': ('release.oci._require_platform_architecture', 'none'),
    },
    'OCI_CONFIG_HISTORY_EMPTY': {
        '`config.history` equals the exact empty array': ('release.oci._require_empty_history', 'none'),
    },
    'OCI_CONFIG_OBJECT_EXACT_FIELDS': {
        'all six pinned keys': ('release.oci._require_runtime_config_members_present', 'none'),
        'closure: config.config contains no member outside that pinned six': ('release.oci._reject_runtime_config_extra_members', 'none'),
    },
    'OCI_CONFIG_USER': {
        'config.config.User equals exactly 65532:65532': ('release.oci._require_runtime_user', 'none'),
    },
    'OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT': {
        'Entrypoint equals the exact literal one-element array ["/opt/bgow/bin/': ('release.oci._require_entrypoint', 'none'),
    },
    'OCI_CONFIG_CMD_EMPTY': {
        'config.config.Cmd equals the exact empty array': ('release.oci._require_empty_runtime_cmd', 'none'),
    },
    'OCI_CONFIG_WORKING_DIR': {
        '`config.config.WorkingDir` equals the exact literal `/opt/bgow`': ('release.oci._require_working_dir', 'none'),
    },
    'OCI_CONFIG_ENV_EMPTY': {
        'env-is-exact-empty-array': ('release.oci._require_empty_runtime_env', 'none'),
    },
    'OCI_CONFIG_LABEL_EXACT_FIELDS': {
        'all four pinned label keys present in config.config.Labels': ('release.oci._require_runtime_label_members_present', 'none'),
        'closure: no label key outside the pinned four': ('release.oci._reject_runtime_label_extra_members', 'none'),
    },
    'OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT': {
        'org.opencontainers.image.revision equals the exact release source comm': ('release.oci._require_revision_label', 'none'),
    },
    'OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION': {
        'image.version label equals the canonical release version': ('release.oci._require_version_label', 'none'),
    },
    'OCI_LABEL_ARTIFACT_ID_EQUALS_ROW': {
        "bg.open-wallet.artifact-id label equals the artifact-set row's artifac": ('release.oci._require_artifact_id_label', 'none'),
    },
    'OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE': {
        'profile-digest label equals the digest recomputed from the embedded pr': ('release.oci._require_profile_digest_label', 'none'),
    },
    'OCI_CONFIG_ROOTFS_EXACT_FIELDS': {
        '`type` member present in `config.rootfs`': ('release.oci._require_rootfs_type_member', 'none'),
        '`diff_ids` member present in `config.rootfs`': ('release.oci._require_rootfs_diff_ids_member', 'none'),
        'no member other than `type` and `diff_ids` in `config.rootfs`': ('release.oci._reject_rootfs_extra_members', 'none'),
    },
    'OCI_ROOTFS_TYPE_LAYERS': {
        "config.rootfs.type equals the literal 'layers'": ('release.oci._require_rootfs_type', 'none'),
    },
    'OCI_DIFF_ID_CARDINALITY_AND_ORDER': {
        'diff-ID count equals manifest layer count': ('release.oci._require_diff_id_cardinality', 'none'),
        'each diff ID matches its manifest-descriptor position': ('release.oci._require_diff_id_order', 'none'),
    },
    'OCI_DIFF_ID_FORM': {
        'diff ID matches the pinned sha256:<lowercase-hex> form': ('release.oci._require_diff_id_form', 'none'),
    },
    'OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES': {
        'each diff ID recomputed as SHA-256 over the exact uncompressed layer t': ('release.oci._require_diff_id_recomputed_from_uncompressed_bytes', 'none'),
        'comparison against the declared diff_ids is positional': ('release.oci._require_recomputed_diff_id_positionally', 'none'),
    },
    'OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE': {
        'layer bytes decompress exactly once under the codec named by the decla': ('release.oci._reject_layer_codec_mismatch', 'none'),
        'invalid/malformed codec bytes reject': ('release.oci._reject_invalid_codec_bytes', 'empty_ustar'),
    },
    'OCI_CHANGESET_MANIFEST_ORDER': {
        'Layer changesets are applied in manifest descriptor order': ('release.oci._apply_manifest_changesets_in_order', 'manifest_order'),
    },
    'OCI_LAYER_ABSOLUTE_PATH': {
        'reject empty layer entry path': ('release.oci._require_nonempty_layer_path', 'none'),
        'reject absolute layer entry path': ('release.oci._require_nonabsolute_layer_path', 'none'),
    },
    'OCI_LAYER_BACKSLASH_OR_NUL_PATH': {
        'layer entry path contains no octet from the prohibited set': ('release.oci._require_portable_layer_path', 'none'),
    },
    'OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH': {
        'reject any literal `..` path component': ('release.oci._reject_parent_layer_component', 'none'),
        'reject any layer path that resolves outside the accumulated root': ('release.oci._require_layer_path_within_root', 'none'),
    },
    'OCI_LAYER_PATH_UTF8': {
        'layer entry path header octets must decode as valid UTF-8': ('release.archives._require_tar_oci_path_utf8', 'none'),
    },
    'OCI_LAYER_WHITEOUT_SCOPE': {
        'only the standard and opaque whiteout markers may be honored': ('release.oci._require_standard_whiteout_marker', 'none'),
        'whiteout effect confined to within the accumulated root': ('release.oci._require_whiteout_within_root', 'none'),
        'whiteout markers never materialize as files in the resulting filesyste': ('release.oci._require_whiteout_not_materialized', 'none'),
    },
    'OCI_LAYER_SAFE_ENTRY_TYPE': {
        'Layer entry type is outside the prohibited set {block device, characte': ('release.oci._require_profile_safe_entry_type', 'none'),
    },
    'OCI_LAYER_UNPRIVILEGED_MODE': {
        'reject setuid-or-setgid mode bits on a layer entry': ('release.oci._require_unprivileged_mode', 'none'),
    },
    'OCI_LAYER_WORLD_WRITABLE': {
        'a world-writable mode bit on a layer entry rejects': ('release.oci._require_not_world_writable', 'none'),
    },
    'OCI_LAYER_DUPLICATE_PATH_WITHIN_LAYER': {
        'reject two entries resolving to the same path inside a single layer': ('release.oci._reject_duplicate_layer_path', 'none'),
    },
    'OCI_LAYER_NON_DIRECTORY_PARENT': {
        'every applied ancestor of an entry must be a directory': ('release.oci._require_directory_ancestors', 'none'),
    },
    'OCI_LAYER_NON_DIRECTORY_REPLACES_PARENT': {
        'reject a non-directory that would replace a path already parenting app': ('release.oci._reject_non_directory_parent_replacement', 'none'),
    },
    'OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH': {
        'An entry exists at the exact configured entrypoint path in the final f': ('release.oci._require_entrypoint_present', 'none'),
        'That entry is a regular file, not a symlink': ('release.oci._require_regular_entry_type', 'none'),
    },
    'OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555': {
        'entrypoint owned by uid/gid zero': ('release.oci._require_entrypoint_root_owner', 'none'),
        'entrypoint mode is exactly 0555': ('release.oci._require_entrypoint_mode', 'none'),
    },
    'OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH': {
        'embedded profile present at the exact required path in the final files': ('release.oci._require_embedded_profile_present', 'none'),
        "that entry's type is a regular file, evaluated without following a sym": ('release.oci._require_embedded_profile_regular', 'none'),
    },
    'OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444': {
        'embedded profile owned by uid/gid zero': ('release.oci._require_embedded_profile_root_owner', 'none'),
        'embedded profile mode exactly 0444': ('release.oci._require_embedded_profile_mode', 'none'),
    },
    'OCI_EMBEDDED_PROFILE_EXACT_BYTES': {
        'embedded profile content is byte-identical to the active-local-profile': ('release.oci._require_embedded_profile_exact_bytes', 'none'),
    },
    'OCI_EMBEDDED_PROFILE_DIGEST': {
        'digest recomputed from embedded profile content equals the release-man': ('release.oci._require_embedded_profile_digest', 'none'),
    },
    'OCI_COSIGN_DSSE_SIGNATURE': {
        'Cosign DSSE signature verifies over the exact PAE-encoded input': ('release.oci._verify_cosign_dsse_signature', 'none'),
        'An absent signature rejects: verification cannot be skipped when no si': ('release.oci._require_cosign_signature_present', 'none'),
    },
    'OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST': {
        'in-toto subject digest equals the digest derived from the exact stored': ('release.release_identity._require_provenance_subject_digest', 'none'),
    },
    'ARCHIVE_PATH_ABSOLUTE_BACKSLASH_OR_NUL': {
        'absolute entry path rejects': ('release.archives._reject_absolute_archive_path', 'none'),
        'entry path bearing a prohibited octet': ('release.archives._reject_prohibited_archive_path_octet', 'none'),
    },
    'ARCHIVE_PATH_NFC': {
        'archive entry path is UTF-8 NFC normalized': ('release.archives._require_path_nfc', 'none'),
    },
    'ARCHIVE_PATH_TRAVERSAL_COMPONENT': {
        'no dot-segment path component': ('release.archives._reject_relative_traversal', 'none'),
    },
    'ARCHIVE_DUPLICATE_PATH': {
        'reject two archive entries resolving to the same path': ('release.archives._reject_duplicate_paths', 'none'),
    },
    'ARCHIVE_CASE_COLLIDING_PATH': {
        'Two archive paths differing only by case reject': ('release.archives._reject_case_colliding_paths', 'none'),
    },
    'ARCHIVE_CONTAINMENT_BY_RESOLVED_COMPONENTS': {
        'containment decided on resolved path components rather than string pre': ('release.archives._path_is_at_or_below', 'true'),
    },
    'ARCHIVE_SYMLINK_RELATIVE_TARGET': {
        'an absolute symlink target rejects': ('release.archives._reject_absolute_symlink_target', 'none'),
        'a NUL-bearing symlink target rejects': ('release.archives._reject_nul_symlink_target', 'none'),
    },
    'ARCHIVE_SYMLINK_WITHIN_ROOT': {
        "symlink resolution stays at or below the lane's sole root": ('release.archives._require_symlink_within_roots', 'none'),
    },
    'ARCHIVE_SYMLINK_CYCLE': {
        'symlink graph must be acyclic, with the graph including cycles mediate': ('release.archives._reject_symlink_cycles', 'none'),
    },
    'IPA_SINGLE_PAYLOAD_APP_BUNDLE': {
        'exactly one `Payload/*.app` bundle': ('release.archives._require_single_ipa_bundle', 'none'),
        'every IPA entry resolves at or below that bundle': ('release.archives._require_ipa_entries_under_bundle', 'none'),
    },
    'ZIP_METHOD_ALLOWLIST': {
        'IPA ZIP compression method is in the fixed allowlist {STORED': ('release.archives._require_ipa_zip_method', 'none'),
    },
    'ZIP64_PROHIBITED': {
        'reject ZIP64 sentinel values wherever they appear': ('release.archives._reject_zip64', 'none'),
    },
    'ZIP_ENCRYPTION_PROHIBITED': {
        'an encrypted IPA ZIP entry rejects': ('release.archives._reject_zip_encryption', 'none'),
    },
    'ZIP_MULTIDISK_PROHIBITED': {
        'single-volume disk numbering: every disk-number field': ('release.archives._require_zip_disk_fields_zero', 'none'),
        'central directory wholly on the single volume: central-directory recor': ('release.archives._require_zip_central_directory_single_volume', 'none'),
    },
    'ZIP_OVERLAPPING_ENTRY_RANGES': {
        'local header offsets must be unique': ('release.archives._reject_repeated_zip_offsets', 'none'),
        'entry byte extents must be disjoint from other records and from the ce': ('release.archives._reject_zip_extent_overlap', 'none'),
    },
    'ZIP_LOCAL_CENTRAL_HEADER_IDENTITY': {
        'local/central entry name agreement': ('release.archives._require_zip_local_name_identity', 'none'),
        'local/central general-purpose flags agreement': ('release.archives._require_zip_local_flags_identity', 'none'),
        'local/central compression method agreement': ('release.archives._require_zip_local_method_identity', 'none'),
        'local/central CRC agreement': ('release.archives._require_zip_local_crc_identity', 'none'),
        'local/central sizes agreement': ('release.archives._require_zip_local_sizes_identity', 'none'),
        'central-directory local-header offset agrees with the actual local rec': ('release.archives._require_zip_local_offset_identity', 'none'),
    },
    'ZIP_DATA_DESCRIPTOR_CONSISTENCY': {
        "data-descriptor CRC equals the central-directory row's CRC": ('release.archives._require_zip_descriptor_crc', 'none'),
        'data-descriptor compressed and uncompressed sizes equal the central-di': ('release.archives._require_zip_descriptor_sizes', 'none'),
        'local-header descriptor-deferred fields carry the required placeholder': ('release.archives._require_zip_local_descriptor_placeholders', 'none'),
    },
    'USTAR_MAGIC_AND_VERSION': {
        "every header carries magic 'ustar\\0'": ('release.archives._require_ustar_magic', 'none'),
        "every header carries version '00'": ('release.archives._require_ustar_version', 'none'),
    },
    'USTAR_TYPEFLAG_ALLOWLIST': {
        'typeflag must be in the supported set; PAX, GNU long-name and sparse a': ('release.archives._require_ustar_entry_type', 'ustar_entry_type'),
        'rejection occurs at parse time, so an unsupported extension header nev': ('release.archives._require_ustar_typeflag_before_use', 'regular_type'),
    },
    'USTAR_BLOCK_ALIGNMENT': {
        'stored ustar length is a whole multiple of 512 octets': ('release.archives._require_ustar_block_alignment', 'none'),
    },
    'USTAR_HEADER_CHECKSUM': {
        'stored header checksum equals the checksum recomputed with the checksu': ('release.archives._verify_tar_checksum', 'none'),
    },
    'USTAR_ASCII_OCTAL_NUMERIC_FIELD': {
        'reject a non-octal ASCII octet inside a numeric header field': ('release.archives._reject_tar_non_octal', 'none'),
    },
    'USTAR_BASE256_NUMERIC_FIELD': {
        'A numeric ustar header field encoded in base-256 rejects': ('release.archives._reject_tar_base256', 'none'),
    },
    'USTAR_HEADER_FIELD_UTF8': {
        'ustar header text fields': ('release.archives._require_tar_simulator_header_utf8', 'none'),
    },
    'USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS': {
        'declared payload extent fits within the stored archive octets': ('release.archives._require_ustar_declared_payload_bounds', 'none'),
        '512-block padded extent fits within the stored archive octets': ('release.archives._require_ustar_padded_payload_bounds', 'none'),
    },
    'USTAR_ZERO_PADDING_AFTER_PAYLOAD': {
        '512-block padding after an entry payload is all-zero': ('release.archives._require_zero_tar_padding', 'none'),
    },
    'USTAR_NO_HEADER_AFTER_ZERO_BLOCK': {
        'no nonzero header may follow a zero block': ('release.archives._reject_ustar_header_after_zero_block', 'none'),
    },
    'USTAR_TERMINATION_TWO_ZERO_BLOCKS': {
        'terminator is exactly two 512-octet zero blocks': ('release.archives._require_two_zero_ustar_blocks', 'none'),
        'terminator begins immediately after the last entry, with nothing inter': ('release.archives._require_ustar_terminator_immediately_after_last_entry', 'none'),
    },
    'USTAR_NO_TRAILING_OCTETS': {
        "No octet whatsoever after the simulator artifact's two-block terminato": ('release.archives._require_no_trailing_ustar_octets', 'none'),
        'No nonzero octet after any other parsed ustar terminator': ('release.archives._reject_nonzero_after_tar_terminator', 'none'),
    },
    'SIMULATOR_ROOT_ENTRY_FIRST': {
        "the entry at position zero equals exactly 'bg-open-wallet-synthetic.ap": ('release.archives._require_simulator_root_entry', 'none'),
    },
    'SIMULATOR_ENTRY_UNDER_ROOT': {
        'every simulator entry resolves at or below the pinned root entry': ('release.archives._require_simulator_entry_under_root', 'none'),
    },
    'SIMULATOR_ENTRY_ORDER_ASCENDING': {
        'consecutive entries strictly ascending by UTF-8 path octets': ('release.archives._require_simulator_entry_order', 'none'),
    },
    'SIMULATOR_PARENT_DIRECTORY_BEFORE_CHILD': {
        'parent directory entry precedes its child in stream order': ('release.archives._require_simulator_parent_before_child', 'none'),
    },
    'SIMULATOR_HEADER_NORMALIZATION': {
        'entry uid is zero': ('release.archives._require_simulator_uid_zero', 'none'),
        'entry gid is zero': ('release.archives._require_simulator_gid_zero', 'none'),
        'entry mtime is zero': ('release.archives._require_simulator_mtime_zero', 'none'),
        'entry uname is empty': ('release.archives._require_simulator_uname_empty', 'none'),
        'entry gname is empty': ('release.archives._require_simulator_gname_empty', 'none'),
    },
    'SIMULATOR_DIRECTORY_MODE_0755': {
        'Simulator directory mode equals `0755`': ('release.archives._require_simulator_directory_mode', 'none'),
    },
    'SIMULATOR_SYMLINK_MODE_0777': {
        'a simulator symlink mode must equal 0777': ('release.archives._require_simulator_symlink_mode', 'none'),
    },
    'SIMULATOR_ENTRY_TYPE_ALLOWLIST': {
        'closed entry-type allowlist: simulator tar entry type must be one of d': ('release.archives._require_simulator_entry_type', 'none'),
    },
    'IPA_STORED_FILE_MAXIMUM_BYTES': {
        'physical artifact digest scope is the exact stored IPA file octets': ('release.publication._require_ipa_stored_object_digest', 'none'),
        'stored IPA octets do not exceed 536,870,912 bytes': ('release.archives._require_ipa_stored_file_size', 'none'),
    },
    'IPA_ENTRY_COUNT_MAXIMUM': {
        'IPA entry count bounded at 100,000': ('release.archives._require_ipa_entry_count', 'none'),
    },
    'IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES': {
        'reject IPA total uncompressed bytes above 2,147,483,648': ('release.archives._require_ipa_total_size', 'none'),
    },
    'IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES': {
        'Per-entry uncompressed IPA size cap of 536,870,912 bytes': ('release.archives._require_ipa_single_entry_size', 'none'),
    },
    'IPA_COMPRESSION_RATIO_MAXIMUM': {
        'per-entry uncompressed-to-compressed ratio must not exceed 100': ('release.archives._require_ipa_compression_ratio', 'none'),
    },
    'IPA_PATH_UTF8_MAXIMUM_BYTES': {
        'an IPA path above 1,024 UTF-8 octets rejects': ('release.archives._require_ipa_path_maximum', 'none'),
    },
    'IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES': {
        'reject an IPA path component above 255 UTF-8 octets': ('release.archives._require_ipa_path_component_maximum', 'none'),
    },
    'IPA_PATH_DEPTH_MAXIMUM': {
        'IPA path depth bounded at 64 resolved components': ('release.archives._require_ipa_path_depth', 'none'),
    },
    'IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM': {
        'reject an IPA symlink chain deeper than 16 links': ('release.archives._require_ipa_symlink_chain_depth', 'none'),
    },
    'SIMULATOR_STORED_FILE_MAXIMUM_BYTES': {
        'Simulator artifact digest scope binds the exact stored tar file octets': ('release.publication._require_simulator_stored_object_digest', 'none'),
        'Stored simulator tar file size cap of 1,073,741,824 bytes': ('release.archives._require_simulator_stored_file_size', 'none'),
    },
    'SIMULATOR_ENTRY_COUNT_MAXIMUM': {
        'at most 100,000 simulator tar entries': ('release.archives._require_simulator_entry_count', 'none'),
    },
    'SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES': {
        'simulator total uncompressed bytes above 1,073,741,824 reject': ('release.archives._require_simulator_total_size', 'none'),
    },
    'SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES': {
        'reject a simulator entry above 536,870,912 uncompressed bytes': ('release.archives._require_simulator_single_entry_size', 'none'),
    },
    'SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES': {
        'simulator path component bounded at 100 UTF-8 octets': ('release.archives._require_simulator_path_component_maximum', 'none'),
    },
    'SIMULATOR_PATH_DEPTH_MAXIMUM': {
        'reject a simulator path deeper than 64 resolved components': ('release.archives._require_simulator_path_depth', 'none'),
    },
    'SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM': {
        'Simulator symlink chain depth cap of 16 links': ('release.archives._require_simulator_symlink_chain_depth', 'none'),
    },
    'OCI_MANIFEST_MAXIMUM_BYTES': {
        'stored image-manifest size must not exceed 4,194,304 octets': ('release.oci._require_manifest_maximum_bytes', 'none'),
        'ordering: the cap is enforced before JSON admission': ('release.oci._parse_manifest_after_size_check', 'parse_manifest'),
    },
    'OCI_CONFIG_MAXIMUM_BYTES': {
        'actual config octet length above 16,777,216 rejects': ('release.oci._require_config_maximum_bytes', 'none'),
        'declared config descriptor size above 16,777,216 rejects': ('release.oci._require_config_descriptor_size', 'none'),
    },
    'OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM': {
        'reject more than 128 OCI layer descriptors': ('release.oci._require_layer_descriptor_cardinality', 'none'),
    },
    'OCI_LAYER_MAXIMUM_COMPRESSED_BYTES': {
        'compressed OCI layer bounded at 2,147,483,648 octets': ('release.oci._require_layer_compressed_size', 'none'),
    },
    'OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES': {
        'reject a compressed OCI layer closure above 8,589,934,592 octets': ('release.oci._require_closure_compressed_size', 'none'),
    },
    'OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES': {
        'Uncompressed OCI layer closure size cap of 17,179,869,184 octets': ('release.oci._require_closure_uncompressed_size', 'none'),
    },
}


# Each named ordering decision is exercised by the same bytes as the
# value decision it orders.  No other pair is exempt from exact fixture
# distinctness.
AC1_ORDERING_FIXTURE_EXEMPTIONS = frozenset(
    {
        frozenset(
            {
                "declared descriptor size equals the size recomputed from the exact ref",
                "recomputation happens before the referenced bytes are used",
            }
        ),
        frozenset(
            {
                "declared descriptor digest equals the digest recomputed from the exact",
                "recomputation happens before the referenced bytes are used",
            }
        ),
        frozenset(
            {
                "duplicate JSON member names anywhere in the config octets reject",
                "the duplicate check runs before any field is consumed",
            }
        ),
        frozenset(
            {
                "stored image-manifest size must not exceed 4,194,304 octets",
                "ordering: the cap is enforced before JSON admission",
            }
        ),
    }
)


def _require_exact_obligation_registration(
    row: ac1_properties.AC1Property,
    registration: Mapping[str, tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    pinned = set(row.obligations)
    registered = set(registration)
    if pinned != registered:
        raise AssertionError(
            f"{row.identifier}: AC#1 obligation/target mismatch; "
            f"missing={sorted(pinned - registered)!r}, "
            f"extra={sorted(registered - pinned)!r}"
        )
    targets = tuple(registration[obligation] for obligation in row.obligations)
    target_names = tuple(target for target, _mode in targets)
    if len(set(target_names)) != len(target_names):
        raise AssertionError(
            f"{row.identifier}: one deletion target is registered for several obligations"
        )
    return targets

def _surface_proof_test(property_id: str, target: str, registered_test: str) -> str:
    """Select an executed public byte surface for the exact decision target."""

    if property_id == "OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES":
        return (
            "LockIndexAndOciTests."
            "test_cosign_subject_digest_is_bound_to_exact_manifest_bytes"
        )
    if property_id == "OCI_COSIGN_DSSE_SIGNATURE":
        return registered_test
    if property_id == "OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE":
        return registered_test
    if property_id in {
        "ARCHIVE_SYMLINK_CYCLE",
        "OCI_LAYER_WHITEOUT_SCOPE",
        "USTAR_TYPEFLAG_ALLOWLIST",
        "USTAR_ASCII_OCTAL_NUMERIC_FIELD",
        "USTAR_BASE256_NUMERIC_FIELD",
    }:
        return registered_test
    if target.startswith("release.oci."):
        return "LockIndexAndOciTests.test_ac1_public_oci_surface_reaches_decisions"
    if property_id.startswith("OCI_") and target.startswith("release.archives."):
        return "LockIndexAndOciTests.test_ac1_public_oci_surface_reaches_decisions"
    if target.startswith("release.archives."):
        return "ArchiveSafetyTests.test_ac1_public_archive_surfaces_reach_decisions"
    if target in {
        "release.publication._require_ipa_stored_object_digest",
        "release.publication._require_simulator_stored_object_digest",
    }:
        return {
            "IPA_STORED_FILE_MAXIMUM_BYTES": (
                "PublicationRoutingTests."
                "test_ipa_stored_octet_digest_lane_uses_public_retrieval"
            ),
            "SIMULATOR_STORED_FILE_MAXIMUM_BYTES": (
                "PublicationRoutingTests."
                "test_simulator_stored_octet_digest_lane_uses_public_retrieval"
            ),
        }[property_id]
    return registered_test


def read(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def load_profile() -> dict:
    return yaml.safe_load(MACHINE_PROFILE.read_text(encoding="utf-8"))


def load_full_profile() -> dict:
    return yaml.safe_load(FULL_MACHINE_PROFILE.read_text(encoding="utf-8"))


def named_locked_execution_inputs(root: Path) -> set[str]:
    """Discover named tools across owner-local/native lock inputs."""

    tracked = component_registry.git_index(root)
    candidates = {
        path
        for path in tracked
        if component_registry.index_kind(path)
        in {"OWNER_IMPLEMENTATION_LOCK", "NATIVE_LOCK"}
    }
    release_root = root / "scripts/release"
    if release_root.exists():
        for candidate in release_root.rglob("*"):
            if candidate.is_file():
                relative = candidate.relative_to(root).as_posix()
                if component_registry.is_native_lock(relative):
                    candidates.add(relative)
    inputs = "\n".join(
        path + "\n" + (root / path).read_text(encoding="utf-8", errors="ignore")
        for path in sorted(candidates)
    )
    patterns = {
        "ORT": r"(?i)(?:^|[^a-z0-9])ort(?:[^a-z0-9]|$)",
        "ScanCode": r"(?i)(?:^|[^a-z0-9])scancode(?:[^a-z0-9]|$)",
        "Trivy": r"(?i)(?:^|[^a-z0-9])trivy(?:[^a-z0-9]|$)",
        "OSV": r"(?i)(?:^|[^a-z0-9])osv(?:[^a-z0-9]|$)",
    }
    return {
        executable
        for executable, pattern in patterns.items()
        if re.search(pattern, inputs) is not None
    }


# --------------------------------------------------------------------------
# Negative-fixture registry.
#
# Each row names the fixture, the acceptance criterion it serves, the driver
# that must reject it and a substring of the exact message that rejection must
# carry. The substring is what stops a fixture from "passing" for an unrelated
# reason: a byte-order-mark fixture that started failing on cardinality would
# still be red, and a green suite would hide that the mark stopped being
# rejected at all.
# --------------------------------------------------------------------------


def drive_artifact_set(raw: bytes) -> None:
    artifact_set_module.validate_artifact_set(raw)


def drive_manifest_payload(raw: bytes) -> None:
    identity_module.validate_manifest_payload(canonical.load_canonical(raw, "manifest"))


def drive_manifest_successor(raw: bytes) -> None:
    prior = _manifest_jws()
    candidate = canonical.require_object(
        canonical.load_canonical(raw, "manifest"), "manifest"
    )
    candidate["previous_digest"] = canonical.sha256_hex(prior)
    identity_module.classify_successor(
        prior,
        _manifest_jws(canonical.canonicalize(candidate)),
        accepted_history=[prior],
        public_key_spki_der=_fixture_p256_spki("manifest fixture"),
    )


def drive_provenance(raw: bytes) -> None:
    genesis = canonical.load_canonical(read("manifest-genesis.jcs.json"), "manifest")
    row = _artifact_row("oci-wallet-provider")
    identity_module.validate_provenance_statement(
        canonical.load_canonical(raw, "provenance"),
        artifact_id=row["artifact_id"],
        artifact_digest=row["artifact_digest"],
        source_commit=genesis["source_commit"],
        implementation_lock_index_digest=genesis["implementation_lock_index_digest"],
    )


def drive_dsse(raw: bytes) -> None:
    identity_module.validate_dsse_envelope(
        raw,
        expected_payload=read("provenance-statement.jcs.json"),
        public_key_spki_der=_fixture_p256_spki("provenance fixture"),
    )


def drive_transparency(raw: bytes) -> None:
    identity_module._validate_transparency_bundle_structure(  # type: ignore[attr-defined]
        raw, manifest_jws=_structural_manifest_jws()
    )


def _artifact_row(artifact_id: str) -> dict:
    value = canonical.load_canonical(read("artifact-set.jcs.json"), "artifact set")
    for row in value["artifacts"]:
        if row["artifact_id"] == artifact_id:
            return row
    raise AssertionError(f"fixture artifact set has no row {artifact_id!r}")


def drive_feed_bundle(raw: bytes) -> None:
    supply_chain.validate_feed_bundle(raw)


def drive_feed_oci(raw: bytes) -> None:
    supply_chain.validate_feed_oci_manifest(raw, feed_id="TRIVY_DB")


def drive_trivy_lock(raw: bytes) -> None:
    supply_chain.validate_trivy_trust_lock(raw)


def drive_capsule(raw: bytes) -> None:
    trust_capsule.validate_capsule(
        raw,
        run_id=FIXTURE_RUN_ID,
        expected_bootstrap_spki_sha256=_capsule_pin(),
        manifest_issued_at="2026-08-01T00:00:00Z",
    )


def drive_cut_record(raw: bytes) -> None:
    cut_record.validate_cut_record_structure(raw)


def _capsule_pin() -> str:
    value = canonical.load_canonical(read("trust-capsule.jcs.json"), "trust capsule")
    return value["bootstrap_signer_spki_sha256"]


FIXTURE_RUN_ID = "ABEiM0RVZneImaq7zN3u_w"
FIXTURE_KEY_VERSION = "A" * 43
FIXTURE_ES256_SIGNATURE = bytes(range(1, 65))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _manifest_jws(payload: bytes | None = None) -> bytes:
    body = read("manifest-genesis.jcs.json") if payload is None else payload
    header = canonical.canonicalize(
        {
            "alg": "ES256",
            "kid": f"{identity_module.MANIFEST_KEY_ID}.{FIXTURE_KEY_VERSION}",
            "typ": identity_module.MANIFEST_TYP,
        }
    )
    signing_input = f"{_b64url(header)}.{_b64url(body)}".encode("ascii")
    signature = foundation._es256_sign(signing_input, "manifest fixture")
    return signing_input + b"." + _b64url(signature).encode("ascii")


def _structural_manifest_jws(payload: bytes | None = None) -> bytes:
    """Recreate the legacy fixture JWS used only by structural bundle vectors."""

    body = read("manifest-genesis.jcs.json") if payload is None else payload
    header = canonical.canonicalize(
        {
            "alg": "ES256",
            "kid": f"{identity_module.MANIFEST_KEY_ID}.{FIXTURE_KEY_VERSION}",
            "typ": identity_module.MANIFEST_TYP,
        }
    )
    return (
        f"{_b64url(header)}.{_b64url(body)}."
        f"{_b64url(FIXTURE_ES256_SIGNATURE)}"
    ).encode("ascii")


def _fixture_p256_spki(label: str) -> bytes:
    point = foundation._p256_multiply(foundation._p256_private_scalar(label))
    if point is None:
        raise AssertionError("fixture P-256 public key is the point at infinity")
    x, y = point
    return release_crypto.P256_SPKI_PREFIX + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _fixture_jws(payload: dict, *, typ: str, logical_key: str, signer: str) -> bytes:
    version = _b64url(
        bytes.fromhex(canonical.sha256_hex(_fixture_p256_spki(signer)))
    )
    header = canonical.canonicalize(
        {"alg": "ES256", "kid": f"{logical_key}.{version}", "typ": typ}
    )
    body = canonical.canonicalize(payload)
    signing_input = f"{_b64url(header)}.{_b64url(body)}".encode("ascii")
    signature = foundation._es256_sign(signing_input, signer)
    return signing_input + b"." + _b64url(signature).encode("ascii")


def _canonical_trust_payloads(
    *, bootstrap_signer: str, projection_signer: str
) -> tuple[dict, dict, bytes, bytes]:
    """Project canonical trust payload fixtures onto exact fixture public keys."""

    capsule = canonical.load_canonical(read("trust-capsule.jcs.json"), "capsule")
    bootstrap_payload = canonical.parse_strict(
        canonical.decode_base64url_segment(
            capsule["bootstrap_compact_jws"].split(".")[1],
            "fixture bootstrap payload",
        ),
        "fixture bootstrap payload",
    )
    projection_envelope = canonical.parse_strict(
        canonical.decode_base64url_segment(
            capsule["initial_trust_projection_compact_jws"].split(".")[1],
            "fixture projection envelope",
        ),
        "fixture projection envelope",
    )
    projection_payload = projection_envelope["payload"]
    bootstrap_spki = _fixture_p256_spki(bootstrap_signer)
    projection_spki = _fixture_p256_spki(projection_signer)

    def replace_key(rows: list[dict], logical: str, spki: bytes) -> str:
        digest = canonical.sha256_hex(spki)
        kid = logical + "." + _b64url(bytes.fromhex(digest))
        matches = [
            row
            for row in rows
            if row["logical_key_id"] == logical
            and (
                row["state"] == "CURRENT"
                or (
                    logical == trust_capsule.BOOTSTRAP_KEY_ID
                    and row["state"] == "RETIRED_VALIDATION_ONLY"
                )
            )
        ]
        if len(matches) != 1:
            raise AssertionError(f"canonical trust fixture has no unique {logical} row")
        row = matches[0]
        row["key_version_id"] = kid
        row["spki_sha256"] = digest
        row["public_jwk"] = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(spki[-64:-32]),
            "y": _b64url(spki[-32:]),
        }
        return kid

    bootstrap_kid = replace_key(
        bootstrap_payload["key_history"],
        trust_capsule.BOOTSTRAP_KEY_ID,
        bootstrap_spki,
    )
    projection_kid = replace_key(
        bootstrap_payload["key_history"],
        trust_capsule.PROJECTION_KEY_ID,
        projection_spki,
    )
    replace_key(
        projection_payload["key_history"],
        trust_capsule.BOOTSTRAP_KEY_ID,
        bootstrap_spki,
    )
    replace_key(
        projection_payload["key_history"],
        trust_capsule.PROJECTION_KEY_ID,
        projection_spki,
    )
    projection_history = {
        row["logical_key_id"]: row
        for row in projection_payload["key_history"]
        if row["state"] == "CURRENT"
    }
    for domain in projection_payload["trust_domains"]:
        for leaf in domain["leaf_records"]:
            history = projection_history[leaf["logical_key_id"]]
            leaf["key_version_id"] = history["key_version_id"]
            leaf["leaf_spki_sha256"] = history["spki_sha256"]
            history["certificate_der_sha256"] = leaf["leaf_der_sha256"]
            bootstrap_history = next(
                row
                for row in bootstrap_payload["key_history"]
                if row["logical_key_id"] == leaf["logical_key_id"]
            )
            bootstrap_history["certificate_der_sha256"] = leaf["leaf_der_sha256"]
    bootstrap_payload["bootstrap_signer_spki_sha256"] = canonical.sha256_hex(
        bootstrap_spki
    )
    bootstrap_payload[
        "initial_trust_projection_signer_key_version_id"
    ] = projection_kid
    if not bootstrap_kid.startswith(trust_capsule.BOOTSTRAP_KEY_ID + "."):
        raise AssertionError("fixture bootstrap key identifier is malformed")
    return bootstrap_payload, projection_payload, bootstrap_spki, projection_spki


def _linked_manifest_jws(payload: bytes, prior_jws: bytes) -> bytes:
    value = canonical.require_object(canonical.load_canonical(payload, "manifest"), "manifest")
    value["previous_digest"] = canonical.sha256_hex(prior_jws)
    return _manifest_jws(canonical.canonicalize(value))


def _dsse_envelope(
    payload: bytes,
    *,
    signer: str = "provenance fixture",
    logical_key: str = identity_module.PROVENANCE_SIGNER_KEY_ID,
) -> bytes:
    signature = foundation._es256_sign(
        identity_module.dsse_pae(identity_module.DSSE_PAYLOAD_TYPE, payload),
        signer,
    )
    return canonical.canonicalize(
        {
            "payload": base64.b64encode(payload).decode("ascii"),
            "payloadType": identity_module.DSSE_PAYLOAD_TYPE,
            "signatures": [
                {
                    "keyid": (
                        f"{logical_key}."
                        f"{FIXTURE_KEY_VERSION}"
                    ),
                    "sig": base64.b64encode(signature).decode("ascii"),
                }
            ],
        }
    )


def _trusted_time_proof() -> bytes:
    return _fixture_jws(
        {
            "profile_id": "synthetic-trusted-time-v1",
            "run_id": FIXTURE_RUN_ID,
            "client_challenge": _b64url(bytes(range(32))),
            "anchor_sequence": 1,
            "anchor_digest": "a" * 64,
            "server_time": "2026-08-01T00:00:00Z",
            "expires_at": "2026-08-01T00:01:00Z",
        },
        typ="application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws",
        logical_key="trusted-time-signer",
        signer="trusted time fixture",
    )


def _fixture_der_signature(p1363: bytes) -> bytes:
    encoded = []
    for raw in (p1363[:32], p1363[32:]):
        value = raw.lstrip(b"\0") or b"\0"
        if value[0] & 0x80:
            value = b"\0" + value
        encoded.append(b"\x02" + bytes([len(value)]) + value)
    content = b"".join(encoded)
    return b"\x30" + bytes([len(content)]) + content


def _ustar(rows: list[dict]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for row in rows:
            info = tarfile.TarInfo(row["path"])
            info.type = row.get("type", tarfile.REGTYPE)
            info.mode = row.get("mode", 0o644)
            info.uid = row.get("uid", 0)
            info.gid = row.get("gid", 0)
            info.mtime = row.get("mtime", 0)
            info.uname = row.get("uname", "")
            info.gname = row.get("gname", "")
            info.linkname = row.get("linkname", "")
            content = row.get("content", b"")
            info.size = len(content) if info.type in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
            archive.addfile(info, io.BytesIO(content) if info.size else None)
    # tarfile pads to a record boundary; the simulator contract requires only
    # the two semantic zero blocks.
    stored = buffer.getvalue()
    last_nonzero = max(index for index, octet in enumerate(stored) if octet)
    logical_end = ((last_nonzero // 512) + 1) * 512
    return stored[:logical_end] + (b"\0" * 1024)


def _pax_tar(
    rows: list[dict], *, global_pax_headers: dict[str, str] | None = None
) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer,
        mode="w",
        format=tarfile.PAX_FORMAT,
        pax_headers=global_pax_headers,
    ) as archive:
        for row in rows:
            info = tarfile.TarInfo(row["path"])
            info.type = row.get("type", tarfile.REGTYPE)
            info.mode = row.get("mode", 0o644)
            info.uid = row.get("uid", 0)
            info.gid = row.get("gid", 0)
            info.mtime = row.get("mtime", 0)
            info.uname = row.get("uname", "")
            info.gname = row.get("gname", "")
            info.linkname = row.get("linkname", "")
            info.pax_headers = row.get("pax_headers", {})
            content = row.get("content", b"")
            info.size = len(content) if info.type in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
            archive.addfile(info, io.BytesIO(content) if info.size else None)
    stored = buffer.getvalue()
    last_nonzero = max(index for index, octet in enumerate(stored) if octet)
    logical_end = ((last_nonzero // 512) + 1) * 512
    return stored[:logical_end] + (b"\0" * 1024)


def _rewrite_ustar_header_checksum(raw: bytes, *, offset: int = 0) -> bytes:
    """Recompute one tar header checksum after a semantic header mutation."""

    mutable = bytearray(raw)
    checksum_start = offset + 148
    mutable[checksum_start : checksum_start + 8] = b" " * 8
    checksum = sum(mutable[offset : offset + 512])
    encoded = f"{checksum:06o}\0 ".encode("ascii")
    if len(encoded) != 8:
        raise AssertionError("fixture tar checksum does not fit the ustar field")
    mutable[checksum_start : checksum_start + 8] = encoded
    return bytes(mutable)


def _zstd_compress(raw: bytes) -> bytes:
    """Create a deterministic one-frame zstd fixture through the platform ABI."""

    library = ctypes.util.find_library("zstd")
    if library is None:
        raise AssertionError("libzstd is required by the profile-permitted zstd lane")
    zstd = ctypes.CDLL(library)
    zstd.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_compressBound.restype = ctypes.c_size_t
    capacity = int(zstd.ZSTD_compressBound(len(raw)))
    destination = ctypes.create_string_buffer(capacity)
    source = ctypes.create_string_buffer(raw)
    zstd.ZSTD_compress.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_int,
    ]
    zstd.ZSTD_compress.restype = ctypes.c_size_t
    written = int(
        zstd.ZSTD_compress(destination, capacity, source, len(raw), 3)
    )
    zstd.ZSTD_isError.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_isError.restype = ctypes.c_uint
    if zstd.ZSTD_isError(written):
        raise AssertionError("libzstd failed to create the test fixture")
    return destination.raw[:written]


def _zstd_compress_without_content_size(raw: bytes) -> bytes:
    """Create a valid frame whose header deliberately omits content size."""

    library = ctypes.util.find_library("zstd")
    if library is None:
        raise AssertionError("libzstd is required by the profile-permitted zstd lane")
    zstd = ctypes.CDLL(library)
    zstd.ZSTD_createCCtx.restype = ctypes.c_void_p
    zstd.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
    zstd.ZSTD_CCtx_setParameter.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
    ]
    zstd.ZSTD_CCtx_setParameter.restype = ctypes.c_size_t
    zstd.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_compressBound.restype = ctypes.c_size_t
    zstd.ZSTD_compress2.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    zstd.ZSTD_compress2.restype = ctypes.c_size_t
    zstd.ZSTD_isError.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_isError.restype = ctypes.c_uint
    context = zstd.ZSTD_createCCtx()
    if not context:
        raise AssertionError("libzstd failed to allocate a compression context")
    try:
        # ZSTD_c_contentSizeFlag is stable ABI parameter 200.  Zero means the
        # frame header carries no declared decompressed size.
        configured = int(zstd.ZSTD_CCtx_setParameter(context, 200, 0))
        if zstd.ZSTD_isError(configured):
            raise AssertionError("libzstd refused contentSizeFlag=0")
        capacity = int(zstd.ZSTD_compressBound(len(raw)))
        destination = ctypes.create_string_buffer(capacity)
        source = ctypes.create_string_buffer(raw)
        written = int(
            zstd.ZSTD_compress2(
                context, destination, capacity, source, len(raw)
            )
        )
        if zstd.ZSTD_isError(written):
            raise AssertionError("libzstd failed to create the unknown-size fixture")
        return destination.raw[:written]
    finally:
        zstd.ZSTD_freeCCtx(context)


def _zip_bytes(rows: list[dict], *, comment: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for row in rows:
            info = zipfile.ZipInfo(row["path"])
            info.compress_type = row.get("method", zipfile.ZIP_DEFLATED)
            info.create_system = 3
            mode = row.get("mode", 0o100644)
            info.external_attr = mode << 16
            archive.writestr(info, row.get("content", b""))
        archive.comment = comment
    return buffer.getvalue()


@functools.lru_cache(maxsize=1)
def _zip64_osv_archive_fixture() -> bytes:
    """Build the smallest entry-count-forced ZIP64 OSV archive once per run."""

    content = json.dumps(
        {"id": "OSV-2026-1", "modified": "2026-08-01T00:00:00Z"},
        separators=(",", ":"),
    ).encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", allowZip64=True) as archive:
        for index in range(65536):
            info = zipfile.ZipInfo(f"OSV-{index:07d}.json")
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    raw = buffer.getvalue()
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 20 or raw[eocd - 20 : eocd - 16] != b"PK\x06\x07":
        raise AssertionError("65,536-entry fixture did not use ZIP64")
    return raw


def _without_zip64_end_records(raw: bytes) -> bytes:
    """Excise only the ZIP64 EOCD and locator, retaining the classic record."""

    classic_eocd = raw.rfind(b"PK\x05\x06")
    locator = classic_eocd - 20
    if locator < 0 or raw[locator : locator + 4] != b"PK\x06\x07":
        raise AssertionError("ZIP64 locator is absent")
    zip64_eocd = struct.unpack_from("<Q", raw, locator + 8)[0]
    record_size = struct.unpack_from("<Q", raw, zip64_eocd + 4)[0]
    if zip64_eocd + 12 + record_size != locator:
        raise AssertionError("ZIP64 EOCD does not end immediately before its locator")
    if classic_eocd - zip64_eocd != 76:
        raise AssertionError("fixture does not have the expected 76-octet ending")
    return raw[:zip64_eocd] + raw[classic_eocd:]


def _zip64_with_extended_end_record(raw: bytes, extra: bytes) -> bytes:
    """Put separately undeclared octets in the otherwise fixed ZIP64 ending."""

    classic_eocd = raw.rfind(b"PK\x05\x06")
    locator = classic_eocd - 20
    if locator < 0 or raw[locator : locator + 4] != b"PK\x06\x07":
        raise AssertionError("ZIP64 locator is absent")
    zip64_eocd = struct.unpack_from("<Q", raw, locator + 8)[0]
    record_size = struct.unpack_from("<Q", raw, zip64_eocd + 4)[0]
    if record_size != 44 or zip64_eocd + 12 + record_size != locator:
        raise AssertionError("fixture does not have the fixed 56-octet ZIP64 record")
    extended = bytearray(raw[:locator] + extra + raw[locator:])
    struct.pack_into("<Q", extended, zip64_eocd + 4, record_size + len(extra))
    return bytes(extended)


def _one_member_osv_zip64_ending_fixture(
    *, classic_disk_entries: int = 1
) -> bytes:
    """Add one exact fixed ZIP64 ending to a schema-valid one-member archive."""

    content = json.dumps(
        {"id": "OSV-2026-ZIP64", "modified": "2026-08-01T00:00:00Z"},
        separators=(",", ":"),
    ).encode("utf-8")
    raw = _zip_bytes(
        [
            {
                "path": "OSV-2026-ZIP64.json",
                "content": content,
                "method": zipfile.ZIP_STORED,
            }
        ]
    )
    classic_offset = raw.rfind(b"PK\x05\x06")
    if classic_offset < 0:
        raise AssertionError("one-member fixture has no classic ZIP end record")
    classic = struct.unpack_from("<4s4H2LH", raw, classic_offset)
    zip64 = struct.pack(
        "<4sQ2H2L4Q",
        b"PK\x06\x06",
        44,
        45,
        45,
        classic[1],
        classic[2],
        classic[3],
        classic[4],
        classic[5],
        classic[6],
    )
    locator = struct.pack(
        "<4sLQL", b"PK\x06\x07", classic[1], classic_offset, 1
    )
    stored_classic = (
        classic[0],
        classic[1],
        classic[2],
        classic_disk_entries,
        classic[4],
        classic[5],
        classic[6],
        classic[7],
    )
    return (
        raw[:classic_offset]
        + zip64
        + locator
        + struct.pack("<4s4H2LH", *stored_classic)
    )


def _zip_with_second_structural_end_record(raw: bytes) -> bytes:
    """Append a copied central row and a second structurally valid EOCD."""

    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise AssertionError("ZIP fixture has no end record")
    central_offset = struct.unpack_from("<L", raw, eocd + 16)[0]
    name_size, extra_size, comment_size = struct.unpack_from(
        "<3H", raw, central_offset + 28
    )
    row_end = central_offset + 46 + name_size + extra_size + comment_size
    central_row = raw[central_offset:row_end]
    appended_offset = len(raw)
    appended_eocd = struct.pack(
        "<4s4H2LH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(central_row),
        appended_offset,
        0,
    )
    return raw + central_row + appended_eocd


def _zip_with_apk_signing_block(raw: bytes) -> bytes:
    """Insert a specification-shaped v2/v3 block before the ZIP directory."""

    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise AssertionError("APK fixture has no ZIP end record")
    central_offset = struct.unpack_from("<L", raw, eocd + 16)[0]

    def pair(pair_id: int, value: bytes) -> bytes:
        return struct.pack("<Q", 4 + len(value)) + struct.pack("<L", pair_id) + value

    v2 = pair(0x7109871A, b"v2-synthetic-signature-record")
    v3 = pair(0xF05368C0, b"v3-synthetic-signature-record")
    base_without_padding_value = 8 + len(v2) + len(v3) + 12 + 8 + 16
    padding_length = (-(central_offset + base_without_padding_value)) % 4096
    pairs = v2 + v3 + pair(0x42726577, b"\0" * padding_length)
    block_size = len(pairs) + 8 + 16
    block = (
        struct.pack("<Q", block_size)
        + pairs
        + struct.pack("<Q", block_size)
        + b"APK Sig Block 42"
    )
    if len(block) != block_size + 8:
        raise AssertionError("APK Signing Block size relation is inconsistent")

    signed = bytearray(raw[:central_offset] + block + raw[central_offset:])
    struct.pack_into("<L", signed, eocd + len(block) + 16, central_offset + len(block))
    if (central_offset + len(block)) % 4096:
        raise AssertionError("APK fixture central directory is not 4096-aligned")
    return bytes(signed)


def _zip_with_undeclared_gap(raw: bytes, gap: bytes) -> bytes:
    """Insert non-ZIP octets before the central directory for a negative case."""

    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise AssertionError("ZIP fixture has no end record")
    central_offset = struct.unpack_from("<L", raw, eocd + 16)[0]
    mutated = bytearray(raw[:central_offset] + gap + raw[central_offset:])
    struct.pack_into("<L", mutated, eocd + len(gap) + 16, central_offset + len(gap))
    return bytes(mutated)


AUXILIARY_FIXTURES = (
    "cyclonedx-bom-1.6.schema.json.b64",
    "osv-schema-v1.8.0.json.b64",
)

POSITIVE_FIXTURES = (
    "artifact-set.jcs.json",
    "manifest-genesis.jcs.json",
    "manifest-policy-only-kill.jcs.json",
    "manifest-artifact-changing.jcs.json",
    "provenance-statement.jcs.json",
    "dsse-envelope.jcs.json",
    "transparency-bundle.jcs.json",
    "feed-bundle.jcs.json",
    "feed-oci-manifest.jcs.json",
    "trivy-trust-pending.jcs.json",
    "trivy-trust-accepted.jcs.json",
    "trust-capsule.jcs.json",
    "trust-projection-history.json",
)

NEGATIVE_FIXTURES = (
    ("artifact-set.negative-byte-order-mark.json", "AC#1", drive_artifact_set, "byte-order mark is prohibited"),
    ("artifact-set.negative-trailing-octets.json", "AC#1", drive_artifact_set, "not exact RFC 8785 JCS bytes"),
    ("artifact-set.negative-noncanonical-spacing.json", "AC#1", drive_artifact_set, "not exact RFC 8785 JCS bytes"),
    ("artifact-set.negative-duplicate-member.json", "AC#1", drive_artifact_set, "duplicate JSON member name"),
    ("artifact-set.negative-unknown-member.json", "AC#1", drive_artifact_set, "exact fields mismatch"),
    ("artifact-set.negative-twenty-rows.json", "AC#1", drive_artifact_set, "expected exactly 21 rows"),
    ("artifact-set.negative-family-mismatch.json", "AC#1", drive_artifact_set, "artifact_family_id: expected exactly"),
    ("artifact-set.negative-channel-mismatch.json", "AC#1", drive_artifact_set, "channel: expected exactly"),
    ("artifact-set.negative-row-order.json", "AC#1", drive_artifact_set, "not UTF-8 ascending unique"),
    ("artifact-set.negative-signed-simulator.json", "AC#1", drive_artifact_set, "signature_evidence_digest: expected exactly 'NONE'"),
    ("artifact-set.negative-cosign-evidence-split.json", "AC#1", drive_artifact_set, "must equal its provenance digest"),
    ("manifest-negative-genesis-with-policy-lists.jcs.json", "AC#5", drive_manifest_payload, "sequence zero requires minimum equal to current"),
    ("manifest-negative-validity-window.jcs.json", "AC#5", drive_manifest_payload, "exactly issued_at plus 24 hours"),
    ("manifest-negative-head-in-rollback-list.jcs.json", "AC#5", drive_manifest_payload, "may never be a rollback target"),
    ("manifest-negative-source-only-change.jcs.json", "AC#5", drive_manifest_successor, "partial identity change without a new artifact set"),
    # One fixture per identity field that a summary would otherwise let drop.
    # The sixth field is the one AC#5 singles out by name.
    ("manifest-negative-cut-record-only-change.jcs.json", "AC#5", drive_manifest_successor, "partial identity change without a new artifact set"),
    ("manifest-negative-lock-index-only-change.jcs.json", "AC#5", drive_manifest_successor, "partial identity change without a new artifact set"),
    ("manifest-negative-artifact-change-without-build-bump.jcs.json", "AC#5", drive_manifest_successor, "version and build to strictly increase"),
    ("provenance-negative-descriptor-order.jcs.json", "AC#5", drive_provenance, "(SOURCE_COMMIT).uri"),
    ("provenance-negative-descriptor-extra-member.jcs.json", "AC#5", drive_provenance, "unknown=['mediaType']"),
    ("provenance-negative-three-descriptors.jcs.json", "AC#5", drive_provenance, "expected exactly 2 ordered descriptors"),
    ("provenance-negative-two-subjects.jcs.json", "AC#5", drive_provenance, "expected exactly one subject"),
    ("dsse-negative-wrong-signer.jcs.json", "AC#5", drive_dsse, "expected a release-provenance-signer key version"),
    ("dsse-negative-two-signatures.jcs.json", "AC#5", drive_dsse, "expected exactly one signature row"),
    ("transparency-negative-single-witness.jcs.json", "AC#5", drive_transparency, "expected 2..3 rows"),
    ("transparency-negative-duplicate-domain.jcs.json", "AC#5", drive_transparency, "not UTF-8 ascending unique"),
    ("feed-negative-row-order.jcs.json", "AC#4", drive_feed_bundle, "feed_id: expected exactly 'TRIVY_DB'"),
    ("feed-negative-acquisition-window.jcs.json", "AC#4", drive_feed_bundle, "acquisition window"),
    ("feed-negative-generated-before-last-fetch.jcs.json", "AC#4", drive_feed_bundle, "precedes its latest fetch"),
    ("feed-negative-generated-too-late.jcs.json", "AC#4", drive_feed_bundle, "later than the permitted delay"),
    ("feed-oci-negative-layer-media-type.jcs.json", "AC#4", drive_feed_oci, "layers[0].mediaType: expected exactly"),
    ("feed-oci-negative-two-layers.jcs.json", "AC#4", drive_feed_oci, "expected exactly 1 descriptor"),
    ("feed-oci-negative-config.jcs.json", "AC#4", drive_feed_oci, "config.size: expected exactly 2"),
    ("trivy-negative-accepted-missing-field.jcs.json", "AC#4", drive_trivy_lock, "matches 0 of the contracted variants"),
    ("trivy-negative-pending-with-accepted-field.jcs.json", "AC#4", drive_trivy_lock, "matches 0 of the contracted variants"),
    ("trivy-negative-wrong-owner-task.jcs.json", "AC#4", drive_trivy_lock, "owner_task: expected exactly 'BGOW-001.04'"),
    ("capsule-negative-eight-key-ids.jcs.json", "AC#7", drive_capsule, "expected exactly the 9 release key identifiers"),
    ("capsule-negative-head-digest-mismatch.jcs.json", "AC#7", drive_capsule, "required_trust_head_digest: expected exactly"),
    ("capsule-negative-key-id-order.jcs.json", "AC#7", drive_capsule, "not UTF-8 ascending unique"),
    ("cut-record-negative-bare-feed-digest.jcs.json", "AC#2", drive_cut_record, "vulnerability_feed_bundle_digest: expected sha256:"),
    ("cut-record-negative-short-source-commit.jcs.json", "AC#2", drive_cut_record, "source_commit: expected 40 lowercase-hex"),
    ("cut-record-negative-unknown-member.jcs.json", "AC#2", drive_cut_record, "exact fields mismatch"),
)


class CanonicalizerOracleTests(unittest.TestCase):
    """The package's JCS against the repository's own canonical serializer."""

    def test_agrees_with_foundation_over_the_committed_contract_corpus(self) -> None:
        vectors = json.loads(CONTRACT_VECTORS.read_text(encoding="utf-8"))
        cases = 0
        for row in vectors["vectors"]:
            bundle = json.loads(
                (REPOSITORY_ROOT / row["fixture_bundle_path"]).read_text(encoding="utf-8")
            )
            for item in bundle.get("cases") or []:
                parsed = json.loads(item["fixture_jcs"])
                self.assertEqual(
                    canonical.canonicalize(parsed),
                    foundation._jcs(parsed),
                    msg=item["case_id"],
                )
                # Every committed fixture is already canonical, so it is also
                # its own expected output. Without this the comparison above
                # would pass even if both implementations were wrong together.
                self.assertEqual(
                    canonical.canonicalize(parsed).decode("utf-8"), item["fixture_jcs"]
                )
                cases += 1
        self.assertGreater(cases, 100, "the oracle corpus collapsed to almost nothing")

    def test_agrees_with_foundation_where_the_sort_keys_shortcut_does_not(self) -> None:
        # Each value is chosen so that json.dumps(sort_keys=True) differs from
        # RFC 8785: the first pair sorts by UTF-16 code unit rather than code
        # point, and the numbers use the pinned ECMAScript spelling.
        vectors = [
            {"\U0001f600": 1, "ﬀ": 2},
            {"\U00010000": 1, "ﬁ": 2},
            {"value": 1e-7},
            {"value": 1e-6},
            {"value": 1e16},
            {"value": 100.0},
            {"value": -0.0},
        ]
        shortcut_differed = 0
        for value in vectors:
            ours = canonical.canonicalize(value)
            self.assertEqual(ours, foundation._jcs(value), msg=repr(value))
            shortcut = json.dumps(
                value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            if shortcut != ours:
                shortcut_differed += 1
        self.assertEqual(
            shortcut_differed,
            len(vectors),
            "a vector stopped distinguishing JCS from the sort_keys shortcut",
        )

    def test_load_canonical_rejects_every_non_canonical_spelling(self) -> None:
        value = {"b": 1, "a": [1, 2]}
        exact = canonical.canonicalize(value)
        self.assertIsNotNone(canonical.load_canonical(exact))
        for spoiled in (
            canonical.BOM + exact,
            exact + b" ",
            exact.replace(b'{"a"', b'{ "a"'),
            b'{"a":[1,2],"b":1.0}',
        ):
            with self.assertRaises(CanonicalError):
                canonical.load_canonical(spoiled)

    @covers_abuse_cases("RUN_ID_NONCANONICAL_ENCODING")
    def test_run_id_requires_the_canonical_spelling_of_sixteen_octets(self) -> None:
        decoded = base64.urlsafe_b64decode(FIXTURE_RUN_ID + "==")
        self.assertEqual(len(decoded), 16)
        self.assertEqual(canonical.require_run_id(FIXTURE_RUN_ID, "run_id"), FIXTURE_RUN_ID)
        aliases = [
            FIXTURE_RUN_ID[:-1] + suffix
            for suffix in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            if suffix != FIXTURE_RUN_ID[-1]
            and base64.urlsafe_b64decode(FIXTURE_RUN_ID[:-1] + suffix + "==")
            == decoded
        ]
        self.assertTrue(aliases, "fixture must have a noncanonical unused-pad-bit alias")
        for alias in aliases:
            _mapped_rejection(
                self,
                "RUN_ID_NONCANONICAL_ENCODING",
                fixture=alias.encode("ascii"),
                expected_rejection="canonical base64url spelling",
                operation=lambda exact: canonical.require_run_id(
                    exact.decode("ascii"), "run_id"
                ),
            )


class ProfileDriftTests(unittest.TestCase):
    """Transcribed literals against the canonical machine profile."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.distribution = load_profile()["distribution"]
        cls.artifact_profile = cls.distribution["release_artifact_set"]

    def test_ac1_property_ledger_matches_the_pinned_appendix(self) -> None:
        rows = [row._asdict() for row in ac1_properties.AC1_PROPERTIES]
        self.assertEqual(len(rows), 120)
        self.assertEqual(
            {row["identifier"] for row in rows},
            PINNED_AC1_PROPERTY_IDS,
            "AC#1 completeness is the pinned appendix set, not profile prose",
        )
        self.assertEqual(
            {status: sum(row["status"] == status for row in rows) for status in {
                "ENFORCED", "OUTSTANDING", "DISCHARGED_BY_CONSTRUCTION"
            }},
            {"ENFORCED": 114, "OUTSTANDING": 4, "DISCHARGED_BY_CONSTRUCTION": 2},
        )
        self.assertEqual(
            sum(len(row["obligations"]) for row in rows),
            163,
            "the manager-pinned obligation lists must remain exactly 163 obligations",
        )
        serialized = json.dumps(
            rows, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        self.assertEqual(
            hashlib.sha256(serialized).hexdigest(),
            PINNED_AC1_LEDGER_SHA256,
            "an AC#1 identifier, rule, exact pin, status, or obligation drifted",
        )
        enforced = {
            row["identifier"] for row in rows if row["status"] == "ENFORCED"
        }
        self.assertEqual(
            len(AC1_VALUE_PINNED_IDS),
            60,
            "every exact scalar/list/set/allowlist/cardinality pin must be classified",
        )
        self.assertLessEqual(AC1_VALUE_PINNED_IDS, enforced)

    def test_artifact_templates_equal_the_profile(self) -> None:
        expected = self.artifact_profile["artifact_templates"]
        self.assertEqual(list(artifact_set_module.ARTIFACT_TEMPLATES), expected)
        self.assertEqual(
            list(artifact_set_module.REQUIRED_ARTIFACT_IDS),
            self.artifact_profile["required_artifact_ids"],
        )
        self.assertEqual(
            list(artifact_set_module.IOS_WALLET_FAMILY_ROWS),
            self.artifact_profile["ios_wallet_family_rows"],
        )

    def test_artifact_set_field_and_cardinality_literals_equal_the_profile(self) -> None:
        self.assertEqual(
            list(artifact_set_module.ARTIFACT_SET_EXACT_FIELDS),
            self.artifact_profile["exact_fields"],
        )
        self.assertEqual(
            list(artifact_set_module.ARTIFACT_ROW_EXACT_FIELDS),
            self.artifact_profile["artifact_row_exact_fields"],
        )
        self.assertEqual(
            list(artifact_set_module.ARTIFACT_TEMPLATE_EXACT_FIELDS),
            self.artifact_profile["artifact_template_exact_fields"],
        )
        self.assertEqual(
            artifact_set_module.ARTIFACT_ROW_CARDINALITY,
            self.artifact_profile["artifact_row_cardinality"],
        )
        self.assertEqual(
            artifact_set_module.ARTIFACT_FAMILY_CARDINALITY,
            self.artifact_profile["artifact_family_cardinality"],
        )
        self.assertEqual(
            list(artifact_set_module.ALLOWED_SIGNATURE_SCHEMES),
            self.artifact_profile["allowed_signature_schemes"],
        )

    def test_manifest_and_identity_fields_equal_the_profile(self) -> None:
        self.assertEqual(
            list(identity_module.MANIFEST_EXACT_FIELDS), self.distribution["manifest_fields"]
        )
        identity = self.distribution["platform_application_identity_and_version"]
        self.assertEqual(
            list(identity_module.ARTIFACT_IDENTITY_FIELDS),
            identity["artifact_identity_tuple_fields"],
        )
        self.assertEqual(
            list(identity_module.DEVICE_SIGNING_LANES),
            self.distribution["device_signing_lane_allowed_values"],
        )
        self.assertEqual(artifact_set_module.RUN_SUFFIX_PREFIX, identity["run_suffix_prefix"])

    def test_provenance_literals_equal_the_profile(self) -> None:
        provenance = self.artifact_profile["provenance_profile"]
        self.assertEqual(identity_module.DSSE_PAYLOAD_TYPE, provenance["payload_type"])
        self.assertEqual(identity_module.IN_TOTO_STATEMENT_TYPE, provenance["statement_type"])
        self.assertEqual(identity_module.SLSA_PREDICATE_TYPE, provenance["predicate_type"])
        self.assertEqual(identity_module.BUILDER_ID, provenance["builder_id"])
        self.assertEqual(identity_module.BUILD_TYPE, provenance["build_type"])
        self.assertEqual(
            list(identity_module.EXTERNAL_PARAMETERS_EXACT_FIELDS),
            provenance["external_parameters_exact_fields"],
        )
        self.assertEqual(
            identity_module.RESOLVED_DEPENDENCY_CARDINALITY,
            provenance["resolved_dependencies_cardinality"],
        )
        self.assertEqual(
            list(identity_module.RESOLVED_DEPENDENCY_ORDER),
            provenance["resolved_dependency_order"],
        )
        self.assertEqual(
            list(identity_module.RESOLVED_DEPENDENCY_EXACT_FIELDS),
            provenance["resolved_dependency_resource_descriptor_exact_fields"],
        )
        self.assertEqual(
            identity_module.SOURCE_COMMIT_URI_TEMPLATE.format(source_commit="{lowercase_source_commit}"),
            provenance["resolved_dependency_source_commit_uri"],
        )
        self.assertEqual(
            identity_module.LOCK_INDEX_URI_TEMPLATE.format(
                digest="{lowercase_implementation_lock_index_digest}"
            ),
            provenance["resolved_dependency_lock_index_uri"],
        )

    def test_transparency_and_manifest_wire_literals_equal_the_profile(self) -> None:
        bundle = self.distribution["retrieval_contract"]["transparency_bundle"]
        self.assertEqual(
            list(identity_module.TRANSPARENCY_BUNDLE_EXACT_FIELDS), bundle["exact_fields"]
        )
        self.assertEqual(
            list(identity_module.WITNESS_ROW_EXACT_FIELDS), bundle["witness_row_exact_fields"]
        )
        self.assertEqual(
            list(identity_module.WITNESS_DOMAIN_ALLOWLIST), bundle["witness_domain_allowlist"]
        )
        self.assertEqual(
            identity_module.TRANSPARENCY_BUNDLE_MAXIMUM_BYTES, bundle["maximum_response_bytes"]
        )
        wire = load_profile()["project_wire_formats"]["signed_artifacts"]["release_manifest"]
        self.assertEqual(identity_module.MANIFEST_TYP, wire["typ"])
        self.assertEqual(identity_module.MANIFEST_KEY_ID, wire["key_id"])
        self.assertEqual(list(identity_module.MANIFEST_EXACT_FIELDS), wire["payload_fields"])


class PositiveFixtureTests(unittest.TestCase):
    def test_every_positive_fixture_is_exact_canonical_bytes(self) -> None:
        for name in POSITIVE_FIXTURES:
            raw = read(name)
            self.assertEqual(
                raw, foundation._jcs(json.loads(raw.decode("utf-8"))), msg=name
            )

    @covers_abuse_cases("ARTIFACT_SET_DRIFT")
    def test_artifact_set_validates_and_binds_its_manifest_digest(self) -> None:
        raw = read("artifact-set.jcs.json")
        value = artifact_set_module.validate_artifact_set(raw)
        self.assertEqual(len(value["artifacts"]), 21)
        self.assertEqual(
            len({row["artifact_family_id"] for row in value["artifacts"]}), 20
        )
        genesis = canonical.load_canonical(read("manifest-genesis.jcs.json"), "manifest")
        self.assertEqual(
            artifact_set_module.artifact_set_digest(raw), genesis["artifact_set_digest"]
        )
        drifted = copy.deepcopy(value)
        drifted["artifacts"][0]["channel"] = "ATTACKER_CHANNEL"
        _mapped_rejection(
            self,
            "ARTIFACT_SET_DRIFT",
            fixture=canonical.canonicalize(drifted),
            expected_rejection="channel",
            operation=artifact_set_module.validate_artifact_set,
        )

    def test_template_table_invariant_holds(self) -> None:
        artifact_set_module.check_template_table()

    def test_platform_identity_uses_all_thirty_two_run_nybbles(self) -> None:
        run_id = canonical.load_canonical(read("artifact-set.jcs.json"), "artifact set")["run_id"]
        suffix = artifact_set_module.run_suffix(run_id)
        self.assertEqual(suffix, "r00112233445566778899aabbccddeeff")
        self.assertEqual(len(suffix) - 1, 32)
        self.assertEqual(
            artifact_set_module.android_application_id(run_id, "wallet"),
            "bg.openwallet.synthetic.r00112233445566778899aabbccddeeff.wallet",
        )
        self.assertEqual(
            artifact_set_module.ios_bundle_identifier(run_id),
            "bg.openwallet.synthetic.r00112233445566778899aabbccddeeff.wallet",
        )

    def test_version_and_build_grammar_accepts_and_rejects(self) -> None:
        self.assertEqual(artifact_set_module.require_release_version("1.0.0", "v"), (1, 0, 0))
        self.assertEqual(artifact_set_module.require_release_version("999.999.999", "v"), (999, 999, 999))
        for bad in ("1.0", "1.0.0.0", "01.0.0", "1.0.1000", "1.0.0-rc1", " 1.0.0", "1.0.+0"):
            with self.assertRaises(CanonicalError, msg=bad):
                artifact_set_module.require_release_version(bad, "v")
        self.assertEqual(artifact_set_module.require_build_id("2100000000", "b"), 2100000000)
        for bad in ("0", "01", "2100000001", "-1", "1.0", ""):
            with self.assertRaises(CanonicalError, msg=bad):
                artifact_set_module.require_build_id(bad, "b")

    def test_successor_classification_and_kill_state(self) -> None:
        genesis = _manifest_jws()
        kill = _linked_manifest_jws(read("manifest-policy-only-kill.jcs.json"), genesis)
        changing = _linked_manifest_jws(
            read("manifest-artifact-changing.jcs.json"), genesis
        )
        key = _fixture_p256_spki("manifest fixture")
        self.assertEqual(
            identity_module.classify_successor(
                genesis, kill, accepted_history=[genesis], public_key_spki_der=key
            ),
            identity_module.POLICY_ONLY,
        )
        self.assertEqual(
            identity_module.classify_successor(
                genesis, changing, accepted_history=[genesis], public_key_spki_der=key
            ),
            identity_module.ARTIFACT_CHANGING,
        )
        genesis_payload = identity_module.validate_manifest_jws(
            genesis, public_key_spki_der=key
        )
        kill_payload = identity_module.validate_manifest_jws(
            kill, public_key_spki_der=key
        )
        self.assertTrue(identity_module.is_admissible(genesis_payload))
        # A valid policy-only successor may block its own artifact. The head is
        # accepted as policy and the artifact stops being installable.
        self.assertFalse(identity_module.is_admissible(kill_payload))
        self.assertEqual(
            identity_module.artifact_identity(genesis_payload),
            identity_module.artifact_identity(kill_payload),
        )
        unlinked = canonical.require_object(
            canonical.load_canonical(
                read("manifest-policy-only-kill.jcs.json"), "unlinked successor"
            ),
            "unlinked successor",
        )
        unlinked["previous_digest"] = "f" * 64
        with self.assertRaisesRegex(CanonicalError, "accepted history head"):
            identity_module.classify_successor(
                genesis,
                _manifest_jws(canonical.canonicalize(unlinked)),
                accepted_history=[genesis],
                public_key_spki_der=key,
            )

    def test_manifest_policy_versions_resolve_to_accepted_artifact_history(self) -> None:
        genesis = _manifest_jws()
        key = _fixture_p256_spki("manifest fixture")
        base = canonical.load_canonical(
            read("manifest-policy-only-kill.jcs.json"), "policy successor"
        )
        cases = (
            ("minimum_supported_version", {"minimum_supported_version": "0.9.0"}),
            ("blocked_versions", {"blocked_versions": ["0.9.0"]}),
        )
        for field, changes in cases:
            candidate = copy.deepcopy(base)
            candidate.update(changes)
            linked = _linked_manifest_jws(canonical.canonicalize(candidate), genesis)
            with self.subTest(field=field), self.assertRaisesRegex(
                CanonicalError, f"{field} references versions absent"
            ):
                identity_module.admit_manifest_jws(
                    linked,
                    accepted_history=[genesis],
                    public_key_spki_der=key,
                )

        changing = canonical.load_canonical(
            read("manifest-artifact-changing.jcs.json"), "artifact successor"
        )
        changing["version"] = "2.0.0"
        changing_jws = _linked_manifest_jws(
            canonical.canonicalize(changing), genesis
        )
        identity_module.admit_manifest_jws(
            changing_jws,
            accepted_history=[genesis],
            public_key_spki_der=key,
        )

        blocked_new_head = copy.deepcopy(changing)
        blocked_new_head["blocked_versions"] = ["2.0.0"]
        with self.assertRaisesRegex(CanonicalError, "must itself be admissible"):
            identity_module.admit_manifest_jws(
                _linked_manifest_jws(
                    canonical.canonicalize(blocked_new_head), genesis
                ),
                accepted_history=[genesis],
                public_key_spki_der=key,
            )

        future_artifact = copy.deepcopy(changing)
        future_artifact["minimum_supported_version"] = "3.0.0"
        with self.assertRaisesRegex(CanonicalError, "must itself be admissible"):
            identity_module.admit_manifest_jws(
                _linked_manifest_jws(
                    canonical.canonicalize(future_artifact), genesis
                ),
                accepted_history=[genesis],
                public_key_spki_der=key,
            )
        compatible = copy.deepcopy(changing)
        compatible.update(
            {
                "sequence": 2,
                "issued_at": "2026-08-01T02:00:00Z",
                "expires_at": "2026-08-02T02:00:00Z",
                "previous_digest": canonical.sha256_hex(changing_jws),
                "compatible_rollback_versions": ["1.5.0"],
            }
        )
        with self.assertRaisesRegex(
            CanonicalError,
            "compatible_rollback_versions references versions absent",
        ):
            identity_module.admit_manifest_jws(
                _manifest_jws(canonical.canonicalize(compatible)),
                accepted_history=[genesis, changing_jws],
                public_key_spki_der=key,
            )

    def test_policy_only_future_minimum_kill_and_exact_list_invariants(self) -> None:
        genesis = _manifest_jws()
        key = _fixture_p256_spki("manifest fixture")
        policy = canonical.load_canonical(
            read("manifest-policy-only-kill.jcs.json"), "policy successor"
        )

        future_kill = copy.deepcopy(policy)
        future_kill["minimum_supported_version"] = "2.0.0"
        admitted = identity_module.admit_manifest_jws(
            _linked_manifest_jws(canonical.canonicalize(future_kill), genesis),
            accepted_history=[genesis],
            public_key_spki_der=key,
        )
        self.assertFalse(identity_module.is_admissible(admitted))

        future_block = copy.deepcopy(policy)
        future_block["blocked_versions"] = ["2.0.0"]
        with self.assertRaisesRegex(
            CanonicalError, "blocked_versions references versions absent"
        ):
            identity_module.admit_manifest_jws(
                _linked_manifest_jws(
                    canonical.canonicalize(future_block), genesis
                ),
                accepted_history=[genesis],
                public_key_spki_der=key,
            )

        changing = canonical.load_canonical(
            read("manifest-artifact-changing.jcs.json"), "artifact successor"
        )
        changing["version"] = "2.0.0"
        changing_jws = _linked_manifest_jws(
            canonical.canonicalize(changing), genesis
        )
        identity_module.admit_manifest_jws(
            changing_jws,
            accepted_history=[genesis],
            public_key_spki_der=key,
        )

        rollback_policy = copy.deepcopy(changing)
        rollback_policy.update(
            sequence=2,
            issued_at="2026-08-01T02:00:00Z",
            expires_at="2026-08-02T02:00:00Z",
            previous_digest=canonical.sha256_hex(changing_jws),
            compatible_rollback_versions=["1.0.0"],
        )
        identity_module.admit_manifest_jws(
            _manifest_jws(canonical.canonicalize(rollback_policy)),
            accepted_history=[genesis, changing_jws],
            public_key_spki_der=key,
        )

        blocked_history = copy.deepcopy(rollback_policy)
        blocked_history["blocked_versions"] = ["1.0.0"]
        blocked_history["compatible_rollback_versions"] = []
        identity_module.admit_manifest_jws(
            _manifest_jws(canonical.canonicalize(blocked_history)),
            accepted_history=[genesis, changing_jws],
            public_key_spki_der=key,
        )

        below_minimum = copy.deepcopy(rollback_policy)
        below_minimum["minimum_supported_version"] = "2.0.0"
        with self.assertRaisesRegex(CanonicalError, "at or above the minimum"):
            identity_module.admit_manifest_jws(
                _manifest_jws(canonical.canonicalize(below_minimum)),
                accepted_history=[genesis, changing_jws],
                public_key_spki_der=key,
            )

        blocked_rollback = copy.deepcopy(rollback_policy)
        blocked_rollback["blocked_versions"] = ["1.0.0"]
        with self.assertRaisesRegex(CanonicalError, "must be disjoint"):
            identity_module.admit_manifest_jws(
                _manifest_jws(canonical.canonicalize(blocked_rollback)),
                accepted_history=[genesis, changing_jws],
                public_key_spki_der=key,
            )

        unresolved_rollback = copy.deepcopy(rollback_policy)
        unresolved_rollback["compatible_rollback_versions"] = ["1.5.0"]
        with self.assertRaisesRegex(
            CanonicalError, "absent from accepted historical versions"
        ):
            identity_module.admit_manifest_jws(
                _manifest_jws(canonical.canonicalize(unresolved_rollback)),
                accepted_history=[genesis, changing_jws],
                public_key_spki_der=key,
            )

    def test_rollback_resolves_the_earliest_origin_not_a_later_heartbeat(self) -> None:
        genesis = _manifest_jws()
        changing = _linked_manifest_jws(
            read("manifest-artifact-changing.jcs.json"), genesis
        )
        key = _fixture_p256_spki("manifest fixture")
        heartbeat = copy.deepcopy(
            identity_module.validate_manifest_jws(
                changing, public_key_spki_der=key
            )
        )
        heartbeat.update(
            {
                "sequence": 2,
                "issued_at": "2026-08-01T02:00:00Z",
                "expires_at": "2026-08-02T02:00:00Z",
                "previous_digest": canonical.sha256_hex(changing),
                "compatible_rollback_versions": ["1.0.0"],
            }
        )
        heartbeat_jws = _manifest_jws(canonical.canonicalize(heartbeat))
        origin = identity_module.resolve_rollback(
            [genesis, changing, heartbeat_jws],
            "1.0.0",
            public_key_spki_der=key,
        )
        self.assertEqual(origin["sequence"], 0)
        with self.assertRaises(CanonicalError):
            identity_module.resolve_rollback(
                [genesis, changing, heartbeat_jws],
                "1.0.1",
                public_key_spki_der=key,
            )

    def test_provenance_and_dsse_positives_validate(self) -> None:
        genesis = canonical.load_canonical(read("manifest-genesis.jcs.json"), "manifest")
        row = _artifact_row("oci-wallet-provider")
        statement_bytes = read("provenance-statement.jcs.json")
        identity_module.validate_provenance_statement(
            canonical.load_canonical(statement_bytes, "provenance"),
            artifact_id=row["artifact_id"],
            artifact_digest=row["artifact_digest"],
            source_commit=genesis["source_commit"],
            implementation_lock_index_digest=genesis["implementation_lock_index_digest"],
        )
        envelope = read("dsse-envelope.jcs.json")
        key = _fixture_p256_spki("provenance fixture")
        identity_module.validate_dsse_envelope(
            envelope,
            expected_payload=statement_bytes,
            public_key_spki_der=key,
        )
        forged = canonical.load_canonical(envelope, "dsse")
        decoded = base64.b64decode(forged["signatures"][0]["sig"])
        forged["signatures"][0]["sig"] = base64.b64encode(
            bytes([decoded[0] ^ 1]) + decoded[1:]
        ).decode("ascii")
        with self.assertRaises(CanonicalError):
            identity_module.validate_dsse_envelope(
                canonical.canonicalize(forged),
                expected_payload=statement_bytes,
                public_key_spki_der=key,
            )

    def test_dsse_pae_matches_the_specified_encoding(self) -> None:
        self.assertEqual(
            identity_module.dsse_pae("application/vnd.in-toto+json", b"{}"),
            b"DSSEv1 28 application/vnd.in-toto+json 2 {}",
        )

    def test_transparency_bundle_positive_validates(self) -> None:
        drive_transparency(read("transparency-bundle.jcs.json"))
        malformed = b"not.a.valid-manifest"
        bundle = canonical.load_canonical(read("transparency-bundle.jcs.json"), "bundle")
        bundle["release_manifest_digest"] = canonical.sha256_hex(malformed)
        with self.assertRaises(CanonicalError):
            identity_module.validate_transparency_bundle(
                canonical.canonicalize(bundle), manifest_jws=malformed
            )
        _header, payload, _signature = _structural_manifest_jws().decode("ascii").split(".")
        malformed = f"!.{payload}.!".encode("ascii")
        bundle["release_manifest_digest"] = canonical.sha256_hex(malformed)
        with self.assertRaises(CanonicalError):
            identity_module.validate_transparency_bundle(
                canonical.canonicalize(bundle), manifest_jws=malformed
            )

    def test_manifest_jws_checks_all_segments_header_algorithm_and_key(self) -> None:
        valid = _manifest_jws()
        key = _fixture_p256_spki("manifest fixture")
        identity_module.validate_manifest_jws(valid, public_key_spki_der=key)
        header, payload, signature = valid.decode("ascii").split(".")
        decoded = canonical.load_canonical(
            base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)), "header"
        )
        for field, value in (
            ("alg", "none"),
            ("kid", f"wrong-signer.{FIXTURE_KEY_VERSION}"),
            ("typ", "application/example+jws"),
        ):
            spoiled = dict(decoded)
            spoiled[field] = value
            candidate = (
                f"{_b64url(canonical.canonicalize(spoiled))}.{payload}.{signature}"
            ).encode("ascii")
            with self.assertRaises(CanonicalError, msg=field):
                identity_module.validate_manifest_jws(
                    candidate, public_key_spki_der=key
                )
        with self.assertRaises(CanonicalError):
            identity_module.validate_manifest_jws(
                f"{header}.{payload}.!".encode("ascii"),
                public_key_spki_der=key,
            )
        forged = valid[:-1] + (b"A" if valid[-1:] != b"A" else b"B")
        with self.assertRaisesRegex(CanonicalError, "signature verification failed"):
            identity_module.validate_manifest_jws(
                forged, public_key_spki_der=key
            )


class NegativeFixtureTests(unittest.TestCase):
    def test_every_registered_negative_fixture_is_rejected(self) -> None:
        for name, criterion, driver, expected in NEGATIVE_FIXTURES:
            with self.subTest(fixture=name):
                self.assertRegex(criterion, CRITERION)
                with self.assertRaises(CanonicalError) as raised:
                    driver(read(name))
                self.assertIn(expected, str(raised.exception))

    def test_the_registry_covers_the_fixture_directory_exactly(self) -> None:
        """A fixture that is added, deleted or unregistered fails here.

        Without this, deleting a negative fixture would make the suite greener
        rather than redder, which is the failure mode this whole registry
        exists to prevent.
        """

        on_disk = {path.name for path in FIXTURES.iterdir() if path.is_file()}
        registered = (
            {name for name, _, _, _ in NEGATIVE_FIXTURES}
            | set(POSITIVE_FIXTURES)
            | set(AUXILIARY_FIXTURES)
        )
        self.assertEqual(
            on_disk,
            registered,
            f"unregistered={sorted(on_disk - registered)}, missing={sorted(registered - on_disk)}",
        )

    def test_every_negative_fixture_differs_from_its_positive_base(self) -> None:
        positives = {read(name) for name in POSITIVE_FIXTURES}
        for name, _, _, _ in NEGATIVE_FIXTURES:
            self.assertNotIn(read(name), positives, msg=name)


class SecurityExitRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.record = json.loads(SECURITY_EXIT_RECORD.read_text(encoding="utf-8"))

    def test_every_applicable_abuse_case_maps_to_a_discovered_test(self) -> None:
        security_exit.validate_security_exit_record(
            self.record,
            declared_test_coverage=discovered_abuse_case_coverage(),
        )

    @staticmethod
    def _run_exact_test(reference: str) -> unittest.TestResult:
        class_name, method_name = reference.split(".", 1)
        case_class = globals().get(class_name)
        if not isinstance(case_class, type) or not issubclass(
            case_class, unittest.TestCase
        ):
            raise AssertionError(f"mapped test class {class_name!r} does not exist")
        result = unittest.TestResult()
        unittest.TestSuite([case_class(method_name)]).run(result)
        return result

    def test_deletion_proofs_never_target_a_composite_public_validator(self) -> None:
        public_targets = {
            target
            for target, _mode in DELETION_PROOFS.values()
            if not target.rsplit(".", 1)[-1].startswith("_")
        }
        public_targets.update(
            target
            for table in (
                AC1_DELETION_PROOFS,
                AC1_REPAIR_PROOFS,
                Q3_DELETION_PROOFS,
            )
            for _test, target, _mode in table.values()
            if not target.rsplit(".", 1)[-1].startswith("_")
        )
        public_targets.update(
            target
            for _test, target, _mode in AC1_EXECUTABLE_PROOFS.values()
            if not target.rsplit(".", 1)[-1].startswith("_")
        )
        public_targets.update(
            target
            for registration in AC1_REGISTERED_DELETION_TARGETS.values()
            for target, _mode in registration.values()
            if not target.rsplit(".", 1)[-1].startswith("_")
        )
        self.assertEqual(
            public_targets,
            PUBLIC_SINGLE_PURPOSE_DELETION_HELPERS,
            "a deletion proof may target only a private single-purpose helper "
            "or one explicitly audited public single-purpose helper",
        )

    def test_ac1_obligation_registration_rejects_missing_and_extra_targets(
        self,
    ) -> None:
        property_id = "OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE"
        row = next(
            row
            for row in ac1_properties.AC1_PROPERTIES
            if row.identifier == property_id
        )
        exact = AC1_REGISTERED_DELETION_TARGETS[property_id]
        self.assertEqual(
            _require_exact_obligation_registration(row, exact),
            tuple(exact[obligation] for obligation in row.obligations),
        )

        missing = dict(exact)
        missing.pop(row.obligations[-1])
        with self.assertRaisesRegex(AssertionError, rf"{property_id}.*missing"):
            _require_exact_obligation_registration(row, missing)

        extra = {
            **exact,
            "implementation-only obligation": (
                "release.oci._gzip_decompress",
                "bytes",
            ),
        }
        with self.assertRaisesRegex(AssertionError, rf"{property_id}.*extra"):
            _require_exact_obligation_registration(row, extra)

        duplicate = dict(exact)
        duplicate[row.obligations[-1]] = duplicate[row.obligations[0]]
        with self.assertRaisesRegex(AssertionError, rf"{property_id}.*several"):
            _require_exact_obligation_registration(row, duplicate)

    def test_each_enforced_ac1_row_executes_its_control_and_own_deletion(
        self,
    ) -> None:
        global _ACTIVE_AC1_DELETION_PROOF
        global _ACTIVE_AC1_SURFACE_PROOF
        global _ACTIVE_AC1_OBLIGATION_PROOF
        global _ACTIVE_AC1_TARGET_SWEEP
        global _ACTIVE_AC1_FIXTURE_SHA256
        global _ACTIVE_AC1_REACHABILITY_TEST
        global _ACTIVE_AC1_CASE_PROPERTY
        global _ACTIVE_AC1_TARGET_SWEEP_ROW
        global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE
        global _OBSERVED_AC1_TARGET_SWEEP_REACHED

        enforced_rows = [
            row for row in ac1_properties.AC1_PROPERTIES if row.status == "ENFORCED"
        ]
        self.assertEqual(len(enforced_rows), 114)
        self.assertEqual(
            set(AC1_REGISTERED_DELETION_TARGETS),
            {row.identifier for row in enforced_rows},
            "every ENFORCED row must register exactly its pinned obligations",
        )
        self.assertFalse(
            set(AC1_EXECUTABLE_PROOFS)
            - {row.identifier for row in enforced_rows},
            "the fixed ENFORCED-only deletion obligation must not expand",
        )
        registered_targets: list[tuple[str, str, str, str]] = []
        _OBSERVED_AC1_OBLIGATION_FIXTURES.clear()
        for row in enforced_rows:
            property_id = row.identifier
            registration = AC1_REGISTERED_DELETION_TARGETS[property_id]
            try:
                exact_registration = _require_exact_obligation_registration(
                    row, registration
                )
            except AssertionError as error:
                with self.subTest(
                    property_id=property_id, phase="obligation-registration"
                ):
                    self.fail(str(error))
            else:
                self.assertEqual(
                    exact_registration,
                    tuple(
                        registration[obligation]
                        for obligation in row.obligations
                    ),
                )
            expected_surfaces = _pinned_surfaces(row.profile_pin)
            self.assertTrue(
                expected_surfaces,
                f"{property_id}: appendix pin has no classifiable artifact surface",
            )
            if property_id not in AC1_EXECUTABLE_PROOFS:
                with self.subTest(property_id=property_id, phase="missing-proof"):
                    self.fail(
                        f"{property_id}: no executable deletion proof; the row's "
                        "own named case and enforcement deletion must be added"
                    )
                continue
            proof = AC1_EXECUTABLE_PROOFS[property_id]
            test, target, mode = proof
            with self.subTest(property_id=property_id, phase="control"):
                control = self._run_exact_test(test)
                self.assertTrue(
                    control.wasSuccessful(),
                    f"{test} control failed: failures={control.failures!r}, "
                    f"errors={control.errors!r}",
                )
            with self.subTest(property_id=property_id, phase="surface"):
                decision_targets = tuple(
                    registered_target
                    for registered_target, _registered_mode in registration.values()
                )
                _ACTIVE_AC1_SURFACE_PROOF = property_id
                _OBSERVED_AC1_DECISION_SURFACES.clear()
                _OBSERVED_AC1_DECISION_LANES.clear()
                try:
                    for obligation, (decision_target, _deletion_mode) in registration.items():
                        _ACTIVE_AC1_OBLIGATION_PROOF = obligation
                        target_module, _, target_name = decision_target.rpartition(".")
                        original_target = getattr(
                            sys.modules[target_module], target_name
                        )
                        surface_test = _surface_proof_test(
                            property_id, decision_target, test
                        )
                        with _observe_decision_surfaces():
                            with mock.patch(
                                decision_target,
                                new=_tracked_control_enforcement(
                                    decision_target, original_target
                                ),
                            ):
                                surface_control = self._run_exact_test(surface_test)
                        self.assertTrue(
                            surface_control.wasSuccessful(),
                            f"{property_id}/{obligation}: public surface proof {surface_test} "
                            f"failed: failures={surface_control.failures!r}, "
                            f"errors={surface_control.errors!r}",
                        )
                    observed_surfaces = frozenset(
                        _OBSERVED_AC1_DECISION_SURFACES
                    )
                    observed_decision_lanes = frozenset(
                        _OBSERVED_AC1_DECISION_LANES
                    )
                finally:
                    _ACTIVE_AC1_SURFACE_PROOF = None
                    _ACTIVE_AC1_OBLIGATION_PROOF = None
                    _ACTIVE_NEGATIVE_CASE_SCOPE = None
                    _ACTIVE_AC1_FIXTURE_SHA256 = None
                    _ACTIVE_VALIDATION_SURFACES.clear()
                    _OBSERVED_AC1_DECISION_SURFACES.clear()
                    _OBSERVED_AC1_DECISION_LANES.clear()
                self.assertEqual(
                    observed_decision_lanes,
                    frozenset(decision_targets),
                    f"{property_id}: public byte-validation surface did not "
                    f"execute decision lane(s) "
                    f"{sorted(set(decision_targets) - observed_decision_lanes)}",
                )
                self.assertEqual(
                    observed_surfaces,
                    expected_surfaces,
                    f"{property_id}: pin surfaces {sorted(expected_surfaces)} do not "
                    f"match executed decision surfaces {sorted(observed_surfaces)}",
                )
            registered_targets.extend(
                (
                    property_id,
                    obligation,
                    deletion_target,
                    deletion_mode,
                )
                for obligation, (deletion_target, deletion_mode) in registration.items()
            )
            del control, surface_control
            gc.collect()

        with self.subTest(phase="registered-target-cardinality"):
            self.assertEqual(
                len(registered_targets),
                163,
                "the executed target sweep must cover every pinned obligation",
            )
        sweep_tests = tuple(
            sorted({test for test, _target, _mode in AC1_EXECUTABLE_PROOFS.values()})
        )
        unique_targets = {
            target
            for _property_id, _obligation, target, _mode in registered_targets
        }
        target_originals = {}
        for reachability_target in unique_targets:
            target_module, _, target_name = reachability_target.rpartition(".")
            target_originals[reachability_target] = getattr(
                sys.modules[target_module], target_name
            )
        _OBSERVED_AC1_TARGET_TEST_REACHABILITY.clear()
        try:
            with contextlib.ExitStack() as stack:
                for reachability_target, original in target_originals.items():
                    stack.enter_context(
                        mock.patch(
                            reachability_target,
                            new=_tracked_reachability_enforcement(
                                reachability_target, original
                            ),
                        )
                    )
                for sweep_test in sweep_tests:
                    _ACTIVE_AC1_REACHABILITY_TEST = sweep_test
                    result = self._run_exact_test(sweep_test)
                    self.assertTrue(
                        result.wasSuccessful(),
                        f"{sweep_test}: unchanged reachability control failed: "
                        f"failures={result.failures!r}, errors={result.errors!r}",
                    )
        finally:
            _ACTIVE_AC1_REACHABILITY_TEST = None
            _ACTIVE_NEGATIVE_CASE_SCOPE = None
            _ACTIVE_AC1_CASE_PROPERTY = None
            _ACTIVE_AC1_FIXTURE_SHA256 = None
        unreachable_targets = unique_targets - set(
            _OBSERVED_AC1_TARGET_TEST_REACHABILITY
        )
        self.assertFalse(
            unreachable_targets,
            "registered targets not reached by any unchanged row test: "
            f"{sorted(unreachable_targets)!r}",
        )
        for property_id, obligation, deletion_target, deletion_mode in registered_targets:
            with self.subTest(
                property_id=property_id,
                obligation=obligation,
                phase="exactly-one-owning-row-deletion",
                decision=deletion_target,
            ):
                _ACTIVE_AC1_TARGET_SWEEP = (
                    property_id,
                    obligation,
                    deletion_target,
                )
                _OBSERVED_AC1_TARGET_SWEEP_FAILURES.clear()
                _OBSERVED_AC1_TARGET_SWEEP_REACHED = False
                incidental: list[tuple[str, str, object, object]] = []
                try:
                    with mock.patch(
                        deletion_target,
                        new=_tracked_deleted_enforcement(
                            deletion_mode, deletion_target
                        ),
                    ):
                        for sweep_test, sweep_row in sorted(
                            _OBSERVED_AC1_TARGET_TEST_REACHABILITY[deletion_target]
                        ):
                            _ACTIVE_AC1_TARGET_SWEEP_ROW = sweep_row
                            result = self._run_exact_test(sweep_test)
                            if not result.wasSuccessful():
                                incidental.append(
                                    (
                                        sweep_test,
                                        sweep_row,
                                        result.failures,
                                        result.errors,
                                    )
                                )
                    reached = _OBSERVED_AC1_TARGET_SWEEP_REACHED
                    observed = {
                        row_id: frozenset(markers)
                        for row_id, markers in (
                            _OBSERVED_AC1_TARGET_SWEEP_FAILURES.items()
                        )
                    }
                finally:
                    _ACTIVE_AC1_TARGET_SWEEP = None
                    _ACTIVE_AC1_TARGET_SWEEP_ROW = None
                    _ACTIVE_NEGATIVE_CASE_SCOPE = None
                    _ACTIVE_AC1_CASE_PROPERTY = None
                    _ACTIVE_AC1_FIXTURE_SHA256 = None
                    _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
                    _ACTIVE_VALIDATION_SURFACES.clear()
                    _OBSERVED_AC1_DECISION_SURFACES.clear()
                    _OBSERVED_AC1_TARGET_SWEEP_FAILURES.clear()
                    _OBSERVED_AC1_TARGET_SWEEP_REACHED = False
                self.assertTrue(
                    reached,
                    f"{deletion_target}: deleted target was not reached by any "
                    "registered negative fixture",
                )
                self.assertFalse(
                    incidental,
                    f"{deletion_target}: deletion produced failure(s) outside the "
                    f"obligation-carrying AC#1 assertion path: {incidental!r}",
                )
                failed_rows = frozenset(observed)
                expected_failed_rows = frozenset({property_id})
                self.assertEqual(
                    failed_rows,
                    expected_failed_rows,
                    f"{deletion_target}: deleting obligation {obligation!r} failed "
                    f"{len(failed_rows)} row(s), expected "
                    f"{sorted(expected_failed_rows)!r}; "
                    f"observed={sorted(failed_rows)!r}",
                )
                expected_marker = (
                    f"{AC1_DELETION_ASSERTION_PREFIX}:{property_id}:{obligation}:"
                )
                self.assertTrue(
                    observed.get(property_id),
                    f"{deletion_target}: owning row {property_id} failed without "
                    "an obligation-carrying assertion",
                )
                self.assertTrue(
                    all(
                        expected_marker in marker
                        for marker in observed[property_id]
                    ),
                    f"{deletion_target}: owning-row failure did not carry exact "
                    f"obligation {obligation!r}: {sorted(observed[property_id])!r}",
                )
            gc.collect()

        for row in enforced_rows:
            property_id = row.identifier
            registration = AC1_REGISTERED_DELETION_TARGETS[property_id]
            fixture_sets = {
                obligation: frozenset(
                    _OBSERVED_AC1_OBLIGATION_FIXTURES.get(
                        (property_id, obligation), set()
                    )
                )
                for obligation in registration
            }
            with self.subTest(property_id=property_id, phase="fixture-distinctness"):
                missing_fixtures = {
                    obligation: fixtures
                    for obligation, fixtures in fixture_sets.items()
                    if not fixtures
                }
                self.assertFalse(
                    missing_fixtures,
                    f"{property_id}: obligation(s) have no exact negative fixture: "
                    f"{sorted(missing_fixtures)!r}",
                )
                collisions = []
                obligations = tuple(registration)
                for left_index, left in enumerate(obligations):
                    for right in obligations[left_index + 1 :]:
                        shared = fixture_sets[left] & fixture_sets[right]
                        if shared and frozenset({left, right}) not in (
                            AC1_ORDERING_FIXTURE_EXEMPTIONS
                        ):
                            collisions.append((left, right, sorted(shared)))
                self.assertFalse(
                    collisions,
                    f"{property_id}: obligation pairs share a negative fixture: "
                    f"{collisions!r}",
                )

    def test_each_ac1_repair_passes_control_and_fails_its_own_deletion(
        self,
    ) -> None:
        global _ACTIVE_AC1_DELETION_PROOF
        global _ACTIVE_DELETION_ENFORCEMENT_REACHED, _ACTIVE_NEGATIVE_CASE_SCOPE

        for property_id, (test, target, mode) in AC1_REPAIR_PROOFS.items():
            with self.subTest(property_id=property_id, phase="control"):
                control = self._run_exact_test(test)
                self.assertTrue(
                    control.wasSuccessful(),
                    f"{test} control failed: {control.failures!r} {control.errors!r}",
                )
            with self.subTest(property_id=property_id, phase="deletion"):
                _ACTIVE_AC1_DELETION_PROOF = property_id
                _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
                try:
                    with mock.patch(target, new=_tracked_deleted_enforcement(mode, target)):
                        deleted = self._run_exact_test(test)
                    reached = _ACTIVE_DELETION_ENFORCEMENT_REACHED
                finally:
                    _ACTIVE_AC1_DELETION_PROOF = None
                    _ACTIVE_NEGATIVE_CASE_SCOPE = None
                    _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
                self.assertTrue(reached, f"{test} did not reach {target}")
                self.assertFalse(deleted.errors, deleted.errors)
                self.assertEqual(len(deleted.failures), 1, deleted.failures)
                self.assertIn(
                    f"{AC1_DELETION_ASSERTION_PREFIX}:{property_id}",
                    deleted.failures[0][1],
                )

    def test_feed_mode_and_pax_effect_regressions_fail_in_both_directions(
        self,
    ) -> None:
        cases = (
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_rejects_each_prohibited_mode_bit_independently",
                "release.supply_chain._reject_trivy_feed_setuid_mode",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_rejects_each_prohibited_mode_bit_independently",
                "release.supply_chain._reject_trivy_feed_setgid_mode",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_rejects_each_prohibited_mode_bit_independently",
                "release.supply_chain._reject_trivy_feed_executable_mode",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect",
                "release.archives._require_pax_path_effect",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect",
                "release.archives._require_pax_size_effect",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect",
                "release.archives._require_pax_type_effect",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect",
                "release.archives._require_pax_device_major_effect",
            ),
            (
                "SupplyChainAndClosureTests."
                "test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect",
                "release.archives._require_pax_device_minor_effect",
            ),
        )

        for test, target in cases:
            with self.subTest(test=test, target=target, mutation="deleted"):
                control = self._run_exact_test(test)
                self.assertTrue(
                    control.wasSuccessful(),
                    f"{test} control failed: {control.failures!r} {control.errors!r}",
                )
                with mock.patch(target, new=lambda *args, **kwargs: None):
                    deleted = self._run_exact_test(test)
                self.assertEqual(
                    len(deleted.failures) + len(deleted.errors),
                    1,
                    f"{test} survived deletion of {target}: "
                    f"failures={deleted.failures!r}, errors={deleted.errors!r}",
                )

            def reject_every_value(*_args: Any, **_kwargs: Any) -> None:
                raise CanonicalError("forced over-enforcement mutation")

            with self.subTest(test=test, target=target, mutation="reject-valid"):
                with mock.patch(target, new=reject_every_value):
                    over_enforced = self._run_exact_test(test)
                self.assertEqual(
                    len(over_enforced.failures) + len(over_enforced.errors),
                    1,
                    f"{test} survived forced rejection by {target}: "
                    f"failures={over_enforced.failures!r}, "
                    f"errors={over_enforced.errors!r}",
                )

    def test_q3_regressions_fail_when_their_single_purpose_helper_is_deleted(
        self,
    ) -> None:
        for property_id, (test, target, mode) in Q3_DELETION_PROOFS.items():
            with self.subTest(property_id=property_id, phase="control"):
                control = self._run_exact_test(test)
                self.assertTrue(control.wasSuccessful(), control.failures)
            with self.subTest(property_id=property_id, phase="deletion"):
                with mock.patch(target, new=_deleted_enforcement(mode)):
                    deleted = self._run_exact_test(test)
                self.assertFalse(deleted.errors, deleted.errors)
                self.assertEqual(
                    len(deleted.failures),
                    1,
                    f"{test} did not fail only its named {property_id} assertion: "
                    f"{deleted.failures!r}",
                )

    def test_every_mapping_passes_control_and_fails_its_own_deletion(self) -> None:
        global _ACTIVE_DELETION_PROOF, _ACTIVE_DELETION_ENFORCEMENT_REACHED
        global _ACTIVE_MAPPING_PROOF, _ACTIVE_NEGATIVE_CASE_SCOPE

        self.assertEqual(set(DELETION_PROOFS), security_exit.APPLICABLE_ABUSE_CASES)
        for row in self.record["abuse_case_mappings"]:
            abuse_case = row["abuse_case_id"]
            test = row["test"]
            target, mode = DELETION_PROOFS[abuse_case]
            with self.subTest(abuse_case=abuse_case, phase="control"):
                _ACTIVE_NEGATIVE_CASE_EVIDENCE.pop(abuse_case, None)
                _ACTIVE_MAPPING_PROOF = abuse_case
                try:
                    control = self._run_exact_test(test)
                finally:
                    _ACTIVE_MAPPING_PROOF = None
                self.assertTrue(
                    control.wasSuccessful(),
                    f"{test} control failed: failures={control.failures!r}, "
                    f"errors={control.errors!r}",
                )
                self.assertEqual(
                    _ACTIVE_NEGATIVE_CASE_EVIDENCE.get(abuse_case),
                    row["negative_case_id"],
                    f"{test} did not bind the record to its exact fixture and "
                    "expected rejection",
                )
            with self.subTest(abuse_case=abuse_case, phase="deletion"):
                _ACTIVE_NEGATIVE_CASE_EVIDENCE.pop(abuse_case, None)
                _ACTIVE_DELETION_PROOF = abuse_case
                _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
                try:
                    with mock.patch(
                        target, new=_tracked_deleted_enforcement(mode, target)
                    ):
                        deleted = self._run_exact_test(test)
                    enforcement_reached = _ACTIVE_DELETION_ENFORCEMENT_REACHED
                finally:
                    _ACTIVE_DELETION_PROOF = None
                    _ACTIVE_NEGATIVE_CASE_SCOPE = None
                    _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
                self.assertEqual(
                    _ACTIVE_NEGATIVE_CASE_EVIDENCE.get(abuse_case),
                    row["negative_case_id"],
                    f"{test} deletion did not execute the record-bound fixture",
                )
                _require_deletion_enforcement_reached(
                    enforcement_reached,
                    test=test,
                    target=target,
                    negative_case_id=row["negative_case_id"],
                )
                _require_named_deletion_failure(
                    deleted,
                    abuse_case=abuse_case,
                    test=test,
                    target=target,
                    negative_case_id=row["negative_case_id"],
                )

    def test_incidental_error_is_not_a_named_deletion_failure(self) -> None:
        case_id = next(
            row["negative_case_id"]
            for row in self.record["abuse_case_mappings"]
            if row["abuse_case_id"] == "ANDROID_APK_TRAVERSAL"
        )
        result = unittest.TestResult()
        result.failures = [
            (
                self,
                "AssertionError: "
                f"{DELETION_ASSERTION_PREFIX}:ANDROID_APK_TRAVERSAL:"
                f"{case_id}",
            )
        ]
        result.errors = [(self, "TypeError: incidental positive-setup failure")]
        with self.assertRaisesRegex(AssertionError, "errored incidentally"):
            _require_named_deletion_failure(
                result,
                abuse_case="ANDROID_APK_TRAVERSAL",
                test="ArchiveSafetyTests.test_android",
                target="release.archives._reject_relative_traversal",
                negative_case_id=case_id,
            )
        result.errors = []
        with self.assertRaisesRegex(AssertionError, "failed outside"):
            _require_named_deletion_failure(
                result,
                abuse_case="OSV_SCHEMA_OR_ENTRY_SUBSTITUTION",
                test="SupplyChainAndClosureTests.test_osv",
                target="release.supply_chain._validate_json_schema",
                negative_case_id=case_id,
            )
        with self.assertRaisesRegex(AssertionError, "never reached"):
            _require_deletion_enforcement_reached(
                False,
                test="ArchiveSafetyTests.test_android",
                target="release.archives._reject_relative_traversal",
                negative_case_id=case_id,
            )

    def test_prior_enforcement_and_unrelated_failure_cannot_claim_the_fixture(
        self,
    ) -> None:
        global _ACTIVE_DELETION_PROOF, _ACTIVE_DELETION_ENFORCEMENT_REACHED

        fixture = b"claimed traversal fixture that is never validated"
        case_id = _negative_case_id(fixture, "traversal")

        class IncidentalFailure(unittest.TestCase):
            @covers_abuse_cases("ANDROID_APK_TRAVERSAL")
            def test_unrelated(self) -> None:
                # This call reaches the deleted enforcement before the claimed
                # fixture begins. It must not satisfy the scoped proof.
                archives._reject_relative_traversal(
                    ["ordinary"], "unrelated earlier input"
                )
                _mapped_rejection(
                    self,
                    "ANDROID_APK_TRAVERSAL",
                    fixture=fixture,
                    expected_rejection="traversal",
                    operation=lambda _exact: self.fail(
                        "unrelated assertion instead of fixture rejection"
                    ),
                )

        _ACTIVE_DELETION_PROOF = "ANDROID_APK_TRAVERSAL"
        _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
        try:
            with mock.patch(
                "release.archives._reject_relative_traversal",
                new=_tracked_deleted_enforcement(
                    "none", "release.archives._reject_relative_traversal"
                ),
            ):
                result = unittest.TestResult()
                unittest.TestSuite(
                    [IncidentalFailure("test_unrelated")]
                ).run(result)
            reached = _ACTIVE_DELETION_ENFORCEMENT_REACHED
        finally:
            _ACTIVE_DELETION_PROOF = None
            _ACTIVE_DELETION_ENFORCEMENT_REACHED = False
        self.assertFalse(reached, "an enforcement call outside the fixture leaked into its proof")
        with self.assertRaisesRegex(AssertionError, "failed outside"):
            _require_named_deletion_failure(
                result,
                abuse_case="ANDROID_APK_TRAVERSAL",
                test="IncidentalFailure.test_unrelated",
                target="release.archives._reject_relative_traversal",
                negative_case_id=case_id,
            )

    def test_case_identity_and_expected_rejection_are_independent_inputs(self) -> None:
        fixture = b"exact negative fixture"
        expected = "property-specific rejection"
        identity = _negative_case_id(fixture, expected)
        self.assertNotEqual(identity, _negative_case_id(fixture + b"x", expected))
        self.assertNotEqual(identity, _negative_case_id(fixture, expected + " x"))
        with mock.patch.object(
            canonical,
            "sha256_hex",
            return_value=canonical.sha256_hex(b"unrelated expected bytes"),
        ):
            self.assertEqual(_negative_case_id(fixture, expected), identity)
            self.assertNotEqual(
                identity, _negative_case_id(fixture + b"x", expected)
            )
            self.assertNotEqual(
                identity, _negative_case_id(fixture, expected + " x")
            )

        with self.assertRaisesRegex(AssertionError, "neighbouring rejection"):
            _mapped_rejection(
                self,
                "ANDROID_APK_TRAVERSAL",
                fixture=fixture,
                expected_rejection=expected,
                operation=lambda _exact: (_ for _ in ()).throw(
                    CanonicalError("different validator rejection")
                ),
            )

    def test_the_required_independent_gate_cannot_be_self_reported(self) -> None:
        self.assertEqual(self.record["task_id"], "BGOW-001.04")
        self.assertEqual(self.record["reviewer_role"], "bgow_security_reviewer")
        self.assertEqual(
            self.record["required_gate"],
            "INDEPENDENT_POST_CANDIDATE_SECURITY_REVIEW",
        )
        rendered = json.dumps(self.record).lower()
        for prohibited in ("verdict", "review_outcome", "review_passed", "certified"):
            self.assertNotIn(prohibited, rendered)

    def test_no_unresolved_critical_or_high_finding_is_open(self) -> None:
        security_exit.validate_security_exit_record(
            self.record,
            declared_test_coverage=discovered_abuse_case_coverage(),
        )

    @covers_abuse_cases("SECURITY_EXIT_MAPPING_OR_GATE_BYPASS")
    def test_record_validator_rejects_missing_mapping_bypassed_gate_and_lowercase_high(
        self,
    ) -> None:
        coverage = discovered_abuse_case_coverage()
        security_exit.validate_security_exit_record(
            self.record,
            declared_test_coverage=coverage,
        )
        missing = copy.deepcopy(self.record)
        missing["abuse_case_mappings"].pop()
        _mapped_rejection(
            self,
            "SECURITY_EXIT_MAPPING_OR_GATE_BYPASS",
            fixture=canonical.canonicalize(missing),
            expected_rejection="mappings do not equal",
            operation=lambda exact: security_exit.validate_security_exit_record(
                canonical.load_canonical(exact, "security-exit negative fixture"),
                declared_test_coverage=coverage,
            ),
        )
        bypassed = copy.deepcopy(self.record)
        bypassed["required_gate"] = "SELF_REPORTED_PASS"
        with self.assertRaises(CanonicalError):
            security_exit.validate_security_exit_record(
                bypassed,
                declared_test_coverage=coverage,
            )
        circular = copy.deepcopy(self.record)
        circular["abuse_case_mappings"][-1]["test"] = (
            "SecurityExitRecordTests."
            "test_every_applicable_abuse_case_maps_to_a_discovered_test"
        )
        with self.assertRaises(CanonicalError):
            security_exit.validate_security_exit_record(
                circular,
                declared_test_coverage=coverage,
            )
        lower_high = copy.deepcopy(self.record)
        lower_high["unresolved_findings"] = [{"severity": "high"}]
        with self.assertRaisesRegex(CanonicalError, "Critical/High"):
            security_exit.validate_security_exit_record(
                lower_high,
                declared_test_coverage=coverage,
            )


class NotExecutableRecordTests(unittest.TestCase):
    """The committed record of what this gate could not execute."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = cls._parse_rows()

    @staticmethod
    def _parse_rows() -> list[list[str]]:
        rows: list[list[str]] = []
        for line in RECORD.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.startswith("| NX-"):
                continue
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            rows.append(cells)
        return rows

    def test_the_record_has_entries_at_all(self) -> None:
        self.assertGreaterEqual(len(self.rows), 10)

    def test_every_entry_names_a_producing_task_that_exists(self) -> None:
        known = {path.name.split(" ", 1)[0].upper() for path in BACKLOG_TASKS.glob("*.md")}
        self.assertIn("BGOW-001.04", known, "backlog task discovery is broken, not the record")
        for cells in self.rows:
            with self.subTest(entry=cells[0]):
                self.assertEqual(len(cells), 5, "an entry is missing a column")
                entry, criterion, delivered, missing, task = cells
                self.assertRegex(entry, ENTRY_ID)
                self.assertRegex(criterion, CRITERION)
                self.assertTrue(delivered, "an entry states no delivered result")
                self.assertTrue(missing, "an entry names no missing input")
                self.assertRegex(task, TASK_ID)
                self.assertIn(task, known, f"{task} is not a Backlog.md task")
                if task == "BGOW-001.04":
                    self.assertEqual(
                        entry,
                        "NX-10",
                        "only this task's own Trivy owner-lock gap may name this task",
                    )

    def test_every_delivered_code_claim_resolves_to_the_committed_implementation(self) -> None:
        modules = {
            "archives": archives,
            "artifact_set": artifact_set_module,
            "crypto": release_crypto,
            "cut_record": cut_record,
            "lock_index": lock_index,
            "mobile_assessment": mobile_assessment,
            "oci": oci,
            "publication": publication,
            "release_identity": identity_module,
            "supply_chain": supply_chain,
            "trust_capsule": trust_capsule,
        }
        for entry, _criterion, delivered, _missing, _task in self.rows:
            claims = re.findall(r"`([a-z_]+)\.([A-Za-z_][A-Za-z0-9_]*)`", delivered)
            if entry == "NX-11":
                self.assertIn("`NO_CODE_BY_CRITERION`", delivered)
                self.assertEqual(claims, [])
                continue
            self.assertTrue(claims, f"{entry} names no machine-resolvable delivery")
            for module_name, symbol in claims:
                self.assertIn(module_name, modules, f"{entry} names unknown module {module_name}")
                self.assertTrue(
                    callable(getattr(modules[module_name], symbol, None)),
                    f"{entry} falsely claims missing callable {module_name}.{symbol}",
                )

    def test_sensitive_record_claims_are_exact_and_cannot_be_upgraded_by_prose(self) -> None:
        """Real callable names cannot be repurposed into fabricated enforcement claims."""

        expected = {
            "NX-05": (
                "`publication.validate_protected_object_inventory`, `publication.validate_protected_mapping`, `publication.validate_protected_retention`, `publication.validate_deletion_evidence` and `publication.validate_access_audit_record` enforce per-object AES-256-GCM decision records, unique nonce/wrapped-key identities, prohibited-copy locations, exact 180-day mapping expiry, bounded deletion, wrapped-key destruction, restore absence and meaningful audit fields; they do not claim the cryptographic or storage operations ran",
                "the protected content-addressed namespace, random DEK generation, typed OPS-KEYS wrapping, physical ciphertext deletion and restoration probe execution that produce those validator inputs",
                "BGOW-001.23",
            ),
            "NX-10": (
                "`supply_chain.validate_trivy_trust_lock`, `supply_chain.validate_trivy_preactivation`, `supply_chain.validate_trivy_denylist`, `supply_chain.validate_trivy_rebuild_recipe`, `supply_chain.validate_trivy_source_diff`, `supply_chain.validate_trivy_review_evidence` and `supply_chain.validate_trivy_candidate` enforce the PENDING/ACCEPTED shapes and executable non-release image/preactivation/denylist/rebuild/diff/review/feed binding; no owner-lock instance is fabricated",
                "authenticated acquisition bytes and project signature needed to materialize this task's own exact owner output at `scripts/release/supply-chain/trivy-trust-lock.json`; ordinary validator and fixture work is delivered here",
                "BGOW-001.04",
            ),
        }
        def validate(candidate_rows: list[list[str]]) -> None:
            if (
                canonical.sha256_hex(canonical.canonicalize(candidate_rows))
                != NOT_EXECUTABLE_TABLE_SHA256
            ):
                raise CanonicalError("not-executable table exact claim drift")
            candidate = {row[0]: row for row in candidate_rows}
            for entry, cells in expected.items():
                if tuple(candidate[entry][2:]) != cells:
                    raise CanonicalError(f"{entry}: sensitive record claim drift")

        validate(self.rows)
        fabricated = copy.deepcopy(self.rows)
        next(row for row in fabricated if row[0] == "NX-05")[2] = (
            "`publication.authorize_protected_fetch` performs encryption and crypto-erasure"
        )
        with self.assertRaises(CanonicalError):
            validate(fabricated)
        fabricated_route = copy.deepcopy(self.rows)
        nx04 = next(row for row in fabricated_route if row[0] == "NX-04")
        nx04[2] = (
            "`publication.authorize_protected_fetch` performs AES encryption "
            "and crypto-erasure"
        )
        with self.assertRaises(CanonicalError):
            validate(fabricated_route)
        self_deferred = copy.deepcopy(self.rows)
        next(row for row in self_deferred if row[0] == "NX-10")[3] = (
            "ordinary implementation is deferred to this task"
        )
        with self.assertRaises(CanonicalError):
            validate(self_deferred)

    def test_entry_identifiers_are_unique_and_contiguous(self) -> None:
        identifiers = [cells[0] for cells in self.rows]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(
            identifiers, [f"NX-{index:02d}" for index in range(1, len(identifiers) + 1)]
        )

    def test_the_four_named_unreachable_obligations_are_recorded(self) -> None:
        identifiers = {cells[0] for cells in self.rows}
        for subject, entry in REQUIRED_RECORD_SUBJECTS.items():
            self.assertIn(entry, identifiers, f"the record dropped {subject}")

    def test_the_record_states_the_tools_that_did_not_run(self) -> None:
        text = " ".join(RECORD.read_text(encoding="utf-8").split())
        self.assertIn("None of them ran, and nothing here claims otherwise", text)
        for tool in ("ORT", "ScanCode", "OSV", "Trivy"):
            self.assertIn(tool, text)

    def test_no_trivy_trust_lock_instance_is_committed(self) -> None:
        """The owner path must stay absent; a partial lock would pass every gate."""

        self.assertTrue(supply_chain.trivy_lock_is_absent())
        self.assertFalse(
            (REPOSITORY_ROOT / "scripts/release/supply-chain/trivy-trust-lock.json").exists()
        )

    def test_the_named_tool_section_is_anchored_to_actual_locked_execution_inputs(self) -> None:
        """A local pin must invalidate the no-tools-ran record regardless of family status."""

        self.assertEqual(named_locked_execution_inputs(REPOSITORY_ROOT), set())
        toolchains_schema = json.loads(
            (
                REPOSITORY_ROOT
                / "packages/contracts/generated/implementation-locks/toolchains.schema.json"
            ).read_text(encoding="utf-8")
        )
        tool_id_pattern = toolchains_schema["properties"]["toolchains"]["items"][
            "properties"
        ]["tool_id"]["pattern"]
        self.assertIsNotNone(re.fullmatch(tool_id_pattern, "OSV"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "scripts/release/supply-chain/ort.lock.json"
            lock.parent.mkdir(parents=True)
            lock.write_text('{"tool":"ORT"}\n', encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            self.assertEqual(named_locked_execution_inputs(root), {"ORT"})
            osv_lock = root / "scripts/release/supply-chain/osv.lock.json"
            osv_lock.write_text(
                '{"toolchains":[{"tool_id":"OSV"}]}\n', encoding="utf-8"
            )
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            self.assertEqual(named_locked_execution_inputs(root), {"ORT", "OSV"})
        toolchains = canonical.load_canonical(
            (REPOSITORY_ROOT / "scripts/build/toolchains.lock.json").read_bytes(),
            "toolchains",
        )
        self.assertEqual(toolchains["mobile_static_assessment"]["tool_id"], "MOBSF")
        self.assertEqual(toolchains["mobile_static_assessment"]["version"], "4.5.1")
        text = " ".join(RECORD.read_text(encoding="utf-8").split())
        self.assertIn("MobSF is already exactly pinned", text)
        self.assertIn("is **not** used as an excuse or anchor", text)

    def test_the_trivy_owner_lock_gap_is_attributed_to_its_real_owner(self) -> None:
        owner_rows = load_profile()["distribution"]["implementation_lock_closure"][
            "required_owner_locks"
        ]
        trivy = next(
            row for row in owner_rows if row["path"] == supply_chain.TRIVY_LOCK_PATH
        )
        self.assertEqual(trivy["producer_task"], "BGOW-001.04")
        self.assertEqual(trivy["release_acceptance_task"], "BGOW-001.44")
        lock_owner_task = load_profile()["key_management"]["supply_chain_tool_signing"][
            "lock_owner_task"
        ]
        self.assertEqual(lock_owner_task, "BGOW-001.04")
        nx10 = next(row for row in self.rows if row[0] == "NX-10")
        self.assertEqual(nx10[4], trivy["producer_task"])
        self.assertEqual(nx10[4], lock_owner_task)


class UniversalWorkflowContractTests(unittest.TestCase):
    """Every workflow present inherits the repository's safety contract."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflows = []
        for path in sorted(
            candidate
            for candidate in WORKFLOW_DIRECTORY.rglob("*")
            if candidate.is_file()
        ):
            text = path.read_text(encoding="utf-8")
            cls.workflows.append((path, text, yaml.safe_load(text)))
        cls.existing_action_pins = set(
            re.findall(
                r"uses:\s*(\S+@[0-9a-f]{40})",
                IMPLEMENTATION_WORKFLOW.read_text(encoding="utf-8"),
            )
        )

    @staticmethod
    def label(path: Path) -> str:
        return path.relative_to(REPOSITORY_ROOT).as_posix()

    def test_top_level_keys_are_exact_and_ordered(self) -> None:
        for path, text, _workflow in self.workflows:
            label = self.label(path)
            keys = re.findall(r"(?m)^([A-Za-z][A-Za-z0-9_-]*):", text)
            self.assertEqual(
                keys,
                ["name", "on", "permissions", "jobs"],
                f"{label}: top-level keys must be exactly name, on, permissions, jobs in that order",
            )

    def test_permissions_are_exactly_read_only_contents(self) -> None:
        for path, _text, workflow in self.workflows:
            label = self.label(path)
            self.assertEqual(
                workflow.get("permissions"),
                {"contents": "read"},
                f"{label}: permissions must be exactly contents: read",
            )

    def test_every_action_reuses_an_implementation_workflow_commit_pin(self) -> None:
        for path, text, _workflow in self.workflows:
            label = self.label(path)
            for reference in re.findall(r"uses:\s*(\S+)", text):
                self.assertRegex(
                    reference,
                    r"\A[^@]+@[0-9a-f]{40}\Z",
                    f"{label}: every uses reference must be pinned to a 40-hex commit SHA",
                )
                self.assertIn(
                    reference,
                    self.existing_action_pins,
                    f"{label}: every action pin must already be pinned in implementation.yml",
                )

    def test_no_expression_interpolation_in_any_run_step(self) -> None:
        for path, _text, workflow in self.workflows:
            label = self.label(path)
            for job in workflow["jobs"].values():
                for step in job["steps"]:
                    if "run" in step:
                        self.assertNotIn(
                            "${{",
                            str(step["run"]),
                            f"{label}: run steps must not contain GitHub expression interpolation",
                        )


class SupplyChainWorkflowTests(unittest.TestCase):
    """The committed workflow, enforced the way verify-security.sh enforces the other one.

    A workflow that no gate reads is a file that rots. Nothing in the
    repository validated a second workflow before this task, so the properties
    that make the first one safe are asserted here for this one: read-only
    permissions, commit-pinned actions reusing refs already pinned in
    `implementation.yml`, and no GitHub expression interpolation in any run
    step.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SUPPLY_CHAIN_WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = yaml.safe_load(cls.text)

    def test_top_level_contract(self) -> None:
        keys = re.findall(r"(?m)^([A-Za-z][A-Za-z0-9_-]*):", self.text)
        self.assertEqual(keys, ["name", "on", "permissions", "jobs"])
        self.assertEqual(set(self.workflow), {"name", True, "permissions", "jobs"})
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(
            self.workflow[True], {"pull_request": None, "push": {"branches": ["main"]}}
        )

    def test_every_action_is_commit_pinned_and_already_pinned_elsewhere(self) -> None:
        existing = set(
            re.findall(r"uses:\s*(\S+@[0-9a-f]{40})", IMPLEMENTATION_WORKFLOW.read_text("utf-8"))
        )
        used = re.findall(r"uses:\s*(\S+)", self.text)
        self.assertTrue(used, "the workflow uses no action at all")
        for reference in used:
            self.assertRegex(reference, r"\A[^@]+@[0-9a-f]{40}\Z")
            self.assertIn(
                reference,
                existing,
                f"{reference} introduces a new action pin; reuse an already-pinned ref",
            )

    def test_no_expression_interpolation_in_command_steps(self) -> None:
        for job in self.workflow["jobs"].values():
            for step in job["steps"]:
                if "run" in step:
                    self.assertNotIn("${{", str(step["run"]))

    def test_the_workflow_actually_runs_this_tooling(self) -> None:
        commands = " ".join(
            str(step.get("run", "")) for job in self.workflow["jobs"].values() for step in job["steps"]
        )
        self.assertIn("test_release_tooling.py", commands)
        self.assertIn("git diff --check", commands)
        self.assertIn("--require-hashes --requirement scripts/build/requirements.lock", commands)


class SupplyChainAndClosureTests(unittest.TestCase):
    def test_feed_contract_literals_come_from_the_committed_contract(self) -> None:
        contract = supply_chain.feed_contract()
        self.assertEqual(
            contract["feed_row"]["feed_ids_ordered_exact"], ["OSV", "TRIVY_DB", "TRIVY_JAVA_DB"]
        )
        self.assertEqual(
            contract["osv"]["schema_sha256"],
            "c57d4dbbed4351e44b70c9dc959d4234e3806a7100bdec24fabeb0aaf74a8531",
        )
        self.assertEqual(
            contract["osv"]["schema_commit"], "b4f3e11785fd0e13636bcff3884766866d6dc8c6"
        )
        self.assertEqual(contract["timing"]["acquisition_window_maximum_seconds"], 900)

    @covers_abuse_cases("OSV_SCHEMA_OR_ENTRY_SUBSTITUTION", "OSV_SYMLINK_ENTRY")
    def test_osv_all_zip_validates_every_entry_against_the_exact_pinned_schema(self) -> None:
        contract = supply_chain.feed_contract()["osv"]
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        self.assertEqual(
            supply_chain.validate_osv_schema_pin(schema), contract["schema_sha256"]
        )
        valid = _zip_bytes(
            [
                {
                    "path": "OSV-2026-1.json",
                    "content": json.dumps(
                        {"id": "OSV-2026-1", "modified": "2026-08-01T00:00:00Z"}
                    ).encode(),
                }
            ]
        )
        self.assertEqual(
            supply_chain.validate_osv_archive(valid, schema_raw=schema)["entries"], 1
        )
        invalid = _zip_bytes(
            [{"path": "OSV-2026-1.json", "content": b'{"id":"OSV-2026-1"}'}]
        )
        _mapped_rejection(
            self,
            "OSV_SCHEMA_OR_ENTRY_SUBSTITUTION",
            fixture=invalid,
            expected_rejection="modified",
            operation=lambda exact: supply_chain.validate_osv_archive(
                exact, schema_raw=schema
            ),
        )
        with self.assertRaises(CanonicalError):
            supply_chain.validate_osv_archive(valid + b"x", schema_raw=schema)
        with self.assertRaises(CanonicalError) as raised:
            supply_chain.validate_osv_schema_pin(b"{}")
        self.assertIn(str(contract["schema_bytes"]), str(raised.exception))
        same_length_wrong_digest = bytearray(schema)
        indentation = same_length_wrong_digest.index(ord(" "), 1)
        same_length_wrong_digest[indentation] = ord("\t")
        self.assertEqual(len(same_length_wrong_digest), contract["schema_bytes"])
        with self.assertRaises(CanonicalError) as raised:
            supply_chain.validate_osv_schema_pin(bytes(same_length_wrong_digest))
        self.assertIn("digest", str(raised.exception))
        symlink = _zip_bytes(
            [
                {
                    "path": "OSV-2026-1.json",
                    "mode": 0o120777,
                    "content": json.dumps(
                        {"id": "OSV-2026-1", "modified": "2026-08-01T00:00:00Z"}
                    ).encode(),
                }
            ]
        )
        _mapped_rejection(
            self,
            "OSV_SYMLINK_ENTRY",
            fixture=symlink,
            expected_rejection=r"regular \.json member",
            operation=lambda exact: supply_chain.validate_osv_archive(
                exact, schema_raw=schema
            ),
        )

    def test_osv_conforming_zip64_archive_is_admitted(self) -> None:
        contract = supply_chain.feed_contract()["osv"]
        self.assertLess(65536, contract["maximum_entries"])
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        raw = _zip64_osv_archive_fixture()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
            self.assertEqual(len(archive.infolist()), 65536)
        self.assertEqual(
            supply_chain.validate_osv_archive(raw, schema_raw=schema)["entries"],
            65536,
        )

    def test_osv_non_sentinel_conforming_zip64_ending_is_admitted(self) -> None:
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        raw = _one_member_osv_zip64_ending_fixture()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.namelist(), ["OSV-2026-ZIP64.json"])
        self.assertEqual(
            supply_chain.validate_osv_archive(raw, schema_raw=schema)["entries"],
            1,
        )

    def test_osv_zip64_authoritative_values_match_representable_classic_values(
        self,
    ) -> None:
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        disagreement = _one_member_osv_zip64_ending_fixture(
            classic_disk_entries=0
        )
        with self.assertRaises(CanonicalError):
            supply_chain.validate_osv_archive(disagreement, schema_raw=schema)

    def test_osv_zip64_ending_accounts_for_exactly_its_fixed_records(self) -> None:
        extended = _zip64_with_extended_end_record(
            _zip64_osv_archive_fixture(), b"unaccounted ZIP64 ending octets"
        )
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        with self.assertRaises(CanonicalError):
            supply_chain.validate_osv_archive(extended, schema_raw=schema)

    def test_osv_zip64_count_cannot_be_downgraded_by_excising_end_records(
        self,
    ) -> None:
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        malformed = _without_zip64_end_records(_zip64_osv_archive_fixture())
        with zipfile.ZipFile(io.BytesIO(malformed), "r") as archive:
            self.assertEqual(len(archive.infolist()), 65536)
        with self.assertRaises(CanonicalError):
            supply_chain.validate_osv_archive(malformed, schema_raw=schema)

    def test_ipa_lane_still_prohibits_zip64(self) -> None:
        with self.assertRaisesRegex(CanonicalError, "ZIP64 is outside"):
            archives.validate_ipa_archive(_zip64_osv_archive_fixture())

    def test_osv_uri_format_rejects_malformed_authorities_as_a_validator_decision(
        self,
    ) -> None:
        schema = {"type": "string", "format": "uri"}
        supply_chain._validate_json_schema(  # type: ignore[attr-defined]
            "https://example.test/advisory", schema, schema, "OSV URI"
        )
        for value in ("http://exa mple.com", "http://", "http://["):
            with self.subTest(value=value), self.assertRaises(CanonicalError):
                supply_chain._validate_json_schema(  # type: ignore[attr-defined]
                    value, schema, schema, "OSV URI"
                )

    def test_trivy_feed_archive_contents_come_from_descriptor_bound_bytes(self) -> None:
        archive = _ustar(
            [
                {"path": "metadata.json", "content": b'{"Version":2}'},
                {"path": "trivy.db", "content": b"sqlite fixture"},
            ]
        )
        layer = gzip.compress(archive, mtime=0)
        manifest = canonical.load_canonical(read("feed-oci-manifest.jcs.json"), "feed")
        manifest["layers"][0]["size"] = len(layer)
        manifest["layers"][0]["digest"] = "sha256:" + canonical.sha256_hex(layer)
        result = supply_chain.validate_trivy_feed_closure(
            canonical.canonicalize(manifest),
            config_raw=b"{}",
            layer_raw=layer,
            feed_id="TRIVY_DB",
        )
        self.assertEqual(result["metadata"]["Version"], 2)

        missing_metadata = gzip.compress(
            _ustar(
                [
                    {"path": "wrong.json", "content": b"{}"},
                    {"path": "trivy.db", "content": b"sqlite fixture"},
                ]
            ),
            mtime=0,
        )
        spoiled = copy.deepcopy(manifest)
        spoiled["layers"][0]["size"] = len(missing_metadata)
        spoiled["layers"][0]["digest"] = "sha256:" + canonical.sha256_hex(
            missing_metadata
        )
        with self.assertRaises(CanonicalError):
            supply_chain.validate_trivy_feed_closure(
                canonical.canonicalize(spoiled),
                config_raw=b"{}",
                layer_raw=missing_metadata,
                feed_id="TRIVY_DB",
            )

    def test_trivy_feed_admits_ustar_and_semantically_neutral_pax(self) -> None:
        database = hashlib.shake_256(b"Trivy PAX feed fixture").digest(4096)
        rows = [
            {"path": "metadata.json", "content": b'{"Version":2}'},
            {"path": "trivy.db", "content": database},
        ]
        self.assertEqual(
            supply_chain.validate_trivy_feed_layer(
                gzip.compress(_ustar(rows), mtime=0), feed_id="TRIVY_DB"
            ),
            {"Version": 2},
        )

        neutral_rows = copy.deepcopy(rows)
        neutral_rows[0]["pax_headers"] = {
            "atime": "0.25",
            "ctime": "0.75",
            "comment": "semantic-neutral feed metadata",
            "mtime": "0.125",
        }
        self.assertEqual(
            supply_chain.validate_trivy_feed_layer(
                gzip.compress(_pax_tar(neutral_rows), mtime=0), feed_id="TRIVY_DB"
            ),
            {"Version": 2},
        )

    def test_trivy_feed_rejects_each_prohibited_mode_bit_independently(self) -> None:
        def layer(mode: int) -> bytes:
            return gzip.compress(
                _ustar(
                    [
                        {
                            "path": "metadata.json",
                            "mode": mode,
                            "content": b'{"Version":2}',
                        },
                        {
                            "path": "trivy.db",
                            "mode": mode,
                            "content": b"sqlite fixture",
                        },
                    ]
                ),
                mtime=0,
            )

        self.assertEqual(
            supply_chain.validate_trivy_feed_layer(
                layer(0o644), feed_id="TRIVY_DB"
            ),
            {"Version": 2},
        )
        for name, mode, rejection in (
            ("setuid", 0o4644, "setuid mode"),
            ("setgid", 0o2644, "setgid mode"),
            ("executable", 0o755, "executable mode"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(
                CanonicalError, rejection
            ):
                supply_chain.validate_trivy_feed_layer(
                    layer(mode), feed_id="TRIVY_DB"
                )

    def test_trivy_feed_pax_path_size_type_and_device_are_decided_by_effect(
        self,
    ) -> None:
        database = hashlib.shake_256(b"Trivy PAX refusal fixture").digest(4096)
        metadata = b'{"Version":2}'
        for attribute, equal_value, changed_value, changed_is_global in (
            ("path", "metadata.json", "wrong.json", False),
            ("size", str(len(metadata)), "999", True),
            ("SCHILY.filetype", "regular", "directory", False),
            ("SCHILY.devmajor", "0", "1", False),
            ("SCHILY.devminor", "0", "1", False),
        ):
            with self.subTest(attribute=attribute):
                equal_rows = [
                    {
                        "path": "metadata.json",
                        "content": metadata,
                        "pax_headers": {attribute: equal_value},
                    },
                    {"path": "trivy.db", "content": database},
                ]
                equal_raw = _pax_tar(equal_rows)
                with tarfile.open(fileobj=io.BytesIO(equal_raw), mode="r:*") as archive:
                    self.assertEqual(
                        [
                            (
                                row.name,
                                row.type,
                                row.size,
                                row.devmajor,
                                row.devminor,
                            )
                            for row in archive.getmembers()
                        ],
                        [
                            (
                                "metadata.json",
                                tarfile.REGTYPE,
                                len(metadata),
                                0,
                                0,
                            ),
                            ("trivy.db", tarfile.REGTYPE, len(database), 0, 0),
                        ],
                    )
                self.assertEqual(
                    supply_chain.validate_trivy_feed_layer(
                        gzip.compress(equal_raw, mtime=0), feed_id="TRIVY_DB"
                    ),
                    {"Version": 2},
                )

                changed_rows = [
                    {
                        "path": "metadata.json",
                        "content": metadata,
                        "pax_headers": (
                            {} if changed_is_global else {attribute: changed_value}
                        ),
                    },
                    {"path": "trivy.db", "content": database},
                ]
                with self.assertRaisesRegex(
                    CanonicalError,
                    rf"PAX attribute {attribute!r} changes path, type, size, link, or device semantics",
                ):
                    supply_chain.validate_trivy_feed_layer(
                        gzip.compress(
                            _pax_tar(
                                changed_rows,
                                global_pax_headers=(
                                    {attribute: changed_value}
                                    if changed_is_global
                                    else None
                                ),
                            ),
                            mtime=0,
                        ),
                        feed_id="TRIVY_DB",
                    )

    def test_simulator_lane_still_rejects_pax_extensions(self) -> None:
        rows = [
            {
                "path": "bg-open-wallet-synthetic.app/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
                "pax_headers": {"comment": "not permitted in simulator lane"},
            },
            {
                "path": "bg-open-wallet-synthetic.app/ordinary",
                "content": b"ordinary",
            },
        ]
        with self.assertRaisesRegex(CanonicalError, "unsupported tar typeflag"):
            archives.validate_simulator_tar_archive(_pax_tar(rows))

    @covers_abuse_cases("FEED_OBJECT_DIGEST_SUBSTITUTION")
    def test_feed_row_digests_bind_exact_osv_and_top_level_oci_bytes(self) -> None:
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        osv = _zip_bytes(
            [
                {
                    "path": "OSV-2026-1.json",
                    "content": b'{"id":"OSV-2026-1","modified":"2026-08-01T00:00:00Z"}',
                }
            ]
        )
        contract = supply_chain.feed_contract()

        def trivy(feed_id: str) -> tuple[bytes, bytes, bytes]:
            feed = contract["oci_feeds"][feed_id]
            archive = _ustar(
                [
                    {"path": "metadata.json", "content": b'{"Version":2}'},
                    {"path": feed["database_filename"], "content": b"sqlite fixture"},
                ]
            )
            layer = gzip.compress(archive, mtime=0)
            manifest = canonical.load_canonical(
                read("feed-oci-manifest.jcs.json"), "feed manifest"
            )
            manifest["layers"][0].update(
                {
                    "mediaType": feed["layer_media_type"],
                    "digest": "sha256:" + canonical.sha256_hex(layer),
                    "size": len(layer),
                    "annotations": {
                        "org.opencontainers.image.title": feed["layer_title"]
                    },
                }
            )
            return canonical.canonicalize(manifest), b"{}", layer

        objects = {
            "TRIVY_DB": trivy("TRIVY_DB"),
            "TRIVY_JAVA_DB": trivy("TRIVY_JAVA_DB"),
        }
        bundle = canonical.load_canonical(read("feed-bundle.jcs.json"), "feed bundle")
        bundle["feeds"][0]["object_sha256"] = canonical.sha256_hex(osv)
        bundle["feeds"][1]["object_sha256"] = canonical.sha256_hex(
            objects["TRIVY_DB"][0]
        )
        bundle["feeds"][2]["object_sha256"] = canonical.sha256_hex(
            objects["TRIVY_JAVA_DB"][0]
        )
        raw = canonical.canonicalize(bundle)
        supply_chain.validate_feed_bundle_closure(
            raw,
            osv_archive_raw=osv,
            osv_schema_raw=schema,
            trivy_objects=objects,
        )

        for index, supplied in enumerate(("f" * 64, "e" * 64, "d" * 64)):
            spoiled = copy.deepcopy(bundle)
            spoiled["feeds"][index]["object_sha256"] = supplied
            _mapped_rejection(
                self,
                "FEED_OBJECT_DIGEST_SUBSTITUTION",
                fixture=canonical.canonicalize(spoiled),
                expected_rejection="object_sha256",
                operation=lambda exact: supply_chain.validate_feed_bundle_closure(
                    exact,
                    osv_archive_raw=osv,
                    osv_schema_raw=schema,
                    trivy_objects=objects,
                ),
            )

        bad_config = dict(objects)
        bad_config["TRIVY_DB"] = (objects["TRIVY_DB"][0], b"{ }", objects["TRIVY_DB"][2])
        with self.assertRaises(CanonicalError) as raised:
            supply_chain.validate_feed_bundle_closure(
                raw,
                osv_archive_raw=osv,
                osv_schema_raw=schema,
                trivy_objects=bad_config,
            )
        self.assertIn("config descriptor", str(raised.exception))

    def test_both_trivy_lock_variants_validate_and_differ_by_exactly_five_fields(self) -> None:
        pending = supply_chain.validate_trivy_trust_lock(read("trivy-trust-pending.jcs.json"))
        accepted = supply_chain.validate_trivy_trust_lock(read("trivy-trust-accepted.jcs.json"))
        self.assertEqual(pending["status"], supply_chain.PENDING_STATUS)
        added = set(accepted) - set(pending)
        self.assertEqual(added, set(supply_chain.ACCEPTED_ONLY_FIELDS))
        unchanged = {name for name in pending if name != "status"}
        for name in unchanged:
            self.assertEqual(pending[name], accepted[name], msg=name)

    @covers_abuse_cases("TRIVY_CANDIDATE_POLICY_BYPASS")
    def test_trivy_non_release_candidate_tools_enforce_every_named_object(self) -> None:
        pending = canonical.load_canonical(read("trivy-trust-pending.jcs.json"), "pending")
        image_raw = canonical.canonicalize(
            {
                "schemaVersion": 2,
                "mediaType": oci.MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": oci.CONFIG_MEDIA_TYPE,
                    "digest": "sha256:" + "a" * 64,
                    "size": 2,
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": "sha256:" + "b" * 64,
                        "size": 1,
                    }
                ],
            }
        )
        recipe = {
            "schema_version": 1,
            "tool_id": "TRIVY",
            "tool_version": "0.69.3",
            "source_commit": pending["source_commit"],
            "builder": "CLEAN_INDEPENDENT",
            "network": "DISABLED",
            "secrets": "NONE",
            "source_mount": "READ_ONLY",
            "commands": [["go", "build", "./cmd/trivy"]],
        }
        denylist = {
            "schema_version": 1,
            "advisory_id": "GHSA-69fq-xp46-6x23",
            "prohibited_versions": ["0.50.0"],
            "prohibited_image_digests": ["sha256:" + "9" * 64],
            "prohibited_intervals": [
                {
                    "starts_at": "2025-01-01T00:00:00Z",
                    "ends_at": "2025-02-01T00:00:00Z",
                }
            ],
            "known_safe_source_commit": pending["source_commit"],
        }
        diff = {
            "schema_version": 1,
            "source_commit": pending["source_commit"],
            "known_safe_source_commit": pending["source_commit"],
            "changed_paths": [],
            "binary_changes": False,
        }
        recipe_raw = canonical.canonicalize(recipe)
        denylist_raw = canonical.canonicalize(denylist)
        diff_raw = canonical.canonicalize(diff)
        review = {
            "schema_version": 1,
            "source_diff_digest": "sha256:" + canonical.sha256_hex(diff_raw),
            "image_digest": "sha256:" + canonical.sha256_hex(image_raw),
            "reviewer_roles": ["SECURITY", "SUPPLY_CHAIN"],
            "reviewed_at": "2026-08-01T00:00:00Z",
            "outcome": "PASS",
        }
        review_raw = canonical.canonicalize(review)
        feed_raw = read("feed-bundle.jcs.json")
        pending.update(
            {
                "image_digest": review["image_digest"],
                "rebuild_recipe_digest": "sha256:" + canonical.sha256_hex(recipe_raw),
                "source_diff_digest": "sha256:" + canonical.sha256_hex(diff_raw),
                "review_evidence_digest": "sha256:" + canonical.sha256_hex(review_raw),
                "vulnerability_feed_bundle_digest": "sha256:"
                + canonical.sha256_hex(feed_raw),
                "vulnerability_feed_snapshot_at": canonical.load_canonical(
                    feed_raw, "feed"
                )["generated_at"],
            }
        )
        preactivation = {
            field: pending[field] for field in supply_chain.PREACTIVATION_FIELDS
        }
        preactivation_raw = canonical.canonicalize(preactivation)
        pending["preactivation_digest"] = "sha256:" + canonical.sha256_hex(
            preactivation_raw
        )
        pending_raw = canonical.canonicalize(pending)
        supply_chain.validate_trivy_candidate(
            pending_lock_raw=pending_raw,
            preactivation_raw=preactivation_raw,
            denylist_raw=denylist_raw,
            rebuild_recipe_raw=recipe_raw,
            source_diff_raw=diff_raw,
            review_evidence_raw=review_raw,
            image_manifest_raw=image_raw,
            feed_bundle_raw=feed_raw,
            built_at="2026-08-01T00:00:00Z",
        )

        denied = copy.deepcopy(denylist)
        denied["prohibited_versions"] = ["0.50.0", "0.69.3"]
        _mapped_rejection(
            self,
            "TRIVY_CANDIDATE_POLICY_BYPASS",
            fixture=canonical.canonicalize(denied),
            expected_rejection="explicitly denied",
            operation=lambda exact: supply_chain.validate_trivy_denylist(
                exact,
                candidate_version="0.69.3",
                image_digest=pending["image_digest"],
                built_at="2026-08-01T00:00:00Z",
            ),
        )
        networked = dict(recipe)
        networked["network"] = "ENABLED"
        with self.assertRaises(CanonicalError):
            supply_chain.validate_trivy_rebuild_recipe(
                canonical.canonicalize(networked), source_commit=pending["source_commit"]
            )
        one_role = dict(review)
        one_role["reviewer_roles"] = ["SECURITY"]
        with self.assertRaises(CanonicalError):
            supply_chain.validate_trivy_review_evidence(
                canonical.canonicalize(one_role),
                source_diff_digest=review["source_diff_digest"],
                image_digest=review["image_digest"],
            )

    def test_the_locked_closure_is_exactly_what_the_repository_pins(self) -> None:
        closure = evidence.locked_closure()
        by_ecosystem: dict[str, list[str]] = {}
        for row in closure:
            by_ecosystem.setdefault(row["ecosystem"], []).append(row["component_id"])
        self.assertEqual(
            sorted(by_ecosystem["CONTAINER_TOOLCHAIN"]),
            [
                "ANDROID", "ANDROID_BUILD_TOOLS", "ANDROID_CMDLINE_TOOLS",
                "ANDROID_EMULATOR", "ANDROID_PLATFORM", "ANDROID_PLATFORM_TOOLS",
                "ANDROID_SYSTEM_IMAGE", "GO", "GRADLE", "NODE", "NPM", "SWIFT",
                "TEMURIN_JDK", "TEMURIN_JDK_ANDROID",
            ],
        )
        self.assertEqual(
            sorted(by_ecosystem["GRADLE_ANDROID_ADOPTION"]),
            [
                "org.multipaz:multipaz-android:0.100.0",
                "org.multipaz:multipaz-longfellow-android:0.100.0",
                "org.multipaz:multipaz-longfellow:0.100.0",
                "org.multipaz:multipaz:0.100.0",
            ],
        )
        self.assertEqual(by_ecosystem["PYTHON"], ["PyYAML"])
        self.assertEqual(
            by_ecosystem["NPM"],
            [
                "<workspace-root>",
                "apps/ios-wallet",
                "apps/operator-portal",
                "build-logic/node-foundation",
                "node_modules/@bg-open-wallet/build-foundation",
                "node_modules/@bg-open-wallet/ios-wallet",
                "node_modules/@bg-open-wallet/operator-portal",
                "node_modules/@bg-open-wallet/testkit",
                "node_modules/axe-core",
                "packages/testkit",
            ],
        )

    @covers_abuse_cases("DEPENDENCY_LICENCE_OR_NOTICE_OMISSION")
    def test_every_closure_component_has_an_explicit_licence_disposition(self) -> None:
        closure = evidence.locked_closure()
        for row in closure:
            self.assertTrue(row["licence_disposition"], msg=row["component_id"])
            canonical.require_bare_digest(row["licence_evidence_sha256"], row["component_id"])
        temurin = next(row for row in closure if row["component_id"] == "TEMURIN_JDK")
        self.assertEqual(
            [item["path"] for item in temurin["licence_material"]],
            [
                "/opt/java/openjdk/legal/java.base/LICENSE",
                "/opt/java/openjdk/legal/java.base/ASSEMBLY_EXCEPTION",
            ],
        )
        linked = next(
            row
            for row in closure
            if row["component_id"] == "node_modules/@bg-open-wallet/build-foundation"
        )
        self.assertEqual(
            linked["licence_disposition"],
            "EXPLICIT_LINK_TARGET_DECLARED_LICENCE",
        )
        self.assertEqual(linked["declared_licence"], "EUPL-1.2")
        npm_rows = [row for row in closure if row["ecosystem"] == "NPM"]
        first_party_npm_rows = [
            row for row in npm_rows if row["declared_licence"] == "EUPL-1.2"
        ]
        # Four registered first-party workspaces, their four workspace links
        # and the workspace root all declare EUPL-1.2 explicitly; axe-core carries MPL-2.0.
        self.assertEqual(9, len(first_party_npm_rows))
        self.assertTrue(all(not row["exception"] for row in first_party_npm_rows))
        self.assertTrue(
            all(
                row["licence_disposition"]
                in {"EXPLICIT_DECLARED_LICENCE", "EXPLICIT_LINK_TARGET_DECLARED_LICENCE"}
                for row in first_party_npm_rows
            )
        )
        axe_core = next(
            row for row in npm_rows if row["component_id"] == "node_modules/axe-core"
        )
        self.assertEqual("MPL-2.0", axe_core["declared_licence"])
        self.assertEqual("EXPLICIT_DECLARED_LICENCE", axe_core["licence_disposition"])
        self.assertFalse(axe_core["exception"])
        self.assertEqual(
            "LOCAL_PATH:file:/dependencies/web/npm/axe-core-4.10.3.tgz",
            axe_core["pin"],
        )
        unjustified = copy.deepcopy(closure)
        npm = next(
            row
            for row in unjustified
            if row["ecosystem"] == "NPM" and row["component_id"] == "<workspace-root>"
        )
        npm["declared_licence"] = "UNLICENSED"
        npm["exception"] = False
        unjustified_raw = canonical.canonicalize(unjustified)
        _mapped_rejection(
            self,
            "DEPENDENCY_LICENCE_OR_NOTICE_OMISSION",
            fixture=unjustified_raw,
            expected_rejection="UNLICENSED",
            operation=lambda exact: evidence._require_complete_licence_evidence(  # type: ignore[attr-defined]
                canonical.load_canonical(exact, "licence negative fixture")
            ),
        )
        self.assertIn("ASSEMBLY_EXCEPTION", evidence.build_evidence_pack()["notice"])

    def test_every_sbom_exception_carries_a_justification_and_a_producing_task(self) -> None:
        pack = evidence.build_evidence_pack()
        known = {path.name.split(" ", 1)[0].upper() for path in BACKLOG_TASKS.glob("*.md")}
        self.assertTrue(pack["exceptions"], "the pack records no exception at all")
        for row in pack["exceptions"]:
            self.assertTrue(row["justification"].strip(), msg=row["component_id"])
            self.assertRegex(row["producing_task"], TASK_ID)
            self.assertIn(row["producing_task"], known)
        npm_exceptions = [
            row for row in pack["exceptions"] if row["ecosystem"] == "NPM"
        ]
        self.assertEqual(len(npm_exceptions), 0)
        by_component = {row["component_id"]: row["producing_task"] for row in pack["exceptions"]}
        self.assertEqual(evidence.WORKSPACE_EXCEPTION_PRODUCING_TASK, "BGOW-001.130")
        self.assertEqual(evidence.EXCEPTION_PRODUCING_TASK, "BGOW-001.44")
        self.assertEqual(by_component["PyYAML"], evidence.EXCEPTION_PRODUCING_TASK)

    def test_a_first_party_exception_must_justify_more_than_licence_absence(
        self,
    ) -> None:
        with self.assertRaisesRegex(CanonicalError, "recording absent licence"):
            evidence._require_exception_justification(  # type: ignore[attr-defined]
                "<workspace-root>",
                "The repository contains no licence grant or licence text.",
            )

    @covers_abuse_cases("TOE_CERTIFICATION_OVERCLAIM")
    def test_the_evidence_pack_identifies_a_toe_and_claims_no_certification(self) -> None:
        pack = evidence.build_evidence_pack()
        target = pack["evaluation_target"]
        self.assertTrue(target["target_id"])
        self.assertTrue(target["description"])
        self.assertTrue(target["boundary_excludes"])
        self.assertEqual(target["claim"], "SYNTHETIC TEST / NOT CERTIFIED")
        self.assertEqual(pack["analysis_tools_executed"], [])
        rendered = json.dumps(pack).lower()
        for forbidden in ("is certified", "certification achieved", "production ready", "compliant with"):
            self.assertNotIn(forbidden, rendered)
        overclaim = copy.deepcopy(target)
        overclaim["claim"] = "certification achieved"
        overclaim_raw = canonical.canonicalize(overclaim)
        _mapped_rejection(
            self,
            "TOE_CERTIFICATION_OVERCLAIM",
            fixture=overclaim_raw,
            expected_rejection="claim",
            operation=lambda exact: evidence._reject_certification_claims(  # type: ignore[attr-defined]
                canonical.load_canonical(exact, "TOE overclaim fixture")
            ),
        )

    def test_the_notice_names_every_closure_component(self) -> None:
        pack = evidence.build_evidence_pack()
        for row in pack["components"]:
            self.assertIn(row["component_id"], pack["notice"])

    def test_the_cyclonedx_bom_binds_its_artifact_row(self) -> None:
        row = _artifact_row("oci-wallet-provider")
        bom = evidence.build_cyclonedx(
            artifact_id=row["artifact_id"],
            artifact_digest=row["artifact_digest"],
            release_version="1.0.0",
        )
        artifact_set_module.validate_sbom(
            canonical.canonicalize(bom), artifact_row=row, release_version="1.0.0"
        )
        with self.assertRaises(CanonicalError):
            artifact_set_module.validate_sbom(
                canonical.canonicalize(bom), artifact_row=_artifact_row("oci-key-broker"),
                release_version="1.0.0",
            )
        missing = copy.deepcopy(bom)
        missing["components"].pop()
        with self.assertRaises(CanonicalError) as raised:
            artifact_set_module.validate_sbom(
                canonical.canonicalize(missing),
                artifact_row=row,
                release_version="1.0.0",
            )
        self.assertIn("complete locked dependency closure", str(raised.exception))
        drifted_schema = copy.deepcopy(bom)
        drifted_schema["metadata"]["properties"][2]["value"] = "f" * 64
        with self.assertRaises(CanonicalError) as raised:
            artifact_set_module.validate_sbom(
                canonical.canonicalize(drifted_schema),
                artifact_row=row,
                release_version="1.0.0",
            )
        self.assertIn("immutable schema", str(raised.exception))
        with self.assertRaises(CanonicalError) as raised:
            artifact_set_module.validate_sbom_against_pinned_schema(
                canonical.canonicalize(bom),
                cyclonedx_schema_raw=b"{}",
                artifact_row=row,
                release_version="1.0.0",
            )
        self.assertIn("exact-byte SHA-256 pin", str(raised.exception))
        schema = base64.b64decode(
            b"".join(read("cyclonedx-bom-1.6.schema.json.b64").split()),
            validate=True,
        )
        self.assertEqual(len(schema), 262666)
        self.assertEqual(
            canonical.sha256_hex(schema),
            artifact_set_module.CYCLONEDX_SCHEMA_SHA256,
        )
        artifact_set_module.validate_sbom_against_pinned_schema(
            canonical.canonicalize(bom),
            cyclonedx_schema_raw=schema,
            artifact_row=row,
            release_version="1.0.0",
        )
        schema_invalid = copy.deepcopy(bom)
        schema_invalid["metadata"]["component"]["type"] = "NOT_A_COMPONENT_TYPE"
        with self.assertRaises(CanonicalError):
            artifact_set_module.validate_sbom_against_pinned_schema(
                canonical.canonicalize(schema_invalid),
                cyclonedx_schema_raw=schema,
                artifact_row=row,
                release_version="1.0.0",
            )

    @covers_abuse_cases("EVIDENCE_BINDING_CYCLE")
    def test_the_binding_graph_is_derived_and_reverse_schema_edges_reject(self) -> None:
        forward = set(evidence.check_binding_edges())
        self.assertIn(
            (
                "PLATFORM_QUALIFICATION_RESULT",
                "APKSIGNER_VERIFICATION_REPORT",
            ),
            forward,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in evidence.EVIDENCE_SCHEMA_PATHS.values():
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPOSITORY_ROOT / path, target)
            path = root / evidence.EVIDENCE_SCHEMA_PATHS[
                "PLATFORM_QUALIFICATION_RESULT_ANDROID"
            ]
            schema = json.loads(path.read_text(encoding="utf-8"))
            schema["properties"]["native_signature_evidence_sha256"] = {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
            }
            path.write_text(json.dumps(schema), encoding="utf-8")
            _mapped_rejection(
                self,
                "EVIDENCE_BINDING_CYCLE",
                fixture=path.read_bytes(),
                expected_rejection="cycle",
                operation=lambda _exact: evidence.check_binding_edges(root),
            )

    def test_platform_qualification_aliases_are_one_graph_node(self) -> None:
        pristine = evidence.check_binding_edges()
        self.assertEqual(len(pristine), 27)
        reverse_members = (
            "platform_qualification_result_android_sha256",
            "platform_qualification_result_ios_sha256",
            "platform_qualification_result_android_digest",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = REPOSITORY_ROOT / evidence.GENERATED_SCHEMA_ROOT
            target = root / evidence.GENERATED_SCHEMA_ROOT
            shutil.copytree(source, target)
            self.assertEqual(evidence.check_binding_edges(root), pristine)
            path = root / evidence.EVIDENCE_SCHEMA_PATHS[
                "MOBILE_STATIC_ASSESSMENT_RESULT"
            ]
            original = path.read_bytes()
            for field in reverse_members:
                with self.subTest(field=field):
                    schema = json.loads(original)
                    schema["properties"][field] = {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                    }
                    path.write_text(json.dumps(schema), encoding="utf-8")
                    with self.assertRaisesRegex(CanonicalError, "cycle") as raised:
                        evidence.check_binding_edges(root)
                    self.assertIn(
                        "MOBILE_STATIC_ASSESSMENT_RESULT",
                        str(raised.exception),
                    )
                    self.assertIn(
                        "PLATFORM_QUALIFICATION_RESULT",
                        str(raised.exception),
                    )

    def test_release_manifest_aliases_cannot_hide_a_reverse_real_schema_edge(
        self,
    ) -> None:
        pristine = evidence.check_binding_edges()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = REPOSITORY_ROOT / evidence.GENERATED_SCHEMA_ROOT
            shutil.copytree(source, root / evidence.GENERATED_SCHEMA_ROOT)
            path = root / evidence.EVIDENCE_SCHEMA_PATHS[
                "APKSIGNER_VERIFICATION_REPORT"
            ]
            original = json.loads(path.read_text(encoding="utf-8"))
            for member in (
                "release_manifest_lock_digest",
                "release_manifest_jws_digest",
                "release_manifest_payload_digest",
                "platform_qualification_result_lock_digest",
                "release_teardown_inventory_lock_digest",
                "component_manifest_jws_digest",
                "final_review_verdict_payload_digest",
                "raw_assessment_report_sha256",
            ):
                schema = copy.deepcopy(original)
                schema["properties"][member] = {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                }
                path.write_text(json.dumps(schema), encoding="utf-8")
                with self.assertRaisesRegex(
                    CanonicalError,
                    "terminal kind APKSIGNER_VERIFICATION_REPORT",
                    msg=member,
                ):
                    evidence.check_binding_edges(root)
                path.write_text(json.dumps(original), encoding="utf-8")
            self.assertEqual(evidence.check_binding_edges(root), pristine)

    def test_every_discovered_schema_kind_resolves_with_interposed_role_nouns(
        self,
    ) -> None:
        sources: dict[str, set[str]] = {}
        schema_kinds: dict[str, str] = {}
        evidence._add_generated_schema_sources(  # type: ignore[attr-defined]
            sources, schema_kinds, REPOSITORY_ROOT
        )
        self.assertEqual(len(schema_kinds), 32)
        for alias, target in schema_kinds.items():
            for noun in ("lock", "jws", "payload"):
                with self.subTest(alias=alias, noun=noun):
                    self.assertEqual(
                        evidence._resolve_digest_target(  # type: ignore[attr-defined]
                            f"{alias}_{noun}",
                            {},
                            schema_kinds,
                            schema_kind_fallback=True,
                        ),
                        target,
                    )

    def test_final_review_aliases_cannot_hide_a_reverse_real_schema_edge(
        self,
    ) -> None:
        pristine = evidence.check_binding_edges()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = REPOSITORY_ROOT / evidence.GENERATED_SCHEMA_ROOT
            shutil.copytree(source, root / evidence.GENERATED_SCHEMA_ROOT)
            path = root / (
                "packages/contracts/generated/evidence/"
                "final-review-request-v1.schema.json"
            )
            original = json.loads(path.read_text(encoding="utf-8"))
            for member in (
                "final_review_verdict_sha256",
                "final_review_verdict_lock_digest",
                "final_review_verdict_jws_digest",
                "final_review_verdict_payload_digest",
            ):
                schema = copy.deepcopy(original)
                schema["properties"][member] = {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                }
                path.write_text(json.dumps(schema), encoding="utf-8")
                with self.subTest(member=member), self.assertRaisesRegex(
                    CanonicalError, "cycle"
                ):
                    evidence.check_binding_edges(root)
                path.write_text(json.dumps(original), encoding="utf-8")
            self.assertEqual(evidence.check_binding_edges(root), pristine)

    def test_real_apksigner_schema_uses_one_registered_graph_node(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for schema_path in evidence.EVIDENCE_SCHEMA_PATHS.values():
                target = root / schema_path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPOSITORY_ROOT / schema_path, target)
            path = root / (
                "packages/contracts/generated/evidence/"
                "android-apksigner-verification-report-v1.schema.json"
            )
            self.assertEqual(
                evidence._schema_kind(path),  # type: ignore[attr-defined]
                "APKSIGNER_VERIFICATION_REPORT",
            )
            schema = json.loads(path.read_text(encoding="utf-8"))
            schema["properties"]["qualification_result_sha256"] = {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
            }
            path.write_text(json.dumps(schema), encoding="utf-8")
            with self.assertRaisesRegex(
                CanonicalError,
                "terminal kind APKSIGNER_VERIFICATION_REPORT|cycle",
            ):
                evidence.check_binding_edges(root)

    def test_terminal_guard_rejects_a_noncyclic_real_schema_outgoing_edge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for schema_path in evidence.EVIDENCE_SCHEMA_PATHS.values():
                target = root / schema_path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPOSITORY_ROOT / schema_path, target)
            path = root / (
                "packages/contracts/generated/evidence/"
                "android-apksigner-verification-report-v1.schema.json"
            )
            schema = json.loads(path.read_text(encoding="utf-8"))
            schema["properties"]["sbom_sha256"] = {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
            }
            path.write_text(json.dumps(schema), encoding="utf-8")
            with self.assertRaisesRegex(
                CanonicalError,
                "terminal kind APKSIGNER_VERIFICATION_REPORT",
            ):
                evidence.check_binding_edges(root)

    @covers_abuse_cases("GENERATED_SCHEMA_DISCOVERY_BYPASS")
    def test_every_generated_schema_participates_in_binding_graph_discovery(
        self,
    ) -> None:
        generated = sorted(
            (REPOSITORY_ROOT / evidence.GENERATED_SCHEMA_ROOT).rglob(
                "*.schema.json"
            )
        )
        self.assertGreater(len(generated), len(evidence.EVIDENCE_SCHEMA_PATHS))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for source in generated:
                relative = source.relative_to(REPOSITORY_ROOT)
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            request = (
                root
                / evidence.GENERATED_SCHEMA_ROOT
                / "evidence/final-review-request-v1.schema.json"
            )
            schema = json.loads(request.read_text(encoding="utf-8"))
            schema["properties"]["final_review_verdict_sha256"] = {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
            }
            request.write_text(json.dumps(schema), encoding="utf-8")
            _mapped_rejection(
                self,
                "GENERATED_SCHEMA_DISCOVERY_BYPASS",
                fixture=request.read_bytes(),
                expected_rejection="cycle",
                operation=lambda _exact: evidence.check_binding_edges(root),
            )

    def test_both_platform_qualification_schemas_admit_generated_bytes(self) -> None:
        digest = "a" * 64
        common = {
            "schema_version": 1,
            "profile_id": artifact_set_module.PROFILE_ID,
            "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
            "run_id": FIXTURE_RUN_ID,
            "release_run_context_lock_sha256": digest,
            "source_commit": "b" * 40,
            "trusted_time_proof_jws_sha256": digest,
            "qualified_at": "2026-08-01T00:00:00Z",
            "outcome": "PASS",
        }
        android = {
            **common,
            "qualification_lock_sha256": digest,
            "artifacts": [
                {
                    "artifact_id": artifact_id,
                    "application_id": artifact_set_module.android_application_id(
                        FIXTURE_RUN_ID, ("verifier", "wallet")[index]
                    ),
                    "version_name": "1.0.0",
                    "version_code": 1,
                    "unsigned_artifact_sha256": digest,
                    "artifact_sha256": digest,
                    "artifact_size": 1,
                    "signer_key_version_id": "fixture",
                    "signer_certificate_der_sha256": digest,
                    "apksigner_report_sha256": digest,
                    "install_evidence_sha256": digest,
                    "journey_evidence_sha256": digest,
                    "hardware_boundary_evidence_sha256": digest,
                    "mobsf_result_sha256": digest,
                }
                for index, artifact_id in enumerate(
                    ("android-verifier-apk", "android-wallet-apk")
                )
            ],
            "runner_evidence_sha256": digest,
            "device_evidence_sha256": digest,
            "teardown_evidence_sha256": digest,
        }
        entitlements = {
            "application-identifier": (
                "TEAMID1234."
                + artifact_set_module.ios_bundle_identifier(FIXTURE_RUN_ID)
            )
        }
        entitlements_blob = (
            struct.pack(">II", 0xFADE7171, 8 + len(plistlib.dumps(entitlements)))
            + plistlib.dumps(entitlements)
        )
        code_directory = struct.pack(">II", 0xFADE0C02, 12) + b"CODE"
        first_offset = 12 + 2 * 8
        signature = (
            struct.pack(
                ">III", 0xFADE0CC0, first_offset + len(code_directory) + len(entitlements_blob), 2
            )
            + struct.pack(">II", 0, first_offset)
            + struct.pack(">II", 5, first_offset + len(code_directory))
            + code_directory
            + entitlements_blob
        )
        command = struct.pack("<IIII", 0x1D, 16, 48, len(signature))
        macho = (
            struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
            + command
            + signature
        )
        info_plist = plistlib.dumps(
            {
                "CFBundleExecutable": "BGOpenWallet",
                "CFBundleIdentifier": artifact_set_module.ios_bundle_identifier(
                    FIXTURE_RUN_ID
                ),
            }
        )
        ipa = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": info_plist,
                },
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": macho,
                },
            ]
        )
        derived = evidence._derive_ipa_code_objects(ipa)  # type: ignore[attr-defined]
        code_path = "Payload/BGOpenWallet.app"
        leaf_digest = "c" * 64
        ios_lock = {
            "run_id": FIXTURE_RUN_ID,
            "release_run_context_lock_sha256": digest,
            "qualified_device_id_sha256": digest,
            "leaf_certificate_der_sha256": leaf_digest,
            "expected_code_objects": [
                {
                    "relative_path": code_path,
                    "bundle_id": artifact_set_module.ios_bundle_identifier(FIXTURE_RUN_ID),
                    "expected_entitlements_sha256": derived[code_path][
                        "effective_entitlements_sha256"
                    ],
                }
            ],
        }
        ios_lock_raw = canonical.canonicalize(ios_lock)
        ios = {
            **common,
            "input_lock_sha256": canonical.sha256_hex(ios_lock_raw),
            "unsigned_archive_sha256": digest,
            "exported_ipa_sha256": canonical.sha256_hex(ipa),
            "qualified_device_id_sha256": digest,
            "code_objects": [
                {
                    "relative_path": code_path,
                    "code_directory_sha256": derived[code_path][
                        "code_directory_sha256"
                    ],
                    "code_signature_superblob_sha256": derived[code_path][
                        "code_signature_superblob_sha256"
                    ],
                    "effective_entitlements_sha256": derived[code_path][
                        "effective_entitlements_sha256"
                    ],
                    "leaf_certificate_der_sha256": leaf_digest,
                }
            ],
            "static_assessment_result_sha256": digest,
            "install_test_evidence_sha256": digest,
            "cleanup_evidence_sha256": digest,
        }
        for kind, value, keyword in (
            ("PLATFORM_QUALIFICATION_RESULT_ANDROID", android, {}),
            (
                "PLATFORM_QUALIFICATION_RESULT_IOS",
                ios,
                {
                    "accepted_input_lock_bytes": ios_lock_raw,
                    "exported_ipa_bytes": ipa,
                },
            ),
        ):
            with self.subTest(kind=kind):
                admitted, edges = evidence.admit_generated_evidence_edges(
                    kind, canonical.canonicalize(value), **keyword
                )
                self.assertEqual(admitted, value)
                self.assertTrue(edges)
                with self.assertRaises(CanonicalError):
                    evidence.admit_generated_evidence_edges(kind, b"{}", **keyword)

        wrong_android = copy.deepcopy(android)
        wrong_android["artifacts"][0]["application_id"] = "bg.openwallet.synthetic.0"
        with self.assertRaisesRegex(CanonicalError, "run-bound application_id"):
            evidence.admit_generated_evidence_edges(
                "PLATFORM_QUALIFICATION_RESULT_ANDROID",
                canonical.canonicalize(wrong_android),
            )
        wrong_ios = copy.deepcopy(ios)
        wrong_ios["code_objects"][0]["code_signature_superblob_sha256"] = "f" * 64
        with self.assertRaisesRegex(CanonicalError, "code_signature_superblob"):
            evidence.admit_generated_evidence_edges(
                "PLATFORM_QUALIFICATION_RESULT_IOS",
                canonical.canonicalize(wrong_ios),
                accepted_input_lock_bytes=ios_lock_raw,
                exported_ipa_bytes=ipa,
            )


class CryptographicTransparencyTests(unittest.TestCase):
    """Non-release keys signed by the independent foundation implementation."""

    RUN_START = "2026-07-31T00:00:00Z"
    RUN_EXPIRES = "2026-08-03T00:00:00Z"
    VALID_FROM = "2026-07-31T00:00:00Z"
    VALID_UNTIL = "2026-08-03T00:00:00Z"

    @classmethod
    def _project_key(cls, logical: str, signer: str) -> tuple[str, dict]:
        kid = (
            f"{logical}."
            f"{_b64url(bytes.fromhex(canonical.sha256_hex(_fixture_p256_spki(signer))))}"
        )
        return kid, {
            "logical_key_id": logical,
            "kid": kid,
            "public_key_spki_der": _fixture_p256_spki(signer),
            "valid_from": cls.VALID_FROM,
            "valid_until": cls.VALID_UNTIL,
        }

    @classmethod
    def _closure(cls) -> tuple[bytes, bytes, dict, dict]:
        manifest_payload = canonical.load_canonical(
            read("manifest-genesis.jcs.json"), "manifest"
        )
        manifest = _fixture_jws(
            manifest_payload,
            typ=identity_module.MANIFEST_TYP,
            logical_key=identity_module.MANIFEST_KEY_ID,
            signer="fixture manifest",
        )
        root = hashlib.sha256(b"\x00" + manifest).digest()
        proof_raw = canonical.canonicalize(
            {
                "hashes": [],
                "logIndex": 0,
                "rootHash": root.hex(),
                "treeSize": 1,
            }
        )
        origin = (
            f"bg-open-wallet.test/release-transparency/{manifest_payload['run_id']}"
        )
        note_body = f"{origin}\n1\n{base64.b64encode(root).decode('ascii')}\n".encode(
            "utf-8"
        )
        checkpoint_spki = _fixture_p256_spki("fixture checkpoint note")
        checkpoint_key_id = hashlib.sha256(checkpoint_spki).digest()[:4]
        note_signature = _fixture_der_signature(
            foundation._es256_sign(note_body, "fixture checkpoint note")
        )
        checkpoint_key_name = origin + "/checkpoint"
        note = (
            note_body
            + b"\n"
            + f"\u2014 {checkpoint_key_name} ".encode("utf-8")
            + base64.b64encode(checkpoint_key_id + note_signature)
            + b"\n"
        )
        checkpoint_payload = {
            "profile_id": artifact_set_module.PROFILE_ID,
            "run_id": manifest_payload["run_id"],
            "release_manifest_digest": canonical.sha256_hex(manifest),
            "log_origin": origin,
            "tree_size": 1,
            "root_hash": root.hex(),
            "checkpoint_note_digest": canonical.sha256_hex(note),
            "inclusion_proof_digest": canonical.sha256_hex(proof_raw),
            "integrated_at": "2026-08-01T00:01:00Z",
        }
        checkpoint = _fixture_jws(
            checkpoint_payload,
            typ=identity_module.CHECKPOINT_TYP,
            logical_key=identity_module.CHECKPOINT_KEY_ID,
            signer="fixture project checkpoint",
        )
        project_keys = dict(
            [
                cls._project_key(identity_module.MANIFEST_KEY_ID, "fixture manifest"),
                cls._project_key(
                    identity_module.CHECKPOINT_KEY_ID, "fixture project checkpoint"
                ),
            ]
        )
        external_keys = {
            "transparency-log-c2sp-note-signer": {
                "logical_key_id": "transparency-log-c2sp-note-signer",
                "key_name": checkpoint_key_name,
                "key_id": checkpoint_key_id,
                "public_key_spki_der": checkpoint_spki,
                "valid_from": cls.VALID_FROM,
                "valid_until": cls.VALID_UNTIL,
            }
        }
        witnesses = []
        for minute, domain in ((2, "audit"), (3, "release-operator")):
            logical = f"witness-{domain}"
            signer = f"fixture project witness {domain}"
            project_keys.update([cls._project_key(logical, signer)])
            seed = hashlib.sha256(f"fixture external witness {domain}".encode()).digest()
            _private, public = foundation._ed25519_keypair(seed)
            key_name = f"{origin}/witness/{domain}"
            key_id = hashlib.sha256(
                key_name.encode("utf-8") + b"\n\x04" + public
            ).digest()[:4]
            timestamp = canonical.instant(f"2026-08-01T00:0{minute}:00Z")
            message = (
                f"cosignature/v1\ntime {timestamp}\n".encode("ascii") + note_body
            )
            line = (
                f"\u2014 {key_name} ".encode("utf-8")
                + base64.b64encode(
                    key_id
                    + timestamp.to_bytes(8, "big")
                    + foundation._ed25519_sign(seed, message)
                )
                + b"\n"
            )
            witness_payload = {
                "profile_id": artifact_set_module.PROFILE_ID,
                "run_id": manifest_payload["run_id"],
                "witness_domain": domain,
                "checkpoint_binding_digest": canonical.sha256_hex(checkpoint),
                "checkpoint_note_digest": canonical.sha256_hex(note),
                "external_cosignature_digest": canonical.sha256_hex(line),
                "witnessed_at": f"2026-08-01T00:0{minute}:00Z",
            }
            witness_jws = _fixture_jws(
                witness_payload,
                typ=identity_module.WITNESS_TYP,
                logical_key=logical,
                signer=signer,
            )
            witnesses.append(
                {
                    "witness_domain": domain,
                    "witness_binding_jws": witness_jws.decode("ascii"),
                    "external_cosignature_base64url": _b64url(line),
                }
            )
            external_keys[f"{logical}-c2sp"] = {
                "logical_key_id": f"{logical}-c2sp",
                "key_name": key_name,
                "key_id": key_id,
                "public_key": public,
                "valid_from": cls.VALID_FROM,
                "valid_until": cls.VALID_UNTIL,
            }
        bundle = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "run_id": manifest_payload["run_id"],
                "release_manifest_digest": canonical.sha256_hex(manifest),
                "release_verification_trust_capsule_digest": manifest_payload[
                    "release_verification_trust_capsule_digest"
                ],
                "checkpoint_binding_jws": checkpoint.decode("ascii"),
                "checkpoint_note_base64url": _b64url(note),
                "inclusion_proof_jcs_base64url": _b64url(proof_raw),
                "witnesses": witnesses,
            }
        )
        return manifest, bundle, project_keys, external_keys

    def _verify(self, manifest: bytes, bundle: bytes, project: dict, external: dict, **changes):
        arguments = {
            "manifest_jws": manifest,
            "project_key_versions_by_kid": project,
            "external_key_versions_by_logical_id": external,
            "run_start": self.RUN_START,
            "run_expires": self.RUN_EXPIRES,
            "durable_at": "2026-08-01T00:04:00Z",
        }
        arguments.update(changes)
        return identity_module.validate_transparency_bundle(bundle, **arguments)

    def test_real_es256_c2sp_p256_ed25519_proof_and_quorum_verify(self) -> None:
        manifest, bundle, project, external = self._closure()
        self._verify(manifest, bundle, project, external)

    @covers_abuse_cases("TRANSPARENCY_PAYLOAD_OR_PROOF_SUBSTITUTION")
    def test_attempt_three_unrelated_payload_bypass_is_closed_fail_closed(self) -> None:
        fixture = read("transparency-bundle.jcs.json")
        _mapped_rejection(
            self,
            "TRANSPARENCY_PAYLOAD_OR_PROOF_SUBSTITUTION",
            fixture=fixture,
            expected_rejection="cryptographic verification material",
            operation=lambda exact: identity_module.validate_transparency_bundle(
                exact,
                manifest_jws=_structural_manifest_jws(),
            ),
        )

    @covers_abuse_cases("PROJECT_OR_EXTERNAL_SIGNATURE_FORGERY")
    def test_high_s_and_independently_wrong_public_keys_reject(self) -> None:
        manifest, bundle, project, external = self._closure()
        first, second, encoded = manifest.decode("ascii").split(".")
        signature = canonical.decode_base64url_segment(encoded, "fixture signature")
        high_s = signature[:32] + (
            release_crypto.P256_N - int.from_bytes(signature[32:], "big")
        ).to_bytes(32, "big")
        forged_manifest = f"{first}.{second}.{_b64url(high_s)}".encode("ascii")
        _mapped_rejection(
            self,
            "PROJECT_OR_EXTERNAL_SIGNATURE_FORGERY",
            fixture=forged_manifest,
            expected_rejection="high-S",
            operation=lambda exact: release_crypto.verify_project_jws(
                exact,
                label="high-S fixture",
                expected_typ=identity_module.MANIFEST_TYP,
                expected_logical_key_id=identity_module.MANIFEST_KEY_ID,
                maximum_bytes=identity_module.MANIFEST_MAXIMUM_BYTES,
                key_versions_by_kid=project,
                signed_at="2026-08-01T00:00:00Z",
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            ),
        )

        wrong = copy.deepcopy(project)
        manifest_kid = canonical.parse_strict(
            canonical.decode_base64url_segment(first, "header"), "header"
        )["kid"]
        wrong[manifest_kid]["public_key_spki_der"] = _fixture_p256_spki("wrong key")
        with self.assertRaises(CanonicalError) as raised:
            self._verify(manifest, bundle, wrong, external)
        self.assertIn("verification failed", str(raised.exception))

    def test_c2sp_p256_high_s_check_is_independent(self) -> None:
        message = b"independent C2SP signed-note high-S fixture\n"
        signature = foundation._es256_sign(message, "fixture C2SP high-S")
        high_s = signature[:32] + (
            release_crypto.P256_N - int.from_bytes(signature[32:], "big")
        ).to_bytes(32, "big")
        with self.assertRaises(CanonicalError) as raised:
            release_crypto.p256_der_to_p1363(
                _fixture_der_signature(high_s),
                label="C2SP high-S fixture",
            )
        self.assertIn("high-S", str(raised.exception))

    @covers_abuse_cases("WITNESS_KEY_BODY_OR_TIME_SUBSTITUTION")
    def test_exact_leaf_note_cosignature_key_and_time_bindings_reject(self) -> None:
        manifest, bundle_raw, project, external = self._closure()
        bundle = canonical.load_canonical(bundle_raw, "bundle")
        proof = canonical.parse_strict(
            canonical.decode_base64url_segment(
                bundle["inclusion_proof_jcs_base64url"], "proof"
            ),
            "proof",
        )
        bad_key = copy.deepcopy(external)
        bad_key["witness-audit-c2sp"]["key_id"] = b"\0" * 4
        _mapped_rejection(
            self,
            "WITNESS_KEY_BODY_OR_TIME_SUBSTITUTION",
            fixture=b"\0" * 4,
            expected_rejection="derived key identifier",
            operation=lambda exact: self._verify(
                manifest,
                bundle_raw,
                project,
                {
                    **bad_key,
                    "witness-audit-c2sp": {
                        **bad_key["witness-audit-c2sp"],
                        "key_id": exact,
                    },
                },
            ),
        )

        proof["logIndex"] = 1
        bundle["inclusion_proof_jcs_base64url"] = _b64url(canonical.canonicalize(proof))
        with self.assertRaises(CanonicalError):
            self._verify(manifest, canonical.canonicalize(bundle), project, external)

        manifest, bundle_raw, project, external = self._closure()

        with self.assertRaises(CanonicalError) as raised:
            self._verify(
                manifest,
                bundle_raw,
                project,
                external,
                durable_at="2026-08-01T00:15:01Z",
            )
        self.assertIn("15-minute", str(raised.exception))

        interval = copy.deepcopy(project)
        next(iter(interval.values()))["valid_from"] = "2026-07-30T23:59:59Z"
        with self.assertRaises(CanonicalError) as raised:
            self._verify(manifest, bundle_raw, interval, external)
        self.assertIn("outside the run horizon", str(raised.exception))

    def test_exact_manifest_leaf_computed_root_check_is_independent(self) -> None:
        manifest, bundle_raw, _project, _external = self._closure()
        bundle = canonical.load_canonical(bundle_raw, "bundle")
        checkpoint_segment = bundle["checkpoint_binding_jws"].split(".")[1]
        checkpoint = canonical.parse_strict(
            canonical.decode_base64url_segment(
                checkpoint_segment, "checkpoint payload"
            ),
            "checkpoint payload",
        )
        proof_raw = canonical.decode_base64url_segment(
            bundle["inclusion_proof_jcs_base64url"], "proof"
        )
        different_leaf = manifest + b"x"
        with self.assertRaises(CanonicalError) as raised:
            identity_module._verify_inclusion_proof(  # type: ignore[attr-defined]
                proof_raw,
                manifest_jws=different_leaf,
                checkpoint=checkpoint,
            )
        self.assertIn("computed root", str(raised.exception))

    def test_bootstrap_pin_and_projection_history_signatures_verify(self) -> None:
        (
            bootstrap_payload,
            nested_projection_payload,
            bootstrap_spki,
            _projection_spki,
        ) = _canonical_trust_payloads(
            bootstrap_signer="fixture bootstrap",
            projection_signer="fixture projection",
        )
        bootstrap = _fixture_jws(
            bootstrap_payload,
            typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
            logical_key=trust_capsule.BOOTSTRAP_KEY_ID,
            signer="fixture bootstrap",
        )
        nested_projection_payload["bootstrap_digest"] = canonical.sha256_hex(
            bootstrap
        )
        projection_payload = {
            "profile_id": artifact_set_module.PROFILE_ID,
            "run_id": FIXTURE_RUN_ID,
            "sequence": 0,
            "issued_at": "2026-08-01T00:00:00Z",
            "expires_at": "2026-08-02T00:00:00Z",
            "previous_digest": "0" * 64,
            "payload": nested_projection_payload,
            "payload_digest": canonical.sha256_hex(
                canonical.canonicalize(nested_projection_payload)
            ),
        }
        projection = _fixture_jws(
            projection_payload,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        projection_digest = canonical.sha256_hex(projection)
        capsule_raw = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": trust_capsule.CAPSULE_PROFILE_ID,
                "run_id": FIXTURE_RUN_ID,
                "bootstrap_compact_jws": bootstrap.decode("ascii"),
                "bootstrap_signer_spki_sha256": canonical.sha256_hex(
                    bootstrap_spki
                ),
                "initial_trust_projection_compact_jws": projection.decode("ascii"),
                "required_trust_head_sequence": 0,
                "required_trust_head_digest": projection_digest,
                "required_trust_head_compact_jws": projection.decode("ascii"),
                "release_key_ids": list(trust_capsule.RELEASE_KEY_IDS),
                "created_at": "2026-08-01T00:00:00Z",
            }
        )
        capsule = trust_capsule.validate_capsule(
            capsule_raw,
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=canonical.sha256_hex(bootstrap_spki),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        keys = dict(
            [
                self._project_key(
                    trust_capsule.BOOTSTRAP_KEY_ID, "fixture bootstrap"
                ),
                self._project_key(
                    trust_capsule.PROJECTION_KEY_ID, "fixture projection"
                ),
            ]
        )
        trust_capsule.verify_projection_history_cryptographic(
            capsule,
            {projection_digest: projection},
            project_key_versions_by_kid=keys,
            run_start=self.RUN_START,
            run_expires=self.RUN_EXPIRES,
        )
        first, second, signature = projection.decode("ascii").split(".")
        forged_signature = bytearray(
            canonical.decode_base64url_segment(signature, "projection signature")
        )
        forged_signature[0] ^= 1
        forged = f"{first}.{second}.{_b64url(bytes(forged_signature))}".encode(
            "ascii"
        )
        forged_digest = canonical.sha256_hex(forged)
        forged_capsule = dict(capsule)
        forged_capsule["initial_trust_projection_compact_jws"] = forged.decode("ascii")
        forged_capsule["required_trust_head_compact_jws"] = forged.decode("ascii")
        forged_capsule["required_trust_head_digest"] = forged_digest
        with self.assertRaises(CanonicalError) as raised:
            trust_capsule.verify_projection_history_cryptographic(
                forged_capsule,
                {forged_digest: forged},
                project_key_versions_by_kid=keys,
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            )
        self.assertIn("verification failed", str(raised.exception))

    @covers_abuse_cases(
        "TRUST_PAYLOAD_CONTRACT_SUBSTITUTION",
        "TRUST_LEAF_CONTRACT_SUBSTITUTION",
        "TRUST_KEY_HISTORY_SUBSTITUTION",
        "TRUST_FINAL_TEARDOWN_SUBSTITUTION",
        "TRUST_SUCCESSOR_SIGNER_SUBSTITUTION",
    )
    def test_signed_arbitrary_trust_payloads_and_unpinned_initial_signer_reject(
        self,
    ) -> None:
        arbitrary_bootstrap = _fixture_jws(
            {"bootstrap": True},
            typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
            logical_key=trust_capsule.BOOTSTRAP_KEY_ID,
            signer="fixture bootstrap",
        )
        with self.assertRaisesRegex(CanonicalError, "exact fields mismatch"):
            trust_capsule._validate_bootstrap_payload(  # type: ignore[attr-defined]
                canonical.validate_compact_jws(
                    arbitrary_bootstrap,
                    label="arbitrary bootstrap",
                    expected_typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
                    expected_logical_key_id=trust_capsule.BOOTSTRAP_KEY_ID,
                    maximum_bytes=trust_capsule.PROJECTION_MAXIMUM_BYTES,
                )[1],
                run_id=FIXTURE_RUN_ID,
                expected_spki_sha256=canonical.sha256_hex(
                    _fixture_p256_spki("fixture bootstrap")
                ),
                bootstrap_kid=canonical.validate_compact_jws(
                    arbitrary_bootstrap,
                    label="arbitrary bootstrap",
                    expected_typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
                    expected_logical_key_id=trust_capsule.BOOTSTRAP_KEY_ID,
                    maximum_bytes=trust_capsule.PROJECTION_MAXIMUM_BYTES,
                )[0]["kid"],
            )

        arbitrary_nested = copy.deepcopy(
            canonical.parse_strict(
                canonical.decode_base64url_segment(
                    canonical.load_canonical(
                        read("trust-capsule.jcs.json"), "trust capsule fixture"
                    )["initial_trust_projection_compact_jws"].split(".")[1],
                    "trust projection fixture payload",
                ),
                "trust projection fixture payload",
            )["payload"]
        )
        arbitrary_nested["attacker_projection_member"] = True
        arbitrary_projection = _fixture_jws(
            {
                "profile_id": artifact_set_module.PROFILE_ID,
                "run_id": FIXTURE_RUN_ID,
                "sequence": 0,
                "issued_at": "2026-08-01T00:00:00Z",
                "expires_at": "2026-08-02T00:00:00Z",
                "previous_digest": "0" * 64,
                "payload": arbitrary_nested,
                "payload_digest": canonical.sha256_hex(
                    canonical.canonicalize(arbitrary_nested)
                ),
            },
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        _mapped_rejection(
            self,
            "TRUST_PAYLOAD_CONTRACT_SUBSTITUTION",
            fixture=arbitrary_projection,
            expected_rejection="exact fields mismatch",
            operation=lambda exact: trust_capsule._projection_payload(  # type: ignore[attr-defined]
                exact, canonical.sha256_hex(exact)
            ),
        )

        (
            bootstrap_payload,
            nested,
            bootstrap_spki,
            _projection_spki,
        ) = _canonical_trust_payloads(
            bootstrap_signer="fixture bootstrap",
            projection_signer="fixture projection",
        )
        bootstrap = _fixture_jws(
            bootstrap_payload,
            typ=trust_capsule.BOOTSTRAP_MEDIA_TYPE,
            logical_key=trust_capsule.BOOTSTRAP_KEY_ID,
            signer="fixture bootstrap",
        )
        nested["bootstrap_digest"] = canonical.sha256_hex(bootstrap)
        envelope = {
            "profile_id": artifact_set_module.PROFILE_ID,
            "run_id": FIXTURE_RUN_ID,
            "sequence": 0,
            "issued_at": "2026-08-01T00:00:00Z",
            "expires_at": "2026-08-02T00:00:00Z",
            "previous_digest": "0" * 64,
            "payload": nested,
            "payload_digest": canonical.sha256_hex(canonical.canonicalize(nested)),
        }
        attacker_projection = _fixture_jws(
            envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection attacker",
        )
        digest = canonical.sha256_hex(attacker_projection)
        capsule = trust_capsule.validate_capsule(
            canonical.canonicalize(
                {
                    "schema_version": 1,
                    "profile_id": trust_capsule.CAPSULE_PROFILE_ID,
                    "run_id": FIXTURE_RUN_ID,
                    "bootstrap_compact_jws": bootstrap.decode("ascii"),
                    "bootstrap_signer_spki_sha256": canonical.sha256_hex(
                        bootstrap_spki
                    ),
                    "initial_trust_projection_compact_jws": attacker_projection.decode(
                        "ascii"
                    ),
                    "required_trust_head_sequence": 0,
                    "required_trust_head_digest": digest,
                    "required_trust_head_compact_jws": attacker_projection.decode(
                        "ascii"
                    ),
                    "release_key_ids": list(trust_capsule.RELEASE_KEY_IDS),
                    "created_at": "2026-08-01T00:00:00Z",
                }
            ),
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=canonical.sha256_hex(bootstrap_spki),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        keys = dict(
            [
                self._project_key(
                    trust_capsule.BOOTSTRAP_KEY_ID, "fixture bootstrap"
                ),
                self._project_key(
                    trust_capsule.PROJECTION_KEY_ID, "fixture projection"
                ),
                self._project_key(
                    trust_capsule.PROJECTION_KEY_ID,
                    "fixture projection attacker",
                ),
            ]
        )
        divergent_nested = copy.deepcopy(nested)
        divergent_row = next(
            row
            for row in divergent_nested["key_history"]
            if row["logical_key_id"] == "pid-mdoc-document-signer"
        )
        attacker_spki = _fixture_p256_spki("attacker non-projection history")
        attacker_digest = canonical.sha256_hex(attacker_spki)
        divergent_row["key_version_id"] = (
            "pid-mdoc-document-signer." + _b64url(bytes.fromhex(attacker_digest))
        )
        divergent_row["spki_sha256"] = attacker_digest
        divergent_row["public_jwk"] = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(attacker_spki[-64:-32]),
            "y": _b64url(attacker_spki[-32:]),
        }
        divergent_envelope = copy.deepcopy(envelope)
        divergent_envelope["payload"] = divergent_nested
        divergent_envelope["payload_digest"] = canonical.sha256_hex(
            canonical.canonicalize(divergent_nested)
        )
        divergent_projection = _fixture_jws(
            divergent_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        divergent_digest = canonical.sha256_hex(divergent_projection)
        divergent_capsule = trust_capsule.validate_capsule(
            canonical.canonicalize(
                {
                    "schema_version": 1,
                    "profile_id": trust_capsule.CAPSULE_PROFILE_ID,
                    "run_id": FIXTURE_RUN_ID,
                    "bootstrap_compact_jws": bootstrap.decode("ascii"),
                    "bootstrap_signer_spki_sha256": canonical.sha256_hex(
                        bootstrap_spki
                    ),
                    "initial_trust_projection_compact_jws": divergent_projection.decode(
                        "ascii"
                    ),
                    "required_trust_head_sequence": 0,
                    "required_trust_head_digest": divergent_digest,
                    "required_trust_head_compact_jws": divergent_projection.decode(
                        "ascii"
                    ),
                    "release_key_ids": list(trust_capsule.RELEASE_KEY_IDS),
                    "created_at": "2026-08-01T00:00:00Z",
                }
            ),
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=canonical.sha256_hex(bootstrap_spki),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        _mapped_rejection(
            self,
            "TRUST_KEY_HISTORY_SUBSTITUTION",
            fixture=divergent_projection,
            expected_rejection="from bootstrap",
            operation=lambda exact: trust_capsule.verify_projection_history_cryptographic(
                divergent_capsule,
                {canonical.sha256_hex(exact): exact},
                project_key_versions_by_kid=keys,
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            ),
        )
        divergent_leaf_nested = copy.deepcopy(nested)
        divergent_leaf = next(
            leaf
            for domain in divergent_leaf_nested["trust_domains"]
            for leaf in domain["leaf_records"]
            if leaf["logical_key_id"] == "pid-mdoc-document-signer"
        )
        leaf_spki = _fixture_p256_spki("attacker canonical leaf")
        leaf_digest = canonical.sha256_hex(leaf_spki)
        divergent_leaf["key_version_id"] = (
            "pid-mdoc-document-signer." + _b64url(bytes.fromhex(leaf_digest))
        )
        divergent_leaf["leaf_spki_sha256"] = leaf_digest
        divergent_leaf_envelope = copy.deepcopy(envelope)
        divergent_leaf_envelope["payload"] = divergent_leaf_nested
        divergent_leaf_envelope["payload_digest"] = canonical.sha256_hex(
            canonical.canonicalize(divergent_leaf_nested)
        )
        divergent_leaf_projection = _fixture_jws(
            divergent_leaf_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        divergent_leaf_digest = canonical.sha256_hex(divergent_leaf_projection)
        divergent_leaf_capsule = trust_capsule.validate_capsule(
            canonical.canonicalize(
                {
                    "schema_version": 1,
                    "profile_id": trust_capsule.CAPSULE_PROFILE_ID,
                    "run_id": FIXTURE_RUN_ID,
                    "bootstrap_compact_jws": bootstrap.decode("ascii"),
                    "bootstrap_signer_spki_sha256": canonical.sha256_hex(
                        bootstrap_spki
                    ),
                    "initial_trust_projection_compact_jws": divergent_leaf_projection.decode(
                        "ascii"
                    ),
                    "required_trust_head_sequence": 0,
                    "required_trust_head_digest": divergent_leaf_digest,
                    "required_trust_head_compact_jws": divergent_leaf_projection.decode(
                        "ascii"
                    ),
                    "release_key_ids": list(trust_capsule.RELEASE_KEY_IDS),
                    "created_at": "2026-08-01T00:00:00Z",
                }
            ),
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=canonical.sha256_hex(bootstrap_spki),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        with self.assertRaisesRegex(CanonicalError, "canonical leaf"):
            trust_capsule.verify_projection_history_cryptographic(
                divergent_leaf_capsule,
                {divergent_leaf_digest: divergent_leaf_projection},
                project_key_versions_by_kid=keys,
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            )
        with self.assertRaisesRegex(CanonicalError, "derived from bootstrap"):
            trust_capsule.verify_projection_history_cryptographic(
                capsule,
                {digest: attacker_projection},
                project_key_versions_by_kid=keys,
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            )

        malformed_leaf_payload = copy.deepcopy(nested)
        malformed_leaf = next(
            domain["leaf_records"][0]
            for domain in malformed_leaf_payload["trust_domains"]
            if domain["leaf_records"]
        )
        malformed_leaf["purpose"] = "ATTACKER_PURPOSE"
        malformed_leaf["leaf_spki_sha256"] = "f" * 64
        malformed_leaf_envelope = copy.deepcopy(envelope)
        malformed_leaf_envelope["payload"] = malformed_leaf_payload
        malformed_leaf_envelope["payload_digest"] = canonical.sha256_hex(
            canonical.canonicalize(malformed_leaf_payload)
        )
        malformed_leaf_projection = _fixture_jws(
            malformed_leaf_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        _mapped_rejection(
            self,
            "TRUST_LEAF_CONTRACT_SUBSTITUTION",
            fixture=malformed_leaf_projection,
            expected_rejection="purpose",
            operation=lambda exact: trust_capsule._projection_payload(  # type: ignore[attr-defined]
                exact, canonical.sha256_hex(exact)
            ),
        )

        malformed_final_payload = copy.deepcopy(nested)
        malformed_final_payload["final_teardown_publication"] = {
            "teardown_at": "not-a-time",
            "final_pid_status_snapshot_digest": "x",
            "final_status_list_digests": "not-an-array",
            "final_trusted_time_anchor_digest": False,
        }
        malformed_final_envelope = copy.deepcopy(envelope)
        malformed_final_envelope.update(
            sequence=1,
            issued_at="2026-08-01T00:15:00Z",
            expires_at="2026-08-02T00:15:00Z",
            previous_digest="a" * 64,
            payload=malformed_final_payload,
            payload_digest=canonical.sha256_hex(
                canonical.canonicalize(malformed_final_payload)
            ),
        )
        malformed_final_projection = _fixture_jws(
            malformed_final_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        with self.assertRaisesRegex(CanonicalError, "RFC 3339"):
            trust_capsule._projection_payload(  # type: ignore[attr-defined]
                malformed_final_projection,
                canonical.sha256_hex(malformed_final_projection),
            )

        valid_final_payload = copy.deepcopy(nested)
        valid_final_payload["final_teardown_publication"] = {
            "teardown_at": "2026-08-01T00:00:00Z",
            "final_pid_status_snapshot_digest": "a" * 64,
            "final_status_list_digests": [
                {
                    "status_type": status_type,
                    "list_uri": f"https://status.bg-open-wallet.test/{status_type}",
                    "compact_jwt_sha256": chr(ord("b") + index) * 64,
                }
                for index, status_type in enumerate(trust_capsule.FINAL_STATUS_TYPES)
            ],
            "final_trusted_time_anchor_digest": "f" * 64,
        }
        valid_final_envelope = copy.deepcopy(envelope)
        valid_final_envelope.update(
            sequence=1,
            issued_at="2026-08-01T00:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
            previous_digest="a" * 64,
            payload=valid_final_payload,
            payload_digest=canonical.sha256_hex(
                canonical.canonicalize(valid_final_payload)
            ),
        )

        def final_projection(payload: dict) -> bytes:
            candidate = copy.deepcopy(valid_final_envelope)
            candidate["payload"] = payload
            candidate["payload_digest"] = canonical.sha256_hex(
                canonical.canonicalize(payload)
            )
            return _fixture_jws(
                candidate,
                typ=trust_capsule.PROJECTION_MEDIA_TYPE,
                logical_key=trust_capsule.PROJECTION_KEY_ID,
                signer="fixture projection",
            )

        admitted_final = final_projection(valid_final_payload)
        trust_capsule._projection_payload(  # type: ignore[attr-defined]
            admitted_final, canonical.sha256_hex(admitted_final)
        )
        wrong_status_set = copy.deepcopy(valid_final_payload)
        wrong_status_set["final_teardown_publication"]["final_status_list_digests"][
            0
        ]["status_type"] = "ATTACKER_STATUS"
        wrong_status_projection = final_projection(wrong_status_set)
        with self.assertRaisesRegex(CanonicalError, "status-type coverage"):
            trust_capsule._projection_payload(  # type: ignore[attr-defined]
                wrong_status_projection,
                canonical.sha256_hex(wrong_status_projection),
            )

        def chain_projection(
            *,
            sequence: int,
            issued_at: str,
            expires_at: str,
            previous_digest: str,
            payload: dict,
        ) -> bytes:
            chain_envelope = copy.deepcopy(envelope)
            chain_envelope.update(
                sequence=sequence,
                issued_at=issued_at,
                expires_at=expires_at,
                previous_digest=previous_digest,
                payload=payload,
                payload_digest=canonical.sha256_hex(canonical.canonicalize(payload)),
            )
            return _fixture_jws(
                chain_envelope,
                typ=trust_capsule.PROJECTION_MEDIA_TYPE,
                logical_key=trust_capsule.PROJECTION_KEY_ID,
                signer="fixture projection",
            )

        initial_payload = copy.deepcopy(nested)
        initial_payload["final_teardown_publication"] = "NONE"
        initial = chain_projection(
            sequence=0,
            issued_at="2026-08-01T00:00:00Z",
            expires_at="2026-08-02T00:00:00Z",
            previous_digest="0" * 64,
            payload=initial_payload,
        )
        initial_digest = canonical.sha256_hex(initial)
        terminal_payload = copy.deepcopy(valid_final_payload)
        terminal_payload["final_teardown_publication"]["teardown_at"] = (
            "2026-08-01T00:15:00Z"
        )
        terminal = chain_projection(
            sequence=1,
            issued_at="2026-08-01T00:15:00Z",
            expires_at="2026-09-01T00:15:00Z",
            previous_digest=initial_digest,
            payload=terminal_payload,
        )
        terminal_digest = canonical.sha256_hex(terminal)
        successor_payload = copy.deepcopy(nested)
        successor_payload["final_teardown_publication"] = "NONE"
        successor = chain_projection(
            sequence=2,
            issued_at="2026-08-01T00:30:00Z",
            expires_at="2026-08-02T00:30:00Z",
            previous_digest=terminal_digest,
            payload=successor_payload,
        )
        successor_digest = canonical.sha256_hex(successor)
        terminal_capsule = {
            "required_trust_head_digest": successor_digest,
            "required_trust_head_sequence": 2,
            "initial_trust_projection_compact_jws": initial.decode("ascii"),
            "required_trust_head_compact_jws": successor.decode("ascii"),
            "run_id": FIXTURE_RUN_ID,
        }
        _mapped_rejection(
            self,
            "TRUST_FINAL_TEARDOWN_SUBSTITUTION",
            fixture=successor,
            expected_rejection="final teardown projection",
            operation=lambda exact: trust_capsule.verify_projection_history(
                {
                    **terminal_capsule,
                    "required_trust_head_digest": canonical.sha256_hex(exact),
                    "required_trust_head_compact_jws": exact.decode("ascii"),
                },
                {
                    initial_digest: initial,
                    terminal_digest: terminal,
                    canonical.sha256_hex(exact): exact,
                },
            ),
        )

        missing_history = copy.deepcopy(nested)
        missing_history["key_history"] = [
            row
            for row in missing_history["key_history"]
            if row["logical_key_id"] != "audit-dsse-signer"
        ]
        missing_history_envelope = copy.deepcopy(envelope)
        missing_history_envelope["payload"] = missing_history
        missing_history_envelope["payload_digest"] = canonical.sha256_hex(
            canonical.canonicalize(missing_history)
        )
        missing_history_projection = _fixture_jws(
            missing_history_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        with self.assertRaisesRegex(CanonicalError, "static key coverage"):
            trust_capsule._projection_payload(  # type: ignore[attr-defined]
                missing_history_projection,
                canonical.sha256_hex(missing_history_projection),
            )

        initial_projection = _fixture_jws(
            envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection",
        )
        initial_digest = canonical.sha256_hex(initial_projection)
        successor_envelope = copy.deepcopy(envelope)
        successor_envelope.update(
            sequence=1,
            issued_at="2026-08-01T00:15:00Z",
            expires_at="2026-08-02T00:15:00Z",
            previous_digest=initial_digest,
        )
        attacker_successor = _fixture_jws(
            successor_envelope,
            typ=trust_capsule.PROJECTION_MEDIA_TYPE,
            logical_key=trust_capsule.PROJECTION_KEY_ID,
            signer="fixture projection attacker",
        )
        attacker_successor_digest = canonical.sha256_hex(attacker_successor)
        successor_capsule = trust_capsule.validate_capsule(
            canonical.canonicalize(
                {
                    "schema_version": 1,
                    "profile_id": trust_capsule.CAPSULE_PROFILE_ID,
                    "run_id": FIXTURE_RUN_ID,
                    "bootstrap_compact_jws": bootstrap.decode("ascii"),
                    "bootstrap_signer_spki_sha256": canonical.sha256_hex(
                        bootstrap_spki
                    ),
                    "initial_trust_projection_compact_jws": initial_projection.decode(
                        "ascii"
                    ),
                    "required_trust_head_sequence": 1,
                    "required_trust_head_digest": attacker_successor_digest,
                    "required_trust_head_compact_jws": attacker_successor.decode(
                        "ascii"
                    ),
                    "release_key_ids": list(trust_capsule.RELEASE_KEY_IDS),
                    "created_at": "2026-08-01T00:00:00Z",
                }
            ),
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=canonical.sha256_hex(bootstrap_spki),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        _mapped_rejection(
            self,
            "TRUST_SUCCESSOR_SIGNER_SUBSTITUTION",
            fixture=attacker_successor,
            expected_rejection="matching key-history row",
            operation=lambda exact: trust_capsule.verify_projection_history_cryptographic(
                successor_capsule,
                {
                    initial_digest: initial_projection,
                    canonical.sha256_hex(exact): exact,
                },
                project_key_versions_by_kid=keys,
                run_start=self.RUN_START,
                run_expires=self.RUN_EXPIRES,
            ),
        )


class TrustCapsuleAndCutRecordTests(unittest.TestCase):
    @staticmethod
    def _history() -> dict[str, bytes]:
        return {
            digest: text.encode("ascii")
            for digest, text in canonical.load_canonical(
                read("trust-projection-history.json"), "history"
            )["objects"].items()
        }

    @staticmethod
    def _rewrite_projection(raw: bytes, **changes) -> bytes:
        header, payload, signature = raw.decode("ascii").split(".")
        decoded = canonical.parse_strict(
            base64.urlsafe_b64decode(payload + ("=" * (-len(payload) % 4))),
            "projection",
        )
        decoded.update(changes)
        if "payload" in changes:
            decoded["payload_digest"] = canonical.sha256_hex(
                canonical.canonicalize(decoded["payload"])
            )
        return f"{header}.{_b64url(canonical.canonicalize(decoded))}.{signature}".encode(
            "ascii"
        )

    def test_capsule_positive_and_history_reaches_sequence_zero(self) -> None:
        capsule = trust_capsule.validate_capsule(
            read("trust-capsule.jcs.json"),
            run_id=FIXTURE_RUN_ID,
            expected_bootstrap_spki_sha256=_capsule_pin(),
            manifest_issued_at="2026-08-01T00:00:00Z",
        )
        objects = self._history()
        chain = trust_capsule.verify_projection_history(capsule, objects)
        self.assertEqual(len(chain), 3)
        self.assertEqual(
            chain[0],
            canonical.sha256_hex(capsule["initial_trust_projection_compact_jws"].encode("ascii")),
        )

    def test_capsule_rejects_more_than_one_mibibyte_of_stored_octets(self) -> None:
        raw = read("trust-capsule.jcs.json")
        value = canonical.load_canonical(raw, "capsule size fixture")
        oversized = raw + b" " * (trust_capsule.CAPSULE_MAXIMUM_BYTES - len(raw) + 1)
        self.assertEqual(len(oversized), 1048577)
        # Hold the already-valid semantic object constant so only the stored
        # byte bound can decide this regression.
        original_load_canonical = canonical.load_canonical

        def load_size_fixture(candidate: bytes, label: str = "object") -> Any:
            if candidate == oversized:
                return value
            return original_load_canonical(candidate, label)

        with mock.patch.object(
            canonical, "load_canonical", side_effect=load_size_fixture
        ):
            with self.assertRaisesRegex(CanonicalError, "exceeds 1048576 stored octets"):
                trust_capsule.validate_capsule(
                    oversized,
                    run_id=FIXTURE_RUN_ID,
                    expected_bootstrap_spki_sha256=_capsule_pin(),
                    manifest_issued_at="2026-08-01T00:00:00Z",
                )

    def test_projection_rejects_more_than_262144_stored_octets(self) -> None:
        objects = self._history()
        initial_digest, initial_raw = next(
            (digest, raw)
            for digest, raw in objects.items()
            if trust_capsule._projection_payload(raw, digest)["sequence"] == 0  # type: ignore[attr-defined]
        )
        initial = trust_capsule._projection_payload(  # type: ignore[attr-defined]
            initial_raw, initial_digest
        )
        oversized = initial_raw + b"A" * (
            trust_capsule.PROJECTION_MAXIMUM_BYTES - len(initial_raw) + 1
        )
        self.assertEqual(len(oversized), 262145)
        oversized_digest = canonical.sha256_hex(oversized)
        capsule = {
            "required_trust_head_digest": oversized_digest,
            "required_trust_head_sequence": 0,
            "initial_trust_projection_compact_jws": oversized.decode("ascii"),
            "required_trust_head_compact_jws": oversized.decode("ascii"),
            "run_id": FIXTURE_RUN_ID,
        }
        # Keep the valid sequence-zero semantics constant; the candidate object
        # differs only in its exact stored length and resulting content address.
        with mock.patch.object(trust_capsule, "_projection_payload", return_value=initial):
            with self.assertRaisesRegex(CanonicalError, "exceeds 262144 octets"):
                trust_capsule.verify_projection_history(
                    capsule, {oversized_digest: oversized}
                )

    def test_time_invalid_history_rejects(self) -> None:
        capsule = canonical.load_canonical(read("trust-capsule.jcs.json"), "capsule")
        objects = self._history()
        ordered = sorted(
            objects,
            key=lambda digest: trust_capsule._projection_payload(  # type: ignore[attr-defined]
                objects[digest], digest
            )["sequence"],
        )
        rebuilt: dict[str, bytes] = {}
        previous = "0" * 64
        replacement: list[tuple[str, bytes]] = []
        for digest in ordered:
            raw = self._rewrite_projection(
                objects[digest],
                issued_at="not-a-time",
                expires_at="also-not-a-time",
                previous_digest=previous,
            )
            replacement_digest = canonical.sha256_hex(raw)
            rebuilt[replacement_digest] = raw
            replacement.append((replacement_digest, raw))
            previous = replacement_digest
        invalid_time_capsule = dict(capsule)
        invalid_time_capsule["initial_trust_projection_compact_jws"] = replacement[0][
            1
        ].decode("ascii")
        invalid_time_capsule["required_trust_head_digest"] = replacement[-1][0]
        invalid_time_capsule["required_trust_head_compact_jws"] = replacement[-1][
            1
        ].decode("ascii")
        with self.assertRaises(CanonicalError) as raised:
            trust_capsule.verify_projection_history(invalid_time_capsule, rebuilt)
        self.assertIn("issued_at", str(raised.exception))

    def test_structurally_key_invalid_history_rejects(self) -> None:
        capsule = canonical.load_canonical(read("trust-capsule.jcs.json"), "capsule")
        objects = self._history()
        head = capsule["required_trust_head_digest"]
        header, payload, _signature = objects[head].decode("ascii").split(".")
        forged = f"{header}.{payload}.!forged!".encode("ascii")
        forged_digest = canonical.sha256_hex(forged)
        malformed = dict(objects)
        del malformed[head]
        malformed[forged_digest] = forged
        malformed_capsule = dict(capsule)
        malformed_capsule["required_trust_head_digest"] = forged_digest
        malformed_capsule["required_trust_head_compact_jws"] = forged.decode("ascii")
        with self.assertRaises(CanonicalError) as raised:
            trust_capsule.verify_projection_history(malformed_capsule, malformed)
        self.assertIn("signature", str(raised.exception))

    def test_a_capsule_pin_is_never_its_own_trust_anchor(self) -> None:
        """The caller's external pin is required and the capsule's own value is not it."""

        with self.assertRaises(CanonicalError):
            trust_capsule.validate_capsule(
                read("trust-capsule.jcs.json"),
                run_id=FIXTURE_RUN_ID,
                expected_bootstrap_spki_sha256="f" * 64,
                manifest_issued_at="2026-08-01T00:00:00Z",
            )

    def test_a_missing_history_link_rejects_the_whole_chain(self) -> None:
        capsule = canonical.load_canonical(read("trust-capsule.jcs.json"), "capsule")
        objects = self._history()
        middle = [
            digest
            for digest in objects
            if digest != capsule["required_trust_head_digest"]
            and digest
            != canonical.sha256_hex(capsule["initial_trust_projection_compact_jws"].encode("ascii"))
        ]
        self.assertEqual(len(middle), 1)
        del objects[middle[0]]
        with self.assertRaises(CanonicalError):
            trust_capsule.verify_projection_history(capsule, objects)

    @covers_abuse_cases("TRUST_HISTORY_GAP_OR_FORK")
    def test_gapped_and_forked_projection_histories_reject(self) -> None:
        capsule = canonical.load_canonical(read("trust-capsule.jcs.json"), "capsule")
        objects = self._history()
        ordered = sorted(
            objects,
            key=lambda digest: trust_capsule._projection_payload(  # type: ignore[attr-defined]
                objects[digest], digest
            )["sequence"],
        )
        middle_raw = self._rewrite_projection(objects[ordered[1]], sequence=99)
        middle_digest = canonical.sha256_hex(middle_raw)
        head_raw = self._rewrite_projection(
            objects[ordered[2]], previous_digest=middle_digest
        )
        head_digest = canonical.sha256_hex(head_raw)
        gapped_objects = {
            ordered[0]: objects[ordered[0]],
            middle_digest: middle_raw,
            head_digest: head_raw,
        }
        gapped_capsule = dict(capsule)
        gapped_capsule["required_trust_head_digest"] = head_digest
        gapped_capsule["required_trust_head_compact_jws"] = head_raw.decode("ascii")
        gapped_fixture = canonical.canonicalize(
            {"capsule": gapped_capsule, "objects": sorted(gapped_objects)}
        )
        _mapped_rejection(
            self,
            "TRUST_HISTORY_GAP_OR_FORK",
            fixture=gapped_fixture,
            expected_rejection="sequence",
            operation=lambda _exact: trust_capsule.verify_projection_history(
                gapped_capsule, gapped_objects
            ),
        )

        fork_raw = self._rewrite_projection(
            objects[ordered[2]], expires_at="2026-08-02T00:29:00Z"
        )
        fork_digest = canonical.sha256_hex(fork_raw)
        forked = dict(objects)
        forked[fork_digest] = fork_raw
        with self.assertRaises(CanonicalError) as raised:
            trust_capsule.verify_projection_history(capsule, forked)
        self.assertIn("forked", str(raised.exception))

    def test_no_valid_cut_record_is_committed_anywhere_in_the_tree(self) -> None:
        """The elimination, as a checkable property rather than an intention."""

        cut_record.assert_absent_from_tree()

    @covers_abuse_cases("CUT_RECORD_FILENAME_EXEMPTION")
    def test_cut_record_bytes_have_no_filename_exemption(self) -> None:
        # This fixture must remain valid without making its identity a function
        # of the candidate commit that contains it.  Checkpoint A is a fixed,
        # already-existing synthetic source commit, so every deciding input byte
        # remains bound while the fixture stays independent of candidate C.
        source_commit = "a83481e4f157c4489222d9870003b7f330819bec"
        raw = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
                "run_id": FIXTURE_RUN_ID,
                "source_commit": source_commit,
                "release_run_context_lock_sha256": "a" * 64,
                "implementation_lock_index_digest": "b" * 64,
                "vulnerability_feed_bundle_digest": "sha256:" + "c" * 64,
                "candidate_cut_at": "2026-07-31T13:30:00Z",
                "candidate_cut_time_proof_jws_sha256": "d" * 64,
            }
        )
        cut_record.validate_cut_record_structure(raw)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "infra/platform/release/cut-record.bin"
            target.parent.mkdir(parents=True)
            target.write_bytes(raw)
            _mapped_rejection(
                self,
                "CUT_RECORD_FILENAME_EXEMPTION",
                fixture=raw,
                expected_rejection="cut record is committed",
                operation=lambda exact: (
                    self.assertEqual(target.read_bytes(), exact),
                    cut_record.assert_absent_from_tree(Path(directory)),
                )[-1],
            )

    @covers_abuse_cases("SOURCE_COMMIT_FABRICATION")
    def test_a_cut_record_still_validates_when_one_is_supplied(self) -> None:
        """Constructed in memory: committing it would violate the rule above."""

        value = {
            "schema_version": 1,
            "profile_id": artifact_set_module.PROFILE_ID,
            "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
            "run_id": FIXTURE_RUN_ID,
            "source_commit": subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=REPOSITORY_ROOT,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip(),
            "release_run_context_lock_sha256": "a" * 64,
            "implementation_lock_index_digest": "b" * 64,
            "vulnerability_feed_bundle_digest": "sha256:" + "c" * 64,
            "candidate_cut_at": "2026-07-31T13:30:00Z",
            "candidate_cut_time_proof_jws_sha256": "d" * 64,
        }
        raw = canonical.canonicalize(value)
        cut_record.validate_cut_record(
            raw,
            run_id=FIXTURE_RUN_ID,
            feed_fetched_at=[
                "2026-07-31T12:00:00Z",
                "2026-07-31T12:04:00Z",
                "2026-07-31T12:08:00Z",
            ],
            run_start="2026-07-31T00:00:00Z",
            expires_at="2026-08-30T00:00:00Z",
        )
        with self.assertRaises(CanonicalError):
            cut_record.validate_cut_record(
                raw,
                run_id=FIXTURE_RUN_ID,
                feed_fetched_at=["2026-07-29T12:00:00Z"] * 3,
                run_start="2026-07-31T00:00:00Z",
                expires_at="2026-08-30T00:00:00Z",
            )
        with self.assertRaises(CanonicalError):
            cut_record.validate_cut_record(
                raw,
                run_id=FIXTURE_RUN_ID,
                feed_fetched_at=["2026-07-31T12:00:00Z"] * 3,
                run_start="2026-08-01T00:00:00Z",
                expires_at="2026-08-30T00:00:00Z",
            )
        unresolved = dict(value)
        unresolved["source_commit"] = "f" * 40
        _mapped_rejection(
            self,
            "SOURCE_COMMIT_FABRICATION",
            fixture=canonical.canonicalize(unresolved),
            expected_rejection="does not resolve",
            operation=cut_record.validate_cut_record_structure,
        )

    def test_cut_record_semantic_context_is_mandatory_and_three_feed_rows_are_required(
        self,
    ) -> None:
        source_commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPOSITORY_ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        raw = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
                "run_id": FIXTURE_RUN_ID,
                "source_commit": source_commit,
                "release_run_context_lock_sha256": "a" * 64,
                "implementation_lock_index_digest": "b" * 64,
                "vulnerability_feed_bundle_digest": "sha256:" + "c" * 64,
                "candidate_cut_at": "2026-07-31T13:30:00Z",
                "candidate_cut_time_proof_jws_sha256": "d" * 64,
            }
        )
        with self.assertRaisesRegex(
            TypeError, "missing 4 required keyword-only arguments"
        ):
            cut_record.validate_cut_record(raw)  # type: ignore[call-arg]
        with self.assertRaisesRegex(CanonicalError, "exactly three feed"):
            cut_record.validate_cut_record(
                raw,
                run_id=FIXTURE_RUN_ID,
                feed_fetched_at=[],
                run_start="2026-07-31T00:00:00Z",
                expires_at="2026-08-30T00:00:00Z",
            )


class FullArtifactSetInventoryTests(unittest.TestCase):
    """AC11: the FULL-selected inventory is derived, bound and refusable.

    ``_independent_inventory`` re-derives the whole inventory from its inputs
    -- the component registry's active set, the declared unit allocation and
    the inherited non-OCI rows -- without reading the template table, so a
    table that stopped being that derivation fails here.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = lock_index._component_registry()  # type: ignore[attr-defined]
        cls.active = frozenset(
            row.component_id
            for row in cls.registry.FULL_SELECTION.components
            if row.active
        )
        cls.profile = artifact_set_module.FULL_ARTIFACT_SET

    @staticmethod
    def _independent_inventory(active: frozenset[str]) -> dict[str, str]:
        """Re-derive artifact id -> family from the inputs, not the table."""

        inventory: dict[str, str] = {}
        for unit, components in artifact_set_module.FULL_EXECUTION_UNIT_COMPONENTS.items():
            if not set(components) & set(active):
                continue
            inventory[f"oci-{unit}"] = unit
        for family in artifact_set_module.FULL_NON_UNIT_COMPONENTS:
            identifier = {
                "android-verifier": "android-verifier-apk",
                "android-wallet": "android-wallet-apk",
                "extension-abca-keycloak": "extension-abca-keycloak-jar",
                "extension-keycloak-ops-keys-provider": "extension-keycloak-ops-keys-provider-jar",
                "extension-spire-keymanager": "extension-spire-keymanager-plugin",
                "ios-wallet": artifact_set_module.FULL_IOS_ARTIFACT_ID,
                "operator-portal": "oci-operator-portal",
            }[family]
            inventory[identifier] = family
        return inventory

    def test_the_full_inventory_equals_its_independent_derivation(self) -> None:
        derived = self._independent_inventory(self.active)
        actual = {
            row["artifact_id"]: row["artifact_family_id"] for row in self.profile.templates
        }
        self.assertEqual(actual, derived)
        # Row and family counts are consequences, not the inherited ceiling
        # and not an invented FULL constant.
        self.assertEqual(self.profile.row_cardinality, len(derived))
        self.assertEqual(self.profile.family_cardinality, len(set(derived.values())))
        self.assertNotEqual(
            self.profile.row_cardinality, artifact_set_module.ARTIFACT_ROW_CARDINALITY
        )

    def test_every_execution_unit_name_is_named_by_the_canonical_stack(self) -> None:
        stack = (
            REPOSITORY_ROOT / "docs/architecture/implementation-technology-stack.md"
        ).read_text(encoding="utf-8")
        for unit in artifact_set_module.FULL_EXECUTION_UNIT_COMPONENTS:
            with self.subTest(unit=unit):
                self.assertIn(unit.removesuffix("-service"), stack)

    def test_the_allocation_is_total_over_the_active_component_set(self) -> None:
        artifact_set_module.check_full_template_table(self.active)
        allocated: set[str] = set()
        for components in artifact_set_module.FULL_EXECUTION_UNIT_COMPONENTS.values():
            allocated.update(components)
        for components in artifact_set_module.FULL_NON_UNIT_COMPONENTS.values():
            allocated.update(components)
        allocated.update(artifact_set_module.FULL_NON_ARTEFACT_COMPONENTS)
        self.assertEqual(allocated, set(self.active))

    def test_a_missing_unit_an_extra_row_and_a_second_image_are_refused(self) -> None:
        original = artifact_set_module.FULL_ARTIFACT_TEMPLATES
        try:
            # Missing unit.
            artifact_set_module.FULL_ARTIFACT_TEMPLATES = tuple(
                row for row in original if row["artifact_id"] != "oci-key-broker"
            )
            with self.assertRaisesRegex(CanonicalError, "execution-unit image rows differ"):
                artifact_set_module.check_full_template_table(self.active)
            # A second image for the same unit.
            duplicate = dict(original[0])
            duplicate["artifact_id"] = "oci-key-broker-second"
            duplicate["artifact_family_id"] = "key-broker"
            artifact_set_module.FULL_ARTIFACT_TEMPLATES = tuple(
                sorted(original + (duplicate,), key=lambda row: row["artifact_id"])
            )
            with self.assertRaisesRegex(CanonicalError, "exactly one row per family"):
                artifact_set_module.check_full_template_table(self.active)
            # An extra per-component image row.
            extra = dict(original[0])
            extra["artifact_id"] = "oci-svc-preg"
            extra["artifact_family_id"] = "svc-preg"
            artifact_set_module.FULL_ARTIFACT_TEMPLATES = tuple(
                sorted(original + (extra,), key=lambda row: row["artifact_id"])
            )
            with self.assertRaisesRegex(CanonicalError, "execution-unit image rows differ"):
                artifact_set_module.check_full_template_table(self.active)
        finally:
            artifact_set_module.FULL_ARTIFACT_TEMPLATES = original
        artifact_set_module.check_full_template_table(self.active)

    def test_an_unallocated_active_component_is_refused(self) -> None:
        with self.assertRaisesRegex(CanonicalError, "not total over the active set"):
            artifact_set_module.check_full_template_table(
                frozenset(self.active | {"SVC-NEWCOMPONENT"})
            )

    def test_an_inactive_component_in_a_unit_is_refused(self) -> None:
        with self.assertRaisesRegex(CanonicalError, "inactive or unknown components"):
            artifact_set_module.check_full_template_table(
                frozenset(self.active - {"SVC-PREG"})
            )

    def _full_instance(self) -> dict:
        digest = "a" * 64
        rows = []
        for template in self.profile.templates:
            row = {
                "artifact_id": template["artifact_id"],
                "artifact_family_id": template["artifact_family_id"],
                "channel": template["channel"],
                "media_type": template["media_type"],
                "artifact_digest": digest,
                "sbom_digest": "b" * 64,
                "provenance_digest": "c" * 64,
                "signature_scheme": template["signature_scheme"],
                "signature_identity": template["signature_identity_source"],
                "signature_evidence_digest": (
                    "c" * 64 if template["signature_scheme"] == "COSIGN_DSSE" else "d" * 64
                ),
            }
            rows.append(row)
        return {
            "schema_version": 1,
            "profile_id": self.profile.profile_id,
            "run_id": "ABEiM0RVZneImaq7zN3u_w",
            "release_profile_id": self.profile.release_profile_id,
            "execution_overlay": self.profile.execution_overlay,
            "source_commit": "1f2e3d4c5b6a798807162534435261708f9e0d1c",
            "artifacts": sorted(rows, key=lambda row: row["artifact_id"]),
        }

    def test_a_valid_full_control_validates_and_each_negative_is_refused(self) -> None:
        control = self._full_instance()
        raw = canonical.canonicalize(control)
        value = artifact_set_module.validate_artifact_set(raw, self.profile)
        self.assertEqual(len(value["artifacts"]), self.profile.row_cardinality)

        negatives = {
            "missing row": lambda item: item["artifacts"].pop(0),
            "duplicate row": lambda item: item["artifacts"].append(
                copy.deepcopy(item["artifacts"][0])
            ),
            "unexpected row": lambda item: item["artifacts"].__setitem__(
                0, {**copy.deepcopy(item["artifacts"][0]), "artifact_id": "oci-not-selected"}
            ),
            "inactive component row": lambda item: item["artifacts"].__setitem__(
                0, {**copy.deepcopy(item["artifacts"][0]), "artifact_id": "oci-adp-qtsp"}
            ),
            "wrong profile": lambda item: item.__setitem__(
                "profile_id", artifact_set_module.PROFILE_ID
            ),
            "wrong overlay": lambda item: item.__setitem__(
                "execution_overlay", artifact_set_module.EXECUTION_OVERLAY
            ),
            "wrong release profile": lambda item: item.__setitem__(
                "release_profile_id", "V9-Z_NOT_SELECTED"
            ),
            "misbound family": lambda item: item["artifacts"][0].__setitem__(
                "artifact_family_id", "operator-portal"
            ),
            "misbound channel": lambda item: item["artifacts"][0].__setitem__(
                "channel", "ATTACKER_CHANNEL"
            ),
            "misbound media type": lambda item: item["artifacts"][0].__setitem__(
                "media_type", "application/octet-stream"
            ),
            "apple signature scheme": lambda item: item["artifacts"][-1].__setitem__(
                "signature_scheme", "APPLE_DEVELOPMENT_OR_AD_HOC"
            ),
            "simulator signature scheme": lambda item: item["artifacts"][-1].__setitem__(
                "signature_scheme", "NONE_SIMULATOR_DIGEST_BOUND"
            ),
        }
        for case, mutate in negatives.items():
            with self.subTest(case=case):
                spoiled = copy.deepcopy(control)
                mutate(spoiled)
                self.assertNotEqual(spoiled, control)
                with self.assertRaises(CanonicalError):
                    artifact_set_module.validate_artifact_set(
                        canonical.canonicalize(spoiled), self.profile
                    )
        # The control still validates after every negative, so the refusals
        # above are not a permanently broken fixture.
        artifact_set_module.validate_artifact_set(raw, self.profile)

    def test_the_ios_row_carries_no_native_or_apple_claim(self) -> None:
        row = self.profile.by_artifact_id[artifact_set_module.FULL_IOS_ARTIFACT_ID]
        self.assertEqual(row["artifact_family_id"], "ios-wallet")
        self.assertEqual(row["signature_scheme"], "COSIGN_DSSE")
        self.assertNotIn("ipa", row["media_type"].lower())
        self.assertNotIn("simulator", row["artifact_id"])
        identifiers = set(self.profile.required_artifact_ids)
        self.assertNotIn("ios-wallet-physical-ipa", identifiers)
        self.assertNotIn("ios-wallet-simulator-app-tar", identifiers)
        self.assertNotIn(
            "APPLE_DEVELOPMENT_OR_AD_HOC", set(self.profile.allowed_signature_schemes)
        )
        self.assertNotIn(
            "NONE_SIMULATOR_DIGEST_BOUND", set(self.profile.allowed_signature_schemes)
        )

    def test_the_e2e_inventory_retains_its_exact_bindings(self) -> None:
        e2e = artifact_set_module.E2E_ARTIFACT_SET
        self.assertEqual(e2e.row_cardinality, 21)
        self.assertEqual(e2e.family_cardinality, 20)
        self.assertEqual(e2e.profile_id, artifact_set_module.PROFILE_ID)
        self.assertEqual(e2e.execution_overlay, artifact_set_module.EXECUTION_OVERLAY)
        self.assertEqual(e2e.multi_row_families, (artifact_set_module.IOS_WALLET_FAMILY_ID,))
        self.assertEqual(
            e2e.templates, artifact_set_module.ARTIFACT_TEMPLATES
        )
        self.assertEqual(
            list(e2e.allowed_signature_schemes),
            list(artifact_set_module.ALLOWED_SIGNATURE_SCHEMES),
        )
        artifact_set_module.check_template_table()
        # The default remains the parent selection, so the existing release
        # tail is bound to exactly the bindings it had.
        raw = read("artifact-set.jcs.json")
        artifact_set_module.validate_artifact_set(raw)
        with self.assertRaises(CanonicalError):
            artifact_set_module.validate_artifact_set(raw, self.profile)



class LockIndexAndOciTests(unittest.TestCase):
    @staticmethod
    def _materialize_index_repository(root: Path) -> None:
        registry = lock_index._component_registry()  # type: ignore[attr-defined]
        selection = registry.SELECTIONS[
            lock_index.SELECTED_LOCK_INDEX.registry_selection_profile_id
        ]
        native = registry.validate_repository(REPOSITORY_ROOT, selection=selection)["native_locks"]
        paths = {path for path, _ in registry.fixed_index_rows(selection)} | set(native)
        paths.add("baseline/versions.lock")
        for path in sorted(paths):
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            source = REPOSITORY_ROOT / path
            if source.is_file():
                shutil.copyfile(source, target)
            else:
                target.write_bytes(b"{}\n")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)

    @staticmethod
    def _oci_closure_fixture(
        *,
        entrypoint_mode: int = 0o555,
        entrypoint_type: bytes = tarfile.REGTYPE,
        entrypoint_bytes: bytes = b"#!/bin/sh\n",
        profile_mode: int = 0o444,
        profile_uid: int = 0,
        profile_gid: int = 0,
        embedded_profile_bytes: bytes | None = None,
    ) -> tuple[bytes, bytes, dict[str, bytes], bytes, str]:
        """Build one internally bound OCI closure for isolated property tests."""

        profile_bytes = b'{"profile":"fixture"}'
        profile_content = (
            profile_bytes
            if embedded_profile_bytes is None
            else embedded_profile_bytes
        )
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        profile_digest = canonical.sha256_hex(profile_bytes)
        uncompressed = _ustar(
            [
                {
                    "path": "opt/bgow/bin/entrypoint",
                    "type": entrypoint_type,
                    "mode": entrypoint_mode,
                    "linkname": (
                        "usr/local/bin/other"
                        if entrypoint_type == tarfile.SYMTYPE
                        else ""
                    ),
                    "content": entrypoint_bytes,
                },
                {
                    "path": "opt/bgow/profile/active-local-profile-manifest.json",
                    "mode": profile_mode,
                    "uid": profile_uid,
                    "gid": profile_gid,
                    "content": profile_content,
                },
            ]
        )
        layer = gzip.compress(uncompressed, mtime=0)
        config = {
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "65532:65532",
                "Env": [],
                "Entrypoint": [oci.ENTRYPOINT],
                "Cmd": [],
                "WorkingDir": oci.WORKING_DIR,
                "Labels": {
                    "org.opencontainers.image.revision": source_commit,
                    "org.opencontainers.image.version": "1.0.0",
                    "bg.open-wallet.artifact-id": "oci-wallet-provider",
                    "bg.open-wallet.active-local-profile-manifest-sha256": profile_digest,
                },
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": ["sha256:" + canonical.sha256_hex(uncompressed)],
            },
            "history": [],
        }
        config_raw = canonical.canonicalize(config)
        layer_digest = "sha256:" + canonical.sha256_hex(layer)
        manifest_raw = canonical.canonicalize(
            {
                "schemaVersion": 2,
                "mediaType": oci.MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": oci.CONFIG_MEDIA_TYPE,
                    "digest": "sha256:" + canonical.sha256_hex(config_raw),
                    "size": len(config_raw),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": layer_digest,
                        "size": len(layer),
                    }
                ],
            }
        )
        return manifest_raw, config_raw, {layer_digest: layer}, profile_bytes, source_commit

    def test_ac1_public_oci_surface_reaches_decisions(self) -> None:
        """Exercise row helpers only through the public OCI byte admission."""

        manifest, config, layers, profile, source_commit = self._oci_closure_fixture()
        oci.validate_image_closure(
            manifest,
            config_raw=config,
            layer_blobs_by_digest=layers,
            artifact_id="oci-wallet-provider",
            source_commit=source_commit,
            release_version="1.0.0",
            active_local_profile_manifest_sha256=canonical.sha256_hex(profile),
            active_local_profile_manifest_bytes=profile,
        )

    def _validate_oci_fixture(
        self, manifest_raw: bytes, config_raw: bytes, layers: dict[str, bytes]
    ) -> None:
        profile_bytes = b'{"profile":"fixture"}'
        oci.validate_image_closure(
            manifest_raw,
            config_raw=config_raw,
            layer_blobs_by_digest=layers,
            artifact_id="oci-wallet-provider",
            source_commit="1f2e3d4c5b6a798807162534435261708f9e0d1c",
            release_version="1.0.0",
            active_local_profile_manifest_sha256=canonical.sha256_hex(profile_bytes),
            active_local_profile_manifest_bytes=profile_bytes,
        )

    def test_ac1_value_pins_flip_public_oci_artifact_decisions(self) -> None:
        release_profile = load_profile()["distribution"]["release_artifact_set"]
        image = release_profile["oci_artifact_byte_contract"]
        exercised: set[str] = set()
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        release_version = "1.0.0"
        artifact_id = "oci-wallet-provider"
        embedded_profile = b'{"profile":"value-proof"}'
        embedded_digest = canonical.sha256_hex(embedded_profile)

        runtime_values = image["config_object_values"]
        label_values = {
            "org.opencontainers.image.revision": source_commit,
            "org.opencontainers.image.version": release_version,
            "bg.open-wallet.artifact-id": artifact_id,
            "bg.open-wallet.active-local-profile-manifest-sha256": embedded_digest,
        }
        runtime_field_values = {
            "User": runtime_values["user"],
            "Env": [],
            "Entrypoint": [runtime_values["entrypoint_exact_single_element"]],
            "Cmd": [],
            "WorkingDir": runtime_values["working_dir"],
            "Labels": {
                field: label_values[field]
                for field in runtime_values["labels_exact_fields"]
            },
        }
        runtime = {
            field: runtime_field_values[field]
            for field in image["config_object_exact_fields"]
        }

        def make_layer(
            *,
            entrypoint_type: bytes = tarfile.REGTYPE,
            entrypoint_mode: int = 0o555,
            profile_type: bytes = tarfile.REGTYPE,
            profile_mode: int = 0o444,
            profile_uid: int = 0,
            profile_gid: int = 0,
            suffix: bytes = b"",
        ) -> bytes:
            entrypoint_path = runtime_values[
                "entrypoint_exact_single_element"
            ].lstrip("/")
            profile_path = image["required_embedded_profile_path"].lstrip("/")
            return _ustar(
                [
                    {
                        "path": entrypoint_path,
                        "type": entrypoint_type,
                        "mode": entrypoint_mode,
                        "linkname": (
                            "opt/bgow/bin/other"
                            if entrypoint_type == tarfile.SYMTYPE
                            else ""
                        ),
                        "content": b"#!/bin/sh\n" + suffix,
                    },
                    {
                        "path": profile_path,
                        "type": profile_type,
                        "mode": profile_mode,
                        "uid": profile_uid,
                        "gid": profile_gid,
                        "content": embedded_profile,
                    },
                ]
            )

        def closure_artifact(
            *,
            entrypoint_type: bytes = tarfile.REGTYPE,
            entrypoint_mode: int = 0o555,
            profile_type: bytes = tarfile.REGTYPE,
            profile_mode: int = 0o444,
            profile_uid: int = 0,
            profile_gid: int = 0,
            layer_suffix: bytes = b"",
            raw_suffix: bytes = b"",
        ) -> tuple[bytes, bytes, dict[str, bytes]]:
            layer = make_layer(
                entrypoint_type=entrypoint_type,
                entrypoint_mode=entrypoint_mode,
                profile_type=profile_type,
                profile_mode=profile_mode,
                profile_uid=profile_uid,
                profile_gid=profile_gid,
                suffix=layer_suffix,
            ) + raw_suffix
            diff_id = "sha256:" + canonical.sha256_hex(layer)
            config_field_values = {
                "architecture": image["config_platform"]["architecture"],
                "os": image["config_platform"]["os"],
                "config": copy.deepcopy(runtime),
                "rootfs": {
                    "type": image["config_rootfs"]["type"],
                    "diff_ids": [diff_id],
                },
                "history": [],
            }
            config = {
                field: config_field_values[field]
                for field in image["config_exact_top_level_fields"]
            }
            config_raw = canonical.canonicalize(config)
            layer_digest = "sha256:" + canonical.sha256_hex(layer)
            manifest = {
                "schemaVersion": image["manifest_schema_version"],
                "mediaType": image["manifest_media_type"],
                "config": {
                    "mediaType": image["config_descriptor_media_type"],
                    "digest": "sha256:" + canonical.sha256_hex(config_raw),
                    "size": len(config_raw),
                },
                "layers": [
                    {
                        "mediaType": image["layer_media_type_allowlist"][0],
                        "digest": layer_digest,
                        "size": len(layer),
                    }
                ],
            }
            return canonical.canonicalize(manifest), config_raw, {layer_digest: layer}

        closure_arguments = {
            "artifact_id": artifact_id,
            "source_commit": source_commit,
            "release_version": release_version,
            "active_local_profile_manifest_sha256": embedded_digest,
            "active_local_profile_manifest_bytes": embedded_profile,
        }

        def flip(
            property_id: str,
            boundary: bytes,
            beyond: bytes,
            entrypoint: Callable[..., Any],
            operation: Callable[[bytes], Any],
            rejection: str,
        ) -> None:
            with self.subTest(property_id=property_id):
                _ac1_public_artifact_decision_flip(
                    self,
                    property_id,
                    boundary_artifact=boundary,
                    beyond_artifact=beyond,
                    public_entrypoint=entrypoint,
                    operation=operation,
                    expected_rejection=rejection,
                )
            exercised.add(property_id)

        base_manifest_raw, base_config_raw, base_layers = closure_artifact()
        base_manifest = canonical.load_canonical(base_manifest_raw, "value manifest")
        base_config = canonical.load_canonical(base_config_raw, "value config")
        config_arguments = {
            "layer_count": 1,
            "artifact_id": artifact_id,
            "source_commit": source_commit,
            "release_version": release_version,
            "active_local_profile_manifest_sha256": embedded_digest,
        }

        manifest_mutations = (
            ("OCI_MANIFEST_MEDIA_TYPE", ("mediaType",), "invalid/media", "mediaType"),
            ("OCI_MANIFEST_SCHEMA_VERSION", ("schemaVersion",), image["manifest_schema_version"] + 1, "schemaVersion"),
            ("OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE", ("config", "mediaType"), "invalid/config", "config.mediaType"),
        )
        for property_id, path, distinct, rejection in manifest_mutations:
            spoiled = copy.deepcopy(base_manifest)
            cursor = spoiled
            for component in path[:-1]:
                cursor = cursor[component]
            cursor[path[-1]] = distinct
            flip(
                property_id,
                base_manifest_raw,
                canonical.canonicalize(spoiled),
                oci.validate_image_manifest,
                oci.validate_image_manifest,
                rejection,
            )

        for member in ("artifactType", "subject"):
            spoiled = copy.deepcopy(base_manifest)
            spoiled[member] = "profile-distinct"
            flip(
                "OCI_MANIFEST_EXACT_MEMBERS",
                base_manifest_raw,
                canonical.canonicalize(spoiled),
                oci.validate_image_manifest,
                oci.validate_image_manifest,
                "prohibited|not permitted|exact fields",
            )

        spoiled = copy.deepcopy(base_manifest)
        spoiled["config"] = [spoiled["config"], copy.deepcopy(spoiled["config"])]
        flip(
            "OCI_CONFIG_DESCRIPTOR_CARDINALITY",
            base_manifest_raw,
            canonical.canonicalize(spoiled),
            oci.validate_image_manifest,
            oci.validate_image_manifest,
            "exactly one config descriptor",
        )
        for allowed_media_type in image["layer_media_type_allowlist"]:
            admitted = copy.deepcopy(base_manifest)
            admitted["layers"][0]["mediaType"] = allowed_media_type
            spoiled = copy.deepcopy(admitted)
            spoiled["layers"][0]["mediaType"] = "application/x-profile-distinct"
            flip(
                "OCI_LAYER_MEDIA_TYPE_ALLOWLIST",
                canonical.canonicalize(admitted),
                canonical.canonicalize(spoiled),
                oci.validate_image_manifest,
                oci.validate_image_manifest,
                "not an allowed layer type",
            )

        config_scalar_mutations = (
            ("OCI_CONFIG_PLATFORM_OS", ("os",), "profile-distinct", "config.os"),
            ("OCI_CONFIG_PLATFORM_ARCHITECTURE", ("architecture",), "profile-distinct", "config.architecture"),
            ("OCI_CONFIG_HISTORY_EMPTY", ("history",), [{}], "config.history"),
            ("OCI_CONFIG_USER", ("config", "User"), "1:1", "config.User"),
            ("OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT", ("config", "Entrypoint"), ["/profile-distinct"], "Entrypoint"),
            ("OCI_CONFIG_CMD_EMPTY", ("config", "Cmd"), ["unexpected"], "config.Cmd"),
            ("OCI_CONFIG_WORKING_DIR", ("config", "WorkingDir"), "/profile-distinct", "WorkingDir"),
            ("OCI_CONFIG_ENV_EMPTY", ("config", "Env"), ["SECRET=x"], "config.Env"),
            ("OCI_ROOTFS_TYPE_LAYERS", ("rootfs", "type"), "profile-distinct", "rootfs.type"),
        )
        for property_id, path, distinct, rejection in config_scalar_mutations:
            spoiled = copy.deepcopy(base_config)
            cursor = spoiled
            for component in path[:-1]:
                cursor = cursor[component]
            cursor[path[-1]] = distinct
            flip(
                property_id,
                base_config_raw,
                canonical.canonicalize(spoiled),
                oci.validate_image_config,
                lambda exact: oci.validate_image_config(exact, **config_arguments),
                rejection,
            )

        self.assertEqual(
            runtime_values["labels_values"],
            "EXACT_RELEASE_SOURCE_COMMIT_VERSION_ARTIFACT_ID_AND_ACTIVE_LOCAL_PROFILE_MANIFEST_DIGEST",
        )
        for property_id, field, distinct in (
            (
                "OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT",
                "org.opencontainers.image.revision",
                "f" * 40,
            ),
            (
                "OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION",
                "org.opencontainers.image.version",
                "9.9.9",
            ),
            (
                "OCI_LABEL_ARTIFACT_ID_EQUALS_ROW",
                "bg.open-wallet.artifact-id",
                "oci-profile-distinct",
            ),
            (
                "OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE",
                "bg.open-wallet.active-local-profile-manifest-sha256",
                "f" * 64,
            ),
        ):
            spoiled = copy.deepcopy(base_config)
            spoiled["config"]["Labels"][field] = distinct
            flip(
                property_id,
                base_config_raw,
                canonical.canonicalize(spoiled),
                oci.validate_image_config,
                lambda exact: oci.validate_image_config(exact, **config_arguments),
                "expected exactly",
            )

        for property_id, path, field in (
            ("OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS", (), "created"),
            ("OCI_CONFIG_OBJECT_EXACT_FIELDS", ("config",), "ExposedPorts"),
            ("OCI_CONFIG_LABEL_EXACT_FIELDS", ("config", "Labels"), "maintainer"),
            ("OCI_CONFIG_ROOTFS_EXACT_FIELDS", ("rootfs",), "base_layer"),
        ):
            spoiled = copy.deepcopy(base_config)
            cursor = spoiled
            for component in path:
                cursor = cursor[component]
            cursor[field] = "profile-distinct"
            flip(
                property_id,
                base_config_raw,
                canonical.canonicalize(spoiled),
                oci.validate_image_config,
                lambda exact: oci.validate_image_config(exact, **config_arguments),
                "exact fields mismatch",
            )

        spoiled = copy.deepcopy(base_config)
        spoiled["rootfs"]["diff_ids"].append("sha256:" + "e" * 64)
        flip(
            "OCI_DIFF_ID_CARDINALITY_AND_ORDER",
            base_config_raw,
            canonical.canonicalize(spoiled),
            oci.validate_image_config,
            lambda exact: oci.validate_image_config(exact, **config_arguments),
            "one per manifest layer",
        )

        closure_cases = (
            (
                "OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH",
                closure_artifact(),
                closure_artifact(entrypoint_type=tarfile.SYMTYPE),
                "entrypoint: must be a regular file",
            ),
            (
                "OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555",
                closure_artifact(entrypoint_mode=0o555),
                closure_artifact(entrypoint_mode=0o554),
                "entrypoint: mode must be 0555",
            ),
            (
                "OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH",
                closure_artifact(),
                closure_artifact(profile_type=tarfile.SYMTYPE),
                "profile: must be a regular file",
            ),
            (
                "OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444",
                closure_artifact(profile_uid=0, profile_gid=0),
                closure_artifact(profile_uid=1000, profile_gid=1000),
                "profile: must be root owned",
            ),
            (
                "OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444",
                closure_artifact(profile_mode=0o444),
                closure_artifact(profile_mode=0o440),
                "profile: mode must be 0444",
            ),
        )
        for property_id, boundary, beyond, rejection in closure_cases:
            boundary_manifest, boundary_config, boundary_layers = boundary
            beyond_manifest, beyond_config, beyond_layers = beyond
            flip(
                property_id,
                boundary_manifest,
                beyond_manifest,
                oci.validate_image_closure,
                lambda exact, bm=boundary_manifest, bc=boundary_config,
                bl=boundary_layers, xm=beyond_manifest, xc=beyond_config,
                xl=beyond_layers: oci.validate_image_closure(
                    exact,
                    config_raw=(bc if exact == bm else xc),
                    layer_blobs_by_digest=(bl if exact == bm else xl),
                    **closure_arguments,
                ),
                rejection,
            )

        self.assertEqual(oci.MANIFEST_MAXIMUM_BYTES, image["manifest_maximum_bytes"])
        with mock.patch.object(oci, "MANIFEST_MAXIMUM_BYTES", len(base_manifest_raw)):
            flip(
                "OCI_MANIFEST_MAXIMUM_BYTES",
                base_manifest_raw,
                base_manifest_raw + b" ",
                oci.validate_image_manifest,
                oci.validate_image_manifest,
                "manifest exceeds",
            )
        self.assertEqual(oci.CONFIG_MAXIMUM_BYTES, image["config_maximum_bytes"])
        with mock.patch.object(oci, "CONFIG_MAXIMUM_BYTES", len(base_config_raw)):
            flip(
                "OCI_CONFIG_MAXIMUM_BYTES",
                base_config_raw,
                base_config_raw + b" ",
                oci.validate_image_config,
                lambda exact: oci.validate_image_config(exact, **config_arguments),
                "config exceeds",
            )

        cardinality_maximum = image["layer_descriptor_cardinality_maximum"]
        cardinality_manifest = copy.deepcopy(base_manifest)
        cardinality_manifest["layers"] = [
            {
                "mediaType": image["layer_media_type_allowlist"][0],
                "digest": f"sha256:{index:064x}",
                "size": 0,
            }
            for index in range(cardinality_maximum)
        ]
        cardinality_beyond = copy.deepcopy(cardinality_manifest)
        cardinality_beyond["layers"].append(
            {
                "mediaType": image["layer_media_type_allowlist"][0],
                "digest": f"sha256:{cardinality_maximum:064x}",
                "size": 0,
            }
        )
        flip(
            "OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM",
            canonical.canonicalize(cardinality_manifest),
            canonical.canonicalize(cardinality_beyond),
            oci.validate_image_manifest,
            oci.validate_image_manifest,
            "more than",
        )

        layer_maximum = image["layer_maximum_compressed_bytes"]
        layer_boundary = copy.deepcopy(base_manifest)
        layer_boundary["layers"][0]["size"] = layer_maximum
        layer_beyond = copy.deepcopy(layer_boundary)
        layer_beyond["layers"][0]["size"] = layer_maximum + 1
        flip(
            "OCI_LAYER_MAXIMUM_COMPRESSED_BYTES",
            canonical.canonicalize(layer_boundary),
            canonical.canonicalize(layer_beyond),
            oci.validate_image_manifest,
            oci.validate_image_manifest,
            "size exceeds",
        )

        closure_maximum = image["closure_maximum_compressed_bytes"]
        closure_boundary = copy.deepcopy(base_manifest)
        quotient, remainder = divmod(closure_maximum, 5)
        closure_boundary["layers"] = [
            {
                "mediaType": image["layer_media_type_allowlist"][0],
                "digest": f"sha256:{index + 1000:064x}",
                "size": quotient + (1 if index < remainder else 0),
            }
            for index in range(5)
        ]
        closure_beyond = copy.deepcopy(closure_boundary)
        closure_beyond["layers"][-1]["size"] += 1
        flip(
            "OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES",
            canonical.canonicalize(closure_boundary),
            canonical.canonicalize(closure_beyond),
            oci.validate_image_manifest,
            oci.validate_image_manifest,
            "compressed layer closure exceeds",
        )

        uncompressed_boundary = closure_artifact()
        raw_layer = next(iter(uncompressed_boundary[2].values()))
        self.assertEqual(
            oci.CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES,
            image["closure_maximum_uncompressed_bytes"],
        )
        with mock.patch.object(
            oci, "CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES", len(raw_layer)
        ):
            beyond = closure_artifact(raw_suffix=b"\0")
            boundary_manifest, boundary_config, boundary_layers = uncompressed_boundary
            beyond_manifest, beyond_config, beyond_layers = beyond
            flip(
                "OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES",
                boundary_manifest,
                beyond_manifest,
                oci.validate_image_closure,
                lambda exact: oci.validate_image_closure(
                    exact,
                    config_raw=(
                        boundary_config if exact == boundary_manifest else beyond_config
                    ),
                    layer_blobs_by_digest=(
                        boundary_layers if exact == boundary_manifest else beyond_layers
                    ),
                    **closure_arguments,
                ),
                "output exceeds the closure bound|uncompressed layers exceed",
            )

        expected_oci = {value for value in AC1_VALUE_PINNED_IDS if value.startswith("OCI_")}
        self.assertEqual(exercised, expected_oci)

    @staticmethod
    def _ac1_config_fixture() -> tuple[dict[str, Any], dict[str, Any]]:
        config = {
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "65532:65532",
                "Env": [],
                "Entrypoint": [oci.ENTRYPOINT],
                "Cmd": [],
                "WorkingDir": oci.WORKING_DIR,
                "Labels": {
                    "org.opencontainers.image.revision": "1f2e3d4c5b6a798807162534435261708f9e0d1c",
                    "org.opencontainers.image.version": "1.0.0",
                    "bg.open-wallet.artifact-id": "oci-wallet-provider",
                    "bg.open-wallet.active-local-profile-manifest-sha256": "e" * 64,
                },
            },
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "d" * 64]},
            "history": [],
        }
        arguments = {
            "layer_count": 1,
            "artifact_id": "oci-wallet-provider",
            "source_commit": "1f2e3d4c5b6a798807162534435261708f9e0d1c",
            "release_version": "1.0.0",
            "active_local_profile_manifest_sha256": "e" * 64,
        }
        return config, arguments

    def test_ac1_config_individual_enforcements(self) -> None:
        config, arguments = self._ac1_config_fixture()
        oci.validate_image_config(canonical.canonicalize(config), **arguments)
        cases = (
            (
                "OCI_CONFIG_ENV_EMPTY",
                ("config", "Env"),
                ["SECRET=admitted-only-if-env-check-is-deleted"],
                r"config\.Env",
            ),
            (
                "OCI_CONFIG_CMD_EMPTY",
                ("config", "Cmd"),
                ["--unexpected-runtime-argument"],
                r"config\.Cmd",
            ),
            (
                "OCI_CONFIG_OBJECT_EXACT_FIELDS",
                ("config", "ExposedPorts"),
                {"443/tcp": {}},
                "exact fields mismatch",
            ),
            (
                "OCI_CONFIG_LABEL_EXACT_FIELDS",
                ("config", "Labels", "maintainer"),
                "uncontracted",
                "exact fields mismatch",
            ),
            (
                "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
                ("rootfs", "base_layer"),
                "mutable:latest",
                "exact fields mismatch",
            ),
        )
        for property_id, path, replacement, expected in cases:
            spoiled = copy.deepcopy(config)
            target = spoiled
            for component in path[:-1]:
                target = target[component]
            target[path[-1]] = replacement
            _ac1_rejection(
                self,
                property_id,
                fixture=canonical.canonicalize(spoiled),
                expected_rejection=expected,
                operation=lambda exact: oci.validate_image_config(
                    exact, **arguments
                ),
            )

    def test_ac1_oci_exact_values_are_exercised_from_the_profile(self) -> None:
        """Accept profile values and reject distinct values without code oracles."""

        profile = load_profile()["distribution"]["release_artifact_set"][
            "oci_artifact_byte_contract"
        ]
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        release_version = "1.0.0"
        artifact_id = "oci-wallet-provider"
        profile_digest = "e" * 64
        label_values = {
            "org.opencontainers.image.revision": source_commit,
            "org.opencontainers.image.version": release_version,
            "bg.open-wallet.artifact-id": artifact_id,
            "bg.open-wallet.active-local-profile-manifest-sha256": profile_digest,
        }
        labels = {
            field: label_values[field]
            for field in profile["config_object_values"]["labels_exact_fields"]
        }
        runtime_values = profile["config_object_values"]
        runtime_field_values = {
            "User": runtime_values["user"],
            "Env": [],
            "Entrypoint": [runtime_values["entrypoint_exact_single_element"]],
            "Cmd": [],
            "WorkingDir": runtime_values["working_dir"],
            "Labels": labels,
        }
        runtime = {
            field: runtime_field_values[field]
            for field in profile["config_object_exact_fields"]
        }
        config_field_values = {
            "architecture": profile["config_platform"]["architecture"],
            "os": profile["config_platform"]["os"],
            "config": runtime,
            "rootfs": {
                "type": profile["config_rootfs"]["type"],
                "diff_ids": ["sha256:" + "d" * 64],
            },
            "history": [],
        }
        config = {
            field: config_field_values[field]
            for field in profile["config_exact_top_level_fields"]
        }
        arguments = {
            "layer_count": 1,
            "artifact_id": artifact_id,
            "source_commit": source_commit,
            "release_version": release_version,
            "active_local_profile_manifest_sha256": profile_digest,
        }
        oci.validate_image_config(canonical.canonicalize(config), **arguments)

        missing_member_cases = (
            (
                "OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS",
                "_require_config_top_level_members_present",
                b"{}",
            ),
            (
                "OCI_CONFIG_OBJECT_EXACT_FIELDS",
                "_require_runtime_config_members_present",
                b"{}",
            ),
            (
                "OCI_CONFIG_LABEL_EXACT_FIELDS",
                "_require_runtime_label_members_present",
                b"{}",
            ),
            (
                "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
                "_require_rootfs_type_member",
                b'{"diff_ids":[]}',
            ),
            (
                "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
                "_require_rootfs_diff_ids_member",
                b'{"type":"layers"}',
            ),
        )
        for property_id, check_name, fixture in missing_member_cases:
            _ac1_rejection(
                self,
                property_id,
                fixture=fixture,
                expected_rejection="exact fields mismatch",
                operation=lambda exact, name=check_name: getattr(oci, name)(
                    canonical.load_canonical(exact, "missing member fixture")
                ),
            )

        extra_member_cases = (
            (
                "OCI_CONFIG_OBJECT_EXACT_FIELDS",
                "_reject_runtime_config_extra_members",
            ),
            (
                "OCI_CONFIG_LABEL_EXACT_FIELDS",
                "_reject_runtime_label_extra_members",
            ),
            (
                "OCI_CONFIG_ROOTFS_EXACT_FIELDS",
                "_reject_rootfs_extra_members",
            ),
        )
        for property_id, check_name in extra_member_cases:
            _ac1_rejection(
                self,
                property_id,
                fixture=b'{"unexpected":true}',
                expected_rejection="exact fields mismatch",
                operation=lambda exact, name=check_name: getattr(oci, name)(
                    canonical.load_canonical(exact, "extra member fixture")
                ),
            )

        scalar_mutations = (
            ("OCI_CONFIG_PLATFORM_ARCHITECTURE", ("architecture",), "profile-distinct-architecture"),
            ("OCI_CONFIG_PLATFORM_OS", ("os",), "profile-distinct-os"),
            ("OCI_CONFIG_USER", ("config", "User"), "1:1"),
            (
                "OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT",
                ("config", "Entrypoint"),
                ["/profile-distinct-entrypoint"],
            ),
            ("OCI_CONFIG_WORKING_DIR", ("config", "WorkingDir"), "/profile-distinct-workdir"),
        )
        for property_id, path, distinct in scalar_mutations:
            spoiled = copy.deepcopy(config)
            cursor = spoiled
            for component in path[:-1]:
                cursor = cursor[component]
            self.assertNotEqual(cursor[path[-1]], distinct)
            cursor[path[-1]] = distinct
            _ac1_rejection(
                self,
                property_id,
                fixture=canonical.canonicalize(spoiled),
                expected_rejection="expected exactly|must be exactly",
                operation=lambda exact: oci.validate_image_config(
                    exact, **arguments
                ),
            )

        spoiled = copy.deepcopy(config)
        spoiled["history"] = [{}]
        _ac1_rejection(
            self,
            "OCI_CONFIG_HISTORY_EMPTY",
            fixture=canonical.canonicalize(spoiled),
            expected_rejection="history: expected exactly",
            operation=lambda exact: oci.validate_image_config(exact, **arguments),
        )

        label_properties = (
            (
                "OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT",
                "org.opencontainers.image.revision",
                "f" * 40,
            ),
            (
                "OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION",
                "org.opencontainers.image.version",
                "9.9.9",
            ),
            (
                "OCI_LABEL_ARTIFACT_ID_EQUALS_ROW",
                "bg.open-wallet.artifact-id",
                "oci-profile-distinct",
            ),
            (
                "OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE",
                "bg.open-wallet.active-local-profile-manifest-sha256",
                "f" * 64,
            ),
        )
        for property_id, field, distinct in label_properties:
            spoiled = copy.deepcopy(config)
            self.assertNotEqual(spoiled["config"]["Labels"][field], distinct)
            spoiled["config"]["Labels"][field] = distinct
            _ac1_rejection(
                self,
                property_id,
                fixture=canonical.canonicalize(spoiled),
                expected_rejection="expected exactly",
                operation=lambda exact: oci.validate_image_config(
                    exact, **arguments
                ),
            )

        unknown_top_level = copy.deepcopy(config)
        self.assertNotIn("variant", unknown_top_level)
        unknown_top_level["variant"] = "profile-distinct"
        _ac1_rejection(
            self,
            "OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS",
            fixture=canonical.canonicalize(unknown_top_level),
            expected_rejection="exact fields mismatch",
            operation=lambda exact: oci.validate_image_config(exact, **arguments),
        )

        config_text = canonical.canonicalize(config).decode("utf-8")
        duplicate_os = config_text.replace(
            '"os":"linux"', '"os":"linux","os":"linux"', 1
        ).encode("utf-8")
        _ac1_rejection(
            self,
            "OCI_CONFIG_DUPLICATE_MEMBER_NAMES_REJECTED",
            fixture=duplicate_os,
            expected_rejection="duplicate JSON member name",
            operation=lambda exact: oci.validate_image_config(exact, **arguments),
        )

        extra_diff_id = copy.deepcopy(config)
        extra_diff_id["rootfs"]["diff_ids"].append("sha256:" + "f" * 64)
        _ac1_rejection(
            self,
            "OCI_DIFF_ID_CARDINALITY_AND_ORDER",
            fixture=canonical.canonicalize(extra_diff_id),
            expected_rejection="expected exactly 1",
            operation=lambda exact: oci.validate_image_config(exact, **arguments),
        )
        expected_diff_id = config["rootfs"]["diff_ids"][0]
        _ac1_rejection(
            self,
            "OCI_DIFF_ID_CARDINALITY_AND_ORDER",
            fixture=("sha256:" + "f" * 64).encode("ascii"),
            expected_rejection=r"diff_ids\[0\]",
            operation=lambda exact: oci._require_diff_id_order(
                exact.decode("ascii"), expected_diff_id, 0
            ),
        )

        malformed_diff_id = copy.deepcopy(config)
        malformed_diff_id["rootfs"]["diff_ids"][0] = "sha256:" + "A" * 64
        _ac1_rejection(
            self,
            "OCI_DIFF_ID_FORM",
            fixture=canonical.canonicalize(malformed_diff_id),
            expected_rejection="sha256:",
            operation=lambda exact: oci.validate_image_config(exact, **arguments),
        )

        # Widening is a value-fidelity defect too.  These members are selected
        # independently of the implementation constants and are proved absent
        # from the profile before they are offered to the validator.
        for path, member, value in (
            (("config",), "Volumes", {"/uncontracted": {}}),
            (("config", "Labels"), "vendor", "uncontracted"),
        ):
            spoiled = copy.deepcopy(config)
            cursor = spoiled
            for component in path:
                cursor = cursor[component]
            self.assertNotIn(member, cursor)
            cursor[member] = value
            with self.subTest(member=member), self.assertRaises(CanonicalError):
                oci.validate_image_config(canonical.canonicalize(spoiled), **arguments)

        descriptor = {
            "mediaType": profile["config_descriptor_media_type"],
            "digest": "sha256:" + "a" * 64,
            "size": 1,
        }
        for layer_media_type in profile["layer_media_type_allowlist"]:
            manifest = {
                "schemaVersion": profile["manifest_schema_version"],
                "mediaType": profile["manifest_media_type"],
                "config": descriptor,
                "layers": [
                    {
                        "mediaType": layer_media_type,
                        "digest": "sha256:" + "b" * 64,
                        "size": 1,
                    }
                ],
            }
            oci.validate_image_manifest(canonical.canonicalize(manifest))
        extension_manifest = copy.deepcopy(manifest)
        extension_manifest["annotations"] = {"org.example.canon-permitted": "true"}
        oci.validate_image_manifest(canonical.canonicalize(extension_manifest))
        for member, value in (
            ("artifactType", "application/vnd.profile-distinct"),
            ("subject", {"digest": "sha256:" + "c" * 64}),
            ("manifests", []),
        ):
            prohibited_manifest = copy.deepcopy(manifest)
            prohibited_manifest[member] = value
            _ac1_rejection(
                self,
                "OCI_MANIFEST_EXACT_MEMBERS",
                fixture=canonical.canonicalize(prohibited_manifest),
                expected_rejection=rf"{member}.*prohibited",
                operation=oci.validate_image_manifest,
            )
        for field, distinct in (
            ("schemaVersion", profile["manifest_schema_version"] + 1),
            ("mediaType", "application/vnd.profile-distinct+json"),
        ):
            spoiled = copy.deepcopy(manifest)
            spoiled[field] = distinct
            with self.subTest(field=field), self.assertRaises(CanonicalError):
                oci.validate_image_manifest(canonical.canonicalize(spoiled))
        spoiled = copy.deepcopy(manifest)
        spoiled["config"]["mediaType"] = "application/vnd.profile-distinct.config"
        with self.assertRaises(CanonicalError):
            oci.validate_image_manifest(canonical.canonicalize(spoiled))
        spoiled = copy.deepcopy(manifest)
        spoiled["layers"][0]["mediaType"] = "application/vnd.profile-distinct.layer"
        with self.assertRaises(CanonicalError):
            oci.validate_image_manifest(canonical.canonicalize(spoiled))
        for uncontracted in (
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "application/octet-stream",
        ):
            self.assertNotIn(uncontracted, profile["layer_media_type_allowlist"])
            spoiled = copy.deepcopy(manifest)
            spoiled["layers"][0]["mediaType"] = uncontracted
            with self.subTest(uncontracted=uncontracted), self.assertRaises(
                CanonicalError
            ):
                oci.validate_image_manifest(canonical.canonicalize(spoiled))

    def test_ac1_descriptor_and_changeset_individual_enforcements(self) -> None:
        manifest_raw, _config_raw, _layers, _profile, _source = (
            self._oci_closure_fixture()
        )
        for invalid_digest in (
            "md5:" + "a" * 32,
            "sha256:" + "A" * 64,
            "latest",
        ):
            manifest = canonical.load_canonical(
                manifest_raw, "descriptor form fixture"
            )
            manifest["config"]["digest"] = invalid_digest
            _ac1_rejection(
                self,
                "OCI_DESCRIPTOR_DIGEST_FORM",
                fixture=canonical.canonicalize(manifest),
                expected_rejection="digest",
                operation=oci.validate_image_manifest,
            )

        for property_id, path, operation in (
            (
                "OCI_LAYER_ABSOLUTE_PATH",
                "",
                oci._require_relative_layer_path,
            ),
            (
                "OCI_LAYER_ABSOLUTE_PATH",
                "/absolute-entry",
                oci._require_relative_layer_path,
            ),
            (
                "OCI_LAYER_BACKSLASH_OR_NUL_PATH",
                "directory\\entry",
                oci._require_portable_layer_path,
            ),
            (
                "OCI_LAYER_BACKSLASH_OR_NUL_PATH",
                "directory\x00entry",
                oci._require_portable_layer_path,
            ),
        ):
            _ac1_rejection(
                self,
                property_id,
                fixture=path.encode("utf-8"),
                expected_rejection="unsafe path component",
                operation=lambda exact, check=operation: check(
                    exact.decode("utf-8"), "oci layer path fixture"
                ),
            )

    def test_invalid_gzip_and_zstd_codec_bytes_reject(self) -> None:
        for codec, media_type in (
            ("gzip", "application/vnd.oci.image.layer.v1.tar+gzip"),
            ("zstd", "application/vnd.oci.image.layer.v1.tar+zstd"),
        ):
            with self.subTest(codec=codec), self.assertRaisesRegex(
                CanonicalError, rf"invalid {codec} bytes"
            ):
                oci.validate_layer_archive(
                    f"not-a-{codec}-stream".encode("ascii"),
                    media_type=media_type,
                )

    def test_ac1_remaining_oci_rows_have_owned_enforcements(self) -> None:
        image = load_profile()["distribution"]["release_artifact_set"][
            "oci_artifact_byte_contract"
        ]
        manifest_raw = b'{"profile":"manifest-octets"}'
        exact_manifest_digest = hashlib.sha256(manifest_raw).hexdigest()
        oci._require_artifact_digest_matches_manifest_bytes(
            manifest_raw, exact_manifest_digest
        )
        _ac1_rejection(
            self,
            "OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES",
            fixture=manifest_raw,
            expected_rejection="artifact digest from exact",
            operation=lambda exact: oci._require_artifact_digest_matches_manifest_bytes(
                exact, "f" * 64
            ),
        )

        self.assertEqual(image["config_descriptor_cardinality"], "EXACTLY_ONE")
        descriptor = {"mediaType": "type", "digest": "sha256:" + "a" * 64, "size": 1}
        oci._require_config_descriptor_cardinality(descriptor)
        _ac1_rejection(
            self,
            "OCI_CONFIG_DESCRIPTOR_CARDINALITY",
            fixture=canonical.canonicalize([descriptor, descriptor]),
            expected_rejection="exactly one config descriptor",
            operation=lambda exact: oci._require_config_descriptor_cardinality(
                canonical.load_canonical(exact, "config cardinality fixture")
            ),
        )

        layer = b"exact uncompressed layer stream"
        exact_diff_id = "sha256:" + hashlib.sha256(layer).hexdigest()
        oci._require_diff_id_matches(exact_diff_id, layer, 0)
        _ac1_rejection(
            self,
            "OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES",
            fixture=layer,
            expected_rejection="recomputed value",
            operation=lambda exact: oci._require_diff_id_recomputed_from_uncompressed_bytes(
                "sha256:" + "f" * 64, exact, 0
            ),
        )
        _ac1_rejection(
            self,
            "OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES",
            fixture=canonical.canonicalize(
                ["sha256:" + "e" * 64, "sha256:" + "f" * 64]
            ),
            expected_rejection="positional comparison",
            operation=lambda exact: (
                lambda values: oci._require_recomputed_diff_id_positionally(
                    values[0], values[1], 0
                )
            )(canonical.load_canonical(exact, "diff-ID position fixture")),
        )

        gzip_layer = gzip.compress(layer, mtime=0)
        oci._uncompress_layer(
            gzip_layer, "application/vnd.oci.image.layer.v1.tar+gzip"
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE",
            fixture=gzip_layer,
            expected_rejection="do not match the declared media type",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar+zstd",
            ),
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE",
            fixture=b"not-a-zstd-stream",
            expected_rejection="invalid zstd bytes",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar+zstd",
            ),
        )

        first_writer = {
            "path": "same",
            "type": "REGULAR_FILE",
            "mode": 0o644,
            "content": b"first",
        }
        last_writer = {**first_writer, "content": b"last"}
        reverse_trace: list[int] = []
        reverse_filesystem: dict[str, dict[str, Any]] = {}
        for index, changeset in enumerate(
            reversed([[first_writer], [last_writer]])
        ):
            oci._apply_layer(reverse_filesystem, changeset, index)
            reverse_trace.append(index)
        self.assertEqual(reverse_trace, [0, 1])
        self.assertEqual(reverse_filesystem["/same"]["content"], b"first")
        _ac1_expected_value(
            self,
            "OCI_CHANGESET_MANIFEST_ORDER",
            fixture=canonical.canonicalize(["first", "last"]),
            expected_value=b"last",
            operation=_manifest_last_writer_value,
        )

        _ac1_rejection(
            self,
            "OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH",
            fixture=canonical.canonicalize(["root", "..", "escape"]),
            expected_rejection="unsafe path component",
            operation=lambda exact: oci._require_no_parent_components(
                canonical.load_canonical(exact, "parent component fixture"),
                "layer fixture",
            ),
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH",
            fixture=canonical.canonicalize(["..", "escape"]),
            expected_rejection="escapes the accumulated root",
            operation=lambda exact: oci._require_layer_path_within_root(
                canonical.load_canonical(exact, "escape fixture"),
                "layer escape fixture",
            ),
        )

        invalid_utf8_layer = bytearray(
            _ustar([{"path": "valid", "content": b"content"}])
        )
        invalid_utf8_layer[0] = 0xFF
        invalid_utf8_layer = bytearray(
            _rewrite_ustar_header_checksum(bytes(invalid_utf8_layer))
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_PATH_UTF8",
            fixture=bytes(invalid_utf8_layer),
            expected_rejection="expected UTF-8",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar",
            ),
        )

        standard_whiteout = _ustar(
            [{"path": "directory/.wh.file", "mode": 0o600}]
        )
        oci.validate_layer_archive(
            standard_whiteout,
            media_type="application/vnd.oci.image.layer.v1.tar",
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_WHITEOUT_SCOPE",
            fixture=_ustar([{"path": "directory/.wh.", "mode": 0o600}]),
            expected_rejection="invalid OCI whiteout target",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar",
            ),
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_WHITEOUT_SCOPE",
            fixture=b"..",
            expected_rejection="escapes the accumulated root",
            operation=lambda exact: oci._require_whiteout_within_root(
                "", exact.decode("ascii"), "whiteout escape fixture"
            ),
        )
        _ac1_rejection(
            self,
            "OCI_LAYER_WHITEOUT_SCOPE",
            fixture=canonical.canonicalize(
                {"type": "REGULAR_FILE", "content": "not-empty"}
            ),
            expected_rejection="whiteout must be an empty regular file",
            operation=lambda exact: oci._require_whiteout_not_materialized(
                {
                    **canonical.load_canonical(
                        exact, "whiteout materialization fixture"
                    ),
                    "content": b"not-empty",
                },
                "whiteout materialization fixture",
            ),
        )

        oci._require_not_world_writable(0o644, "mode fixture")
        _ac1_rejection(
            self,
            "OCI_LAYER_WORLD_WRITABLE",
            fixture=b"438",
            expected_rejection="world-writable",
            operation=lambda exact: oci._require_not_world_writable(
                int(exact), "mode fixture"
            ),
        )

        _ac1_rejection(
            self,
            "OCI_LAYER_DUPLICATE_PATH_WITHIN_LAYER",
            fixture=b"/duplicate",
            expected_rejection="duplicate path within one layer",
            operation=lambda exact: oci._reject_duplicate_layer_path(
                exact.decode("utf-8"), {exact.decode("utf-8")}, "duplicate fixture"
            ),
        )

        filesystem = {"/parent": {"type": "REGULAR_FILE"}}
        _ac1_rejection(
            self,
            "OCI_LAYER_NON_DIRECTORY_PARENT",
            fixture=canonical.canonicalize(["parent", "child"]),
            expected_rejection="is not a directory",
            operation=lambda exact: oci._require_directory_ancestors(
                filesystem,
                canonical.load_canonical(exact, "ancestor fixture"),
                "ancestor fixture",
            ),
        )

        entrypoint_mode = int(re.search(r"_([0-7]{4})_", image["verified_layer_filesystem"]["entrypoint"]).group(1), 8)
        profile_mode = int(re.search(r"_([0-7]{4})_", image["verified_layer_filesystem"]["embedded_profile"]).group(1), 8)
        entrypoint = {"type": "REGULAR_FILE", "uid": 0, "gid": 0, "mode": entrypoint_mode}
        oci._require_entrypoint_owner_mode(entrypoint)
        wrong_entrypoint = {**entrypoint, "uid": 1}
        _ac1_rejection(
            self,
            "OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555",
            fixture=canonical.canonicalize(wrong_entrypoint),
            expected_rejection="must be root owned",
            operation=lambda exact: oci._require_entrypoint_owner_mode(
                canonical.load_canonical(exact, "entrypoint fixture")
            ),
        )
        _ac1_rejection(
            self,
            "OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555",
            fixture=canonical.canonicalize(
                {**entrypoint, "mode": entrypoint_mode ^ 1}
            ),
            expected_rejection="mode must be",
            operation=lambda exact: oci._require_entrypoint_owner_mode(
                canonical.load_canonical(exact, "entrypoint fixture")
            ),
        )

        regular_profile = {"type": "REGULAR_FILE", "uid": 0, "gid": 0, "mode": profile_mode}
        _ac1_rejection(
            self,
            "OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH",
            fixture=b"missing embedded profile",
            expected_rejection="profile.*absent",
            operation=lambda _exact: oci._require_embedded_profile_present(None),
        )
        oci._require_embedded_profile_regular(regular_profile)
        _ac1_rejection(
            self,
            "OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH",
            fixture=canonical.canonicalize({**regular_profile, "type": "SYMBOLIC_LINK"}),
            expected_rejection="must be a regular file",
            operation=lambda exact: oci._require_embedded_profile_regular(
                canonical.load_canonical(exact, "profile fixture")
            ),
        )
        oci._require_embedded_profile_owner_mode(regular_profile)
        _ac1_rejection(
            self,
            "OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444",
            fixture=canonical.canonicalize({**regular_profile, "uid": 1000, "gid": 1000}),
            expected_rejection="must be root owned",
            operation=lambda exact: oci._require_embedded_profile_owner_mode(
                canonical.load_canonical(exact, "profile fixture")
            ),
        )
        _ac1_rejection(
            self,
            "OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444",
            fixture=canonical.canonicalize({**regular_profile, "mode": profile_mode ^ 1}),
            expected_rejection="mode must be",
            operation=lambda exact: oci._require_embedded_profile_owner_mode(
                canonical.load_canonical(exact, "profile fixture")
            ),
        )

        identity_module._require_provenance_subject_digest("a" * 64, "a" * 64)
        _ac1_rejection(
            self,
            "OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST",
            fixture=b"f" * 64,
            expected_rejection=r"subject\[0\]\.digest\.sha256",
            operation=lambda exact: identity_module._require_provenance_subject_digest(
                exact.decode("ascii"), "a" * 64
            ),
        )

    def test_ac1_profile_scalar_bounds_have_row_owned_enforcements(self) -> None:
        """Exercise profile bounds, including separate public config objects."""

        release_profile = load_profile()["distribution"]["release_artifact_set"]
        physical = release_profile["ios_artifact_byte_contracts"]["physical"]
        simulator = release_profile["ios_artifact_byte_contracts"]["simulator"]
        image = release_profile["oci_artifact_byte_contract"]

        cases = (
            (
                "IPA_STORED_FILE_MAXIMUM_BYTES",
                physical["stored_file_maximum_bytes"],
                lambda value: archives._require_ipa_stored_file_size(value),
                "stored file exceeds",
            ),
            (
                "IPA_ENTRY_COUNT_MAXIMUM",
                physical["entry_count_maximum"],
                lambda value: archives._require_ipa_entry_count(value),
                "more than",
            ),
            (
                "IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
                physical["uncompressed_total_maximum_bytes"],
                lambda value: archives._require_ipa_total_size(value),
                "total uncompressed size exceeds",
            ),
            (
                "IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
                physical["uncompressed_single_entry_maximum_bytes"],
                lambda value: archives._require_ipa_single_entry_size(value, "ipa fixture"),
                "single-entry uncompressed bound",
            ),
            (
                "SIMULATOR_STORED_FILE_MAXIMUM_BYTES",
                simulator["stored_file_maximum_bytes"],
                lambda value: archives._require_simulator_stored_file_size(value),
                "stored file exceeds",
            ),
            (
                "SIMULATOR_ENTRY_COUNT_MAXIMUM",
                simulator["entry_count_maximum"],
                lambda value: archives._require_simulator_entry_count(value),
                "more than",
            ),
            (
                "SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
                simulator["uncompressed_total_maximum_bytes"],
                lambda value: archives._require_simulator_total_size(value),
                "total uncompressed size exceeds",
            ),
            (
                "SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
                simulator["uncompressed_single_entry_maximum_bytes"],
                lambda value: archives._require_simulator_single_entry_size(value, "simulator fixture"),
                "single-entry bound",
            ),
            (
                "OCI_MANIFEST_MAXIMUM_BYTES",
                image["manifest_maximum_bytes"],
                lambda value: oci._require_manifest_maximum_bytes(value),
                "manifest exceeds",
            ),
            (
                "OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM",
                image["layer_descriptor_cardinality_maximum"],
                lambda value: oci._require_layer_descriptor_cardinality(value),
                "more than",
            ),
            (
                "OCI_LAYER_MAXIMUM_COMPRESSED_BYTES",
                image["layer_maximum_compressed_bytes"],
                lambda value: oci._require_layer_compressed_size(value, "oci layer fixture"),
                "size exceeds",
            ),
            (
                "OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES",
                image["closure_maximum_compressed_bytes"],
                lambda value: oci._require_closure_compressed_size(value),
                "compressed layer closure exceeds",
            ),
            (
                "OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES",
                image["closure_maximum_uncompressed_bytes"],
                lambda value: oci._require_closure_uncompressed_size(value),
                "uncompressed layers exceed",
            ),
        )
        for property_id, maximum, enforce, expected_rejection in cases:
            self.assertIsInstance(maximum, int)
            enforce(maximum)
            fixture = str(maximum + 1).encode("ascii")
            _ac1_rejection(
                self,
                property_id,
                fixture=fixture,
                expected_rejection=expected_rejection,
                operation=lambda exact, check=enforce: check(int(exact)),
            )

        manifest_padding = image["manifest_maximum_bytes"]
        oversized_manifest = b'{"padding":"' + (b"x" * manifest_padding) + b'"}'
        _ac1_rejection(
            self,
            "OCI_MANIFEST_MAXIMUM_BYTES",
            fixture=oversized_manifest,
            expected_rejection="manifest exceeds",
            operation=oci._parse_manifest_after_size_check,
        )

        config_maximum = image["config_maximum_bytes"]
        oversized_config = (
            b'{"padding":"'
            + (b"x" * (config_maximum + 1 - len(b'{"padding":"') - len(b'"}')))
            + b'"}'
        )
        self.assertEqual(len(oversized_config), config_maximum + 1)
        _ac1_rejection(
            self,
            "OCI_CONFIG_MAXIMUM_BYTES",
            fixture=oversized_config,
            expected_rejection="config exceeds",
            operation=lambda exact: oci.validate_image_config(
                exact,
                layer_count=1,
                artifact_id="oci-config-size-fixture",
                source_commit="0" * 40,
                release_version="0.0.0",
                active_local_profile_manifest_sha256="0" * 64,
            ),
        )

        oversized_config_descriptor_manifest = canonical.canonicalize(
            {
                "schemaVersion": image["manifest_schema_version"],
                "mediaType": image["manifest_media_type"],
                "config": {
                    "mediaType": image["config_descriptor_media_type"],
                    "digest": f"sha256:{'0' * 64}",
                    "size": config_maximum + 1,
                },
                "layers": [
                    {
                        "mediaType": image["layer_media_type_allowlist"][0],
                        "digest": f"sha256:{'1' * 64}",
                        "size": 0,
                    }
                ],
            }
        )
        self.assertEqual(len(oversized_config_descriptor_manifest), 399)
        self.assertNotEqual(oversized_config, oversized_config_descriptor_manifest)
        _ac1_rejection(
            self,
            "OCI_CONFIG_MAXIMUM_BYTES",
            fixture=oversized_config_descriptor_manifest,
            expected_rejection="manifest.config.size exceeds",
            operation=oci.validate_image_manifest,
        )

        for property_id, enforce in (
            (
                "IPA_STORED_FILE_MAXIMUM_BYTES",
                publication._require_ipa_stored_object_digest,
            ),
            (
                "SIMULATOR_STORED_FILE_MAXIMUM_BYTES",
                publication._require_simulator_stored_object_digest,
            ),
        ):
            _ac1_rejection(
                self,
                property_id,
                fixture=b"stored artifact octets",
                expected_rejection="remote object response digest",
                operation=lambda exact, check=enforce: check(exact, "f" * 64),
            )

        ratio = physical["compression_ratio_maximum"]
        archives._require_ipa_compression_ratio(ratio, 1, "ipa fixture")
        _ac1_rejection(
            self,
            "IPA_COMPRESSION_RATIO_MAXIMUM",
            fixture=str(ratio + 1).encode("ascii"),
            expected_rejection="compression ratio exceeds",
            operation=lambda exact: archives._require_ipa_compression_ratio(
                int(exact), 1, "ipa fixture"
            ),
        )

        ipa_path_maximum = physical["path_utf8_maximum_bytes"]
        ipa_component_maximum = physical["path_component_utf8_maximum_bytes"]
        ipa_depth_maximum = physical["path_depth_maximum"]
        simulator_component_maximum = simulator[
            "path_component_utf8_maximum_bytes"
        ]
        simulator_depth_maximum = simulator["path_depth_maximum"]
        chain_maximum = physical["symlink_chain_depth_maximum"]
        self.assertEqual(chain_maximum, simulator["symlink_chain_depth_maximum"])

        exact_components = ["a" * 204] * 5
        exact_ipa_path = "/".join(exact_components)
        self.assertEqual(len(exact_ipa_path.encode("utf-8")), ipa_path_maximum)
        archives._require_ipa_path_maximum(exact_ipa_path, "ipa path fixture")
        oversized_path = exact_ipa_path + "b"
        _ac1_rejection(
            self,
            "IPA_PATH_UTF8_MAXIMUM_BYTES",
            fixture=oversized_path.encode("utf-8"),
            expected_rejection="path exceeds",
            operation=lambda exact: archives._require_ipa_path_maximum(
                exact.decode("utf-8"), "ipa path fixture"
            ),
        )

        path_cases = (
            (
                "IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
                ipa_component_maximum,
                archives._require_ipa_path_component_maximum,
                "path component exceeds",
            ),
            (
                "IPA_PATH_DEPTH_MAXIMUM",
                ipa_depth_maximum,
                archives._require_ipa_path_depth,
                "path depth exceeds",
            ),
            (
                "SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
                simulator_component_maximum,
                archives._require_simulator_path_component_maximum,
                "path component exceeds",
            ),
            (
                "SIMULATOR_PATH_DEPTH_MAXIMUM",
                simulator_depth_maximum,
                archives._require_simulator_path_depth,
                "path depth exceeds",
            ),
        )
        for property_id, maximum, enforce, rejection in path_cases:
            if "COMPONENT" in property_id:
                enforce(["a" * maximum], "archive path fixture")
                parts = ["a" * (maximum + 1)]
            else:
                enforce(["a"] * maximum, "archive path fixture")
                parts = ["a"] * (maximum + 1)
            fixture = "/".join(parts).encode("utf-8")
            _ac1_rejection(
                self,
                property_id,
                fixture=fixture,
                expected_rejection=rejection,
                operation=lambda exact, check=enforce: check(
                    exact.decode("utf-8").split("/"), "archive path fixture"
                ),
            )

        for property_id, enforce in (
            (
                "IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM",
                archives._require_ipa_symlink_chain_depth,
            ),
            (
                "SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM",
                archives._require_simulator_symlink_chain_depth,
            ),
        ):
            enforce(chain_maximum, "archive chain fixture")
            _ac1_rejection(
                self,
                property_id,
                fixture=str(chain_maximum + 1).encode("ascii"),
                expected_rejection="symbolic-link chain exceeds",
                operation=lambda exact, check=enforce: check(
                    int(exact), "archive chain fixture"
                ),
            )

    def test_ac1_manifest_and_closure_structure_enforcements(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = (
            self._oci_closure_fixture()
        )
        oci.validate_image_manifest(manifest_raw)
        self._validate_oci_fixture(manifest_raw, config_raw, layers)

        empty_layers = canonical.load_canonical(
            manifest_raw, "empty layer-list fixture"
        )
        empty_layers["layers"] = []
        _ac1_rejection(
            self,
            "OCI_LAYER_LIST_NONEMPTY",
            fixture=canonical.canonicalize(empty_layers),
            expected_rejection="at least one descriptor",
            operation=oci.validate_image_manifest,
        )

        duplicate_layer = canonical.load_canonical(
            manifest_raw, "duplicate layer digest fixture"
        )
        duplicate_layer["layers"].append(copy.deepcopy(duplicate_layer["layers"][0]))
        _ac1_rejection(
            self,
            "OCI_LAYER_DIGEST_UNIQUE",
            fixture=canonical.canonicalize(duplicate_layer),
            expected_rejection="descriptor digest repeats",
            operation=oci.validate_image_manifest,
        )

        for member, value in (
            ("mutableTag", "latest"),
            ("urls", ["https://registry.invalid/mutable"]),
            ("data", "aW5saW5l"),
        ):
            extra_descriptor_member = canonical.load_canonical(
                manifest_raw, "descriptor member fixture"
            )
            extra_descriptor_member["config"][member] = value
            _ac1_rejection(
                self,
                "OCI_DESCRIPTOR_EXACT_FIELDS",
                fixture=canonical.canonicalize(extra_descriptor_member),
                expected_rejection="descriptor members are not the supported set",
                operation=oci.validate_image_manifest,
            )

        for invalid_size in (-1, True, "1"):
            _ac1_rejection(
                self,
                "OCI_DESCRIPTOR_NONNEGATIVE_SIZE",
                fixture=canonical.canonicalize(invalid_size),
                expected_rejection="expected a non-negative integer",
                operation=lambda exact: oci._require_nonnegative_descriptor_size(
                    canonical.parse_strict(exact, "descriptor size fixture"),
                    "oci manifest.config",
                ),
            )

        extra_digest = "sha256:" + "f" * 64
        _ac1_rejection(
            self,
            "OCI_CLOSURE_LAYER_SET_EXACT",
            fixture=b"unreferenced extra layer blob",
            expected_rejection="supplied layer digest set does not equal",
            operation=lambda exact: self._validate_oci_fixture(
                manifest_raw,
                config_raw,
                {**layers, extra_digest: exact},
            ),
        )

    def test_ac1_cosign_signature_verification_is_not_subject_only(self) -> None:
        manifest, config, layers, profile, source_commit = self._oci_closure_fixture()
        digest = hashlib.sha256(manifest).hexdigest()
        provenance = canonical.load_canonical(
            read("provenance-statement.jcs.json"), "cosign signature fixture"
        )
        provenance["subject"][0]["digest"]["sha256"] = digest
        provenance_raw = canonical.canonicalize(provenance)
        valid_dsse = _dsse_envelope(provenance_raw)
        genesis = canonical.load_canonical(
            read("manifest-genesis.jcs.json"), "cosign signature manifest"
        )
        arguments = {
            "config_raw": config,
            "layer_blobs_by_digest": layers,
            "active_local_profile_manifest_bytes": profile,
            "cosign_public_key_spki_der": _fixture_p256_spki(
                "provenance fixture"
            ),
            "provenance_payload_raw": provenance_raw,
            "artifact_id": "oci-wallet-provider",
            "artifact_digest": digest,
            "source_commit": source_commit,
            "release_version": "1.0.0",
            "implementation_lock_index_digest": genesis[
                "implementation_lock_index_digest"
            ],
        }
        oci.validate_signed_image_closure(
            manifest, cosign_dsse_raw=valid_dsse, **arguments
        )
        _ac1_rejection(
            self,
            "OCI_COSIGN_DSSE_SIGNATURE",
            fixture=b"",
            expected_rejection="signature is required",
            operation=lambda exact: oci.validate_signed_image_closure(
                manifest, cosign_dsse_raw=exact, **arguments
            ),
        )
        forged = canonical.load_canonical(valid_dsse, "forged cosign signature")
        forged["signatures"][0]["sig"] = _b64url(b"\0" * 64)
        forged_raw = canonical.canonicalize(forged)
        _ac1_rejection(
            self,
            "OCI_COSIGN_DSSE_SIGNATURE",
            fixture=forged_raw,
            expected_rejection="signature|verification",
            operation=lambda exact: oci.validate_signed_image_closure(
                manifest, cosign_dsse_raw=exact, **arguments
            ),
        )
        unrelated_key = _fixture_p256_spki("unrelated cosign verifier key")
        _ac1_rejection(
            self,
            "OCI_COSIGN_DSSE_SIGNATURE",
            fixture=unrelated_key,
            expected_rejection="signature|verification",
            operation=lambda exact: oci.validate_signed_image_closure(
                manifest,
                cosign_dsse_raw=valid_dsse,
                **{**arguments, "cosign_public_key_spki_der": exact},
            ),
        )

    def test_owner_lock_table_equals_the_profile(self) -> None:
        expected = load_profile()["distribution"]["implementation_lock_closure"]
        self.assertEqual(list(lock_index.REQUIRED_OWNER_LOCKS), expected["required_owner_locks"])
        self.assertEqual(
            list(lock_index.E2E_LOCK_INDEX.owner_locks), expected["required_owner_locks"]
        )
        self.assertEqual(
            list(lock_index.OWNER_LOCK_ROW_EXACT_FIELDS),
            expected["required_owner_lock_row_exact_fields"],
        )
        self.assertEqual(
            lock_index.FIXED_ROW_COUNT,
            expected["required_fixed_index_row_count_before_native_lock_deduplication"],
        )
        self.assertEqual(lock_index.INDEX_PATH, expected["release_lock_index_path"])
        self.assertEqual(lock_index.INDEX_OWNER_TASK, expected["release_lock_index_owner"])
        self.assertEqual(list(lock_index.LOCK_KINDS), expected["release_lock_index_lock_kind_allowlist"])

    def test_the_fixed_index_row_formula_is_profile_conditional(self) -> None:
        for profile, manifests, expected in (
            (lock_index.E2E_LOCK_INDEX, 38, 53),
            (lock_index.FULL_LOCK_INDEX, 39, 52),
        ):
            with self.subTest(profile=profile.profile_id):
                lock_index.check_owner_lock_table(profile)
                paths = [
                    f"services/component-{index:02d}/COMPONENT.yaml" for index in range(manifests)
                ]
                rows = lock_index.fixed_rows(paths, profile)
                self.assertEqual(len(rows), expected)
                self.assertEqual(len({path for path, _ in rows}), expected)
                with self.assertRaises(CanonicalError):
                    lock_index.fixed_rows(paths[:-1], profile)
        # The same component manifest count under the inherited seven-owner
        # shape would be 54 rows, which is the canonical conditional clause.
        self.assertEqual(lock_index.FULL_INHERITED_SEVEN_OWNER_ROW_COUNT, 54)


    def test_full_owner_lock_table_is_derived_from_dec_030_and_the_full_profile(self) -> None:
        """AC5: prove the FULL branch from the canonical delta and DEC-030."""

        delta = load_full_profile()["component_registry_delta"]
        profile = lock_index.FULL_LOCK_INDEX
        parent = {row["path"]: row for row in lock_index.REQUIRED_OWNER_LOCKS}

        # Every applicable FULL owner lock is at its INHERITED owner path.
        for row in profile.owner_locks:
            with self.subTest(path=row["path"]):
                self.assertIn(row["path"], parent)
                self.assertEqual(set(row), set(lock_index.FULL_OWNER_LOCK_ROW_EXACT_FIELDS))

        # Apple development signing is the one not-applicable input, and
        # DEC-030 clause 6 is the reason: the iOS ceiling is web rendering
        # over IOSWalletCore with no simulator, archive, device or platform
        # claim, so there is no Apple-signed output to qualify.
        self.assertEqual(len(profile.not_applicable_owner_locks), 1)
        apple = profile.not_applicable_owner_locks[0]
        self.assertEqual(
            apple["path"],
            "integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json",
        )
        self.assertEqual(apple["applicability"], "NOT_APPLICABLE")
        self.assertTrue(apple["missing_input"])
        ios_delta = load_full_profile()["ios_delta"]
        self.assertEqual(ios_delta["ceiling"], "SWIFTUI_SCREEN_WEB_RENDERING_OVER_IOSWalletCore")
        self.assertEqual(
            ios_delta["native_simulator_archive_device_or_platform_claim"], "PROHIBITED"
        )
        decision = (REPOSITORY_ROOT / "docs/governance/decisions/DEC-030.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("IOSWalletCore", decision)

        # The applicable set is six owner locks plus their six schemas, the
        # one common component schema and the 39 effective manifests.
        self.assertEqual(len(profile.owner_locks), 6)
        self.assertEqual(
            profile.component_manifest_count, delta["effective_cardinality"]["total"]
        )
        self.assertEqual(profile.fixed_row_count, 52)
        self.assertEqual(
            delta["when_inherited_seven_owner_lock_index_applies"][
                "required_fixed_index_row_count_before_native_lock_deduplication"
            ],
            lock_index.FULL_INHERITED_SEVEN_OWNER_ROW_COUNT,
        )

        # Byte-identical inherited schemas for four rows; the two DEC-030
        # variants for Android qualification and the release run context.
        inherited = {
            row["path"]: row["schema_path"]
            for row in profile.owner_locks
            if parent[row["path"]]["schema_path"] == row["schema_path"]
        }
        self.assertEqual(
            sorted(inherited),
            sorted(
                [
                    "infra/key-management/locks/synthetic-key-provider-v1.lock.json",
                    "infra/platform/local/locks/synthetic-run-transport-v1.lock.json",
                    "scripts/build/toolchains.lock.json",
                    "scripts/release/supply-chain/trivy-trust-lock.json",
                ]
            ),
        )
        variants = {
            row["path"]: row["schema_path"]
            for row in profile.owner_locks
            if row["path"] not in inherited
        }
        self.assertEqual(
            variants,
            {
                "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json":
                    "packages/contracts/generated/implementation-locks/synthetic-release-run-context-full-v1.schema.json",
                "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json":
                    "packages/contracts/generated/implementation-locks/android-qualification-full-v1.schema.json",
            },
        )

        # The shared transport schema carries BGOW-001.144's CoreDNS member.
        transport_schema = json.loads(
            (
                REPOSITORY_ROOT
                / "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"
            ).read_text(encoding="utf-8")
        )
        self.assertIn("coredns_image_manifest_sha256", transport_schema["properties"])

        # producer_task is the paired schema's owner_task; release acceptance
        # is bound separately and may name more than one task.
        for row in profile.owner_locks:
            with self.subTest(path=row["path"]):
                schema = json.loads(
                    (REPOSITORY_ROOT / row["schema_path"]).read_text(encoding="utf-8")
                )
                self.assertEqual(
                    schema["properties"]["owner_task"]["const"], row["producer_task"]
                )
        self.assertEqual(
            profile.acceptance_tasks,
            {
                "infra/key-management/locks/synthetic-key-provider-v1.lock.json": ("BGOW-001.85",),
                "infra/platform/local/locks/synthetic-run-transport-v1.lock.json": ("BGOW-001.85",),
                "scripts/build/toolchains.lock.json": ("BGOW-001.02", "BGOW-001.82"),
                "scripts/release/supply-chain/trivy-trust-lock.json": ("BGOW-001.149",),
                "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json": (
                    "BGOW-001.142",
                ),
                "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json": (
                    "BGOW-001.128",
                ),
            },
        )

    def test_a_full_owner_row_claiming_a_foreign_producer_is_refused(self) -> None:
        row = dict(lock_index.FULL_LOCK_INDEX.owner_locks[0])
        row["producer_task"] = "BGOW-001.99"
        with self.assertRaisesRegex(CanonicalError, "OWNER_PRODUCER_TASK_MISMATCH"):
            lock_index.validate_owner_lock_contents(REPOSITORY_ROOT, row)

    def test_the_apple_row_absence_rejects_no_full_index(self) -> None:
        apple = lock_index.FULL_LOCK_INDEX.not_applicable_owner_locks[0]["path"]
        self.assertFalse((REPOSITORY_ROOT / apple).exists())
        self.assertNotIn(
            apple, {row["path"] for row in lock_index.FULL_LOCK_INDEX.owner_locks}
        )
        paths = [f"services/component-{index:02d}/COMPONENT.yaml" for index in range(39)]
        rows = lock_index.fixed_rows(paths, lock_index.FULL_LOCK_INDEX)
        self.assertNotIn(apple, {path for path, _ in rows})
        self.assertEqual(len(rows), 52)

    def test_the_lock_index_instance_is_not_written_by_this_task(self) -> None:
        self.assertFalse((REPOSITORY_ROOT / lock_index.INDEX_PATH).exists())

    def test_lock_index_paths_kinds_and_digests_are_derived_from_repository_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._materialize_index_repository(root)
            profile = lock_index.SELECTED_LOCK_INDEX
            with self.assertRaisesRegex(CanonicalError, "OWNER_SCHEMA_REJECTED"):
                lock_index.expected_repository_rows(root, profile)

            # This fixture deliberately contains {} owner-lock stand-ins so
            # its independent path/kind/digest assertions can stay structural.
            # Public admission above must refuse those bytes even without HEAD;
            # isolate content admission only after proving that refusal.
            with mock.patch.object(
                lock_index, "validate_owner_lock_contents", return_value={}
            ):
                rows = lock_index.expected_repository_rows(root, profile)
            self.assertEqual(
                len([row for row in rows if row["lock_kind"] != "NATIVE_LOCK"]),
                profile.fixed_row_count,
            )
            value = {
                "schema_version": 1,
                "profile_id": profile.profile_id,
                "execution_overlay": profile.execution_overlay,
                "versions_lock_sha256": canonical.sha256_hex(
                    (root / "baseline/versions.lock").read_bytes()
                ),
                "locks": rows,
            }
            raw = canonical.canonicalize(value)
            with mock.patch.object(
                lock_index, "validate_owner_lock_contents", return_value={}
            ):
                lock_index.validate_lock_index(raw, repository_root=root, profile=profile)

            forged = copy.deepcopy(value)
            manifest = next(
                row for row in forged["locks"] if row["lock_kind"] == "COMPONENT_MANIFEST"
            )
            manifest["sha256"] = "f" * 64
            with mock.patch.object(
                lock_index, "validate_owner_lock_contents", return_value={}
            ), self.assertRaises(CanonicalError) as raised:
                lock_index.validate_lock_index(
                    canonical.canonicalize(forged), repository_root=root, profile=profile
                )
            self.assertIn("repository discovery", str(raised.exception))

    @covers_abuse_cases("OCI_CONFIG_VALUE_DRIFT")
    def test_oci_manifest_and_config_positive_and_negatives(self) -> None:
        manifest = {
            "schemaVersion": 2,
            "mediaType": oci.MANIFEST_MEDIA_TYPE,
            "config": {"mediaType": oci.CONFIG_MEDIA_TYPE, "digest": "sha256:" + "a" * 64, "size": 1024},
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": "sha256:" + "b" * 64,
                    "size": 2048,
                }
            ],
        }
        oci.validate_image_manifest(canonical.canonicalize(manifest))
        for member, value in (
            ("artifactType", "application/vnd.example"),
            ("subject", {"mediaType": oci.MANIFEST_MEDIA_TYPE, "digest": "sha256:" + "c" * 64, "size": 1}),
            ("manifests", []),
        ):
            spoiled = dict(manifest)
            spoiled[member] = value
            with self.assertRaises(CanonicalError, msg=member) as raised:
                oci.validate_image_manifest(canonical.canonicalize(spoiled))
            self.assertIn("prohibited", str(raised.exception))
        foreign = json.loads(json.dumps(manifest))
        foreign["layers"][0]["urls"] = ["https://example.test/blob"]
        with self.assertRaises(CanonicalError):
            oci.validate_image_manifest(canonical.canonicalize(foreign))

        config = {
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "65532:65532",
                "Env": [],
                "Entrypoint": ["/opt/bgow/bin/entrypoint"],
                "Cmd": [],
                "WorkingDir": "/opt/bgow",
                "Labels": {
                    "org.opencontainers.image.revision": "1f2e3d4c5b6a798807162534435261708f9e0d1c",
                    "org.opencontainers.image.version": "1.0.0",
                    "bg.open-wallet.artifact-id": "oci-wallet-provider",
                    "bg.open-wallet.active-local-profile-manifest-sha256": "e" * 64,
                },
            },
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "d" * 64]},
            "history": [],
        }
        kwargs = dict(
            layer_count=1,
            artifact_id="oci-wallet-provider",
            source_commit="1f2e3d4c5b6a798807162534435261708f9e0d1c",
            release_version="1.0.0",
            active_local_profile_manifest_sha256="e" * 64,
        )
        oci.validate_image_config(canonical.canonicalize(config), **kwargs)
        oci.validate_image_config_semantics(canonical.canonicalize(config))
        for mutation in (
            {"created": "2026-08-01T00:00:00Z"},
            {"history": [{"created_by": "RUN true"}]},
        ):
            spoiled = json.loads(json.dumps(config))
            spoiled.update(mutation)
            _mapped_rejection(
                self,
                "OCI_CONFIG_VALUE_DRIFT",
                fixture=canonical.canonicalize(spoiled),
                expected_rejection="exact fields mismatch|history",
                operation=lambda exact: oci.validate_image_config(exact, **kwargs),
            )
        non_root = json.loads(json.dumps(config))
        non_root["config"]["User"] = "0:0"
        with self.assertRaises(CanonicalError):
            oci.validate_image_config(canonical.canonicalize(non_root), **kwargs)
        with self.assertRaises(CanonicalError):
            oci.validate_image_config_semantics(canonical.canonicalize(non_root))

        exact_mutations = (
            ("architecture", ("architecture",), "arm64"),
            ("os", ("os",), "windows"),
            ("user", ("config", "User"), "1000:1000"),
            ("entrypoint", ("config", "Entrypoint"), ["/bin/other"]),
            ("workdir", ("config", "WorkingDir"), "/tmp"),
            (
                "revision label",
                ("config", "Labels", "org.opencontainers.image.revision"),
                "2" * 40,
            ),
            (
                "version label",
                ("config", "Labels", "org.opencontainers.image.version"),
                "2.0.0",
            ),
            (
                "artifact label",
                ("config", "Labels", "bg.open-wallet.artifact-id"),
                "oci-key-broker",
            ),
            (
                "profile label",
                (
                    "config",
                    "Labels",
                    "bg.open-wallet.active-local-profile-manifest-sha256",
                ),
                "f" * 64,
            ),
        )
        for name, path, replacement in exact_mutations:
            spoiled = copy.deepcopy(config)
            target = spoiled
            for component in path[:-1]:
                target = target[component]
            target[path[-1]] = replacement
            with self.subTest(property=name), self.assertRaises(CanonicalError):
                oci.validate_image_config(canonical.canonicalize(spoiled), **kwargs)

    @covers_abuse_cases("OCI_MANIFEST_MEDIA_TYPE_SUBSTITUTION")
    def test_oci_closure_requires_the_exact_manifest_media_type(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        self._validate_oci_fixture(manifest_raw, config_raw, layers)
        manifest = canonical.load_canonical(manifest_raw, "manifest media type fixture")
        manifest["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
        spoiled = canonical.canonicalize(manifest)
        expected = (
            "oci manifest.mediaType: expected exactly "
            "'application/vnd.oci.image.manifest.v1+json', got "
            "'application/vnd.docker.distribution.manifest.v2+json'"
        )
        _mapped_rejection(
            self,
            "OCI_MANIFEST_MEDIA_TYPE_SUBSTITUTION",
            ac1_property="OCI_MANIFEST_MEDIA_TYPE",
            fixture=spoiled,
            expected_rejection=re.escape(expected) + r"\Z",
            operation=lambda exact: self._validate_oci_fixture(
                exact, config_raw, layers
            ),
        )

    @covers_abuse_cases("OCI_MANIFEST_SCHEMA_VERSION_SUBSTITUTION")
    def test_oci_closure_requires_manifest_schema_version_two(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        self._validate_oci_fixture(manifest_raw, config_raw, layers)
        manifest = canonical.load_canonical(manifest_raw, "schema version fixture")
        manifest["schemaVersion"] = 1
        spoiled = canonical.canonicalize(manifest)
        expected = "oci manifest.schemaVersion: expected exactly 2, got 1"
        _mapped_rejection(
            self,
            "OCI_MANIFEST_SCHEMA_VERSION_SUBSTITUTION",
            ac1_property="OCI_MANIFEST_SCHEMA_VERSION",
            fixture=spoiled,
            expected_rejection=re.escape(expected) + r"\Z",
            operation=lambda exact: self._validate_oci_fixture(
                exact, config_raw, layers
            ),
        )

    @covers_abuse_cases("OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE_SUBSTITUTION")
    def test_oci_closure_requires_the_exact_config_descriptor_media_type(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        self._validate_oci_fixture(manifest_raw, config_raw, layers)
        manifest = canonical.load_canonical(manifest_raw, "config media type fixture")
        manifest["config"]["mediaType"] = "application/vnd.oci.image.layer.v1.tar"
        spoiled = canonical.canonicalize(manifest)
        expected = (
            "oci manifest.config.mediaType: expected exactly "
            "'application/vnd.oci.image.config.v1+json', got "
            "'application/vnd.oci.image.layer.v1.tar'"
        )
        _mapped_rejection(
            self,
            "OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE_SUBSTITUTION",
            ac1_property="OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE",
            fixture=spoiled,
            expected_rejection=re.escape(expected) + r"\Z",
            operation=lambda exact: self._validate_oci_fixture(
                exact, config_raw, layers
            ),
        )

    @covers_abuse_cases("OCI_ROOTFS_TYPE_SUBSTITUTION")
    def test_oci_closure_requires_rootfs_type_layers(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        self._validate_oci_fixture(manifest_raw, config_raw, layers)
        config = canonical.load_canonical(config_raw, "rootfs type fixture")
        config["rootfs"]["type"] = "not-layers"
        spoiled_config_raw = canonical.canonicalize(config)
        manifest = canonical.load_canonical(manifest_raw, "rootfs type manifest fixture")
        manifest["config"]["digest"] = "sha256:" + hashlib.sha256(
            spoiled_config_raw
        ).hexdigest()
        manifest["config"]["size"] = len(spoiled_config_raw)
        spoiled_manifest_raw = canonical.canonicalize(manifest)
        expected = (
            "oci config.rootfs.type: expected exactly 'layers', got 'not-layers'"
        )
        _mapped_rejection(
            self,
            "OCI_ROOTFS_TYPE_SUBSTITUTION",
            ac1_property="OCI_ROOTFS_TYPE_LAYERS",
            fixture=spoiled_manifest_raw,
            expected_rejection=re.escape(expected) + r"\Z",
            operation=lambda exact: self._validate_oci_fixture(
                exact, spoiled_config_raw, layers
            ),
        )

    @covers_abuse_cases("OCI_COSIGN_SUBJECT_MANIFEST_SUBSTITUTION")
    def test_cosign_subject_digest_is_bound_to_exact_manifest_bytes(self) -> None:
        manifest_a, config_a, layers_a, profile_bytes, source_commit = (
            self._oci_closure_fixture(
                entrypoint_bytes=b"#!/bin/sh\necho image-a\n"
            )
        )
        manifest_b, config_b, layers_b, _profile_b, _source_b = (
            self._oci_closure_fixture(
                entrypoint_bytes=b"#!/bin/sh\necho image-b\n"
            )
        )
        # The expected values come from stdlib hashlib, independently of the
        # release canonical module used by the enforcement under test.
        digest_a = hashlib.sha256(manifest_a).hexdigest()
        digest_b = hashlib.sha256(manifest_b).hexdigest()
        self.assertNotEqual(digest_a, digest_b)

        provenance = canonical.load_canonical(
            read("provenance-statement.jcs.json"), "cosign substitution provenance"
        )
        provenance["subject"][0]["digest"]["sha256"] = digest_b
        provenance_raw = canonical.canonicalize(provenance)
        dsse_raw = _dsse_envelope(provenance_raw)
        genesis = canonical.load_canonical(
            read("manifest-genesis.jcs.json"), "cosign substitution manifest"
        )
        signed_arguments = {
            "active_local_profile_manifest_bytes": profile_bytes,
            "cosign_dsse_raw": dsse_raw,
            "cosign_public_key_spki_der": _fixture_p256_spki(
                "provenance fixture"
            ),
            "provenance_payload_raw": provenance_raw,
            "artifact_id": "oci-wallet-provider",
            "artifact_digest": digest_b,
            "source_commit": source_commit,
            "release_version": "1.0.0",
            "implementation_lock_index_digest": genesis[
                "implementation_lock_index_digest"
            ],
        }
        # Paired control: B's exact manifest bytes are admitted with B's
        # independently hashed digest and correctly signed provenance.
        oci.validate_signed_image_closure(
            manifest_b,
            config_raw=config_b,
            layer_blobs_by_digest=layers_b,
            **signed_arguments,
        )

        expected = (
            "oci artifact digest from exact top-level manifest bytes: expected "
            f"exactly {digest_a!r}, got {digest_b!r}"
        )
        _mapped_rejection(
            self,
            "OCI_COSIGN_SUBJECT_MANIFEST_SUBSTITUTION",
            fixture=manifest_a,
            expected_rejection=re.escape(expected) + r"\Z",
            operation=lambda exact: oci.validate_signed_image_closure(
                exact,
                config_raw=config_a,
                layer_blobs_by_digest=layers_a,
                **signed_arguments,
            ),
        )

        subject_arguments = {
            **signed_arguments,
            "artifact_digest": digest_a,
        }
        _ac1_rejection(
            self,
            "OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST",
            fixture=manifest_a,
            expected_rejection=r"subject\[0\]\.digest\.sha256",
            operation=lambda exact: oci.validate_signed_image_closure(
                exact,
                config_raw=config_a,
                layer_blobs_by_digest=layers_a,
                **subject_arguments,
            ),
        )

    def test_oci_layer_descriptor_digest_is_recomputed_from_exact_layer_bytes(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        manifest = canonical.load_canonical(manifest_raw, "layer digest fixture")
        descriptor = manifest["layers"][0]
        layer = next(iter(layers.values()))
        wrong_digest = "sha256:" + "f" * 64
        self.assertNotEqual(wrong_digest, "sha256:" + canonical.sha256_hex(layer))
        descriptor["digest"] = wrong_digest
        with self.assertRaisesRegex(
            CanonicalError, r"oci manifest\.layers\[0\]\.digest"
        ):
            self._validate_oci_fixture(
                canonical.canonicalize(manifest),
                config_raw,
                {wrong_digest: layer},
            )

    def test_oci_diff_id_is_recomputed_from_exact_uncompressed_layer_bytes(self) -> None:
        manifest_raw, config_raw, layers, _profile, _source = self._oci_closure_fixture()
        config = canonical.load_canonical(config_raw, "diff ID fixture")
        config["rootfs"]["diff_ids"][0] = "sha256:" + "f" * 64
        spoiled_config_raw = canonical.canonicalize(config)
        manifest = canonical.load_canonical(manifest_raw, "diff ID manifest fixture")
        manifest["config"]["digest"] = "sha256:" + canonical.sha256_hex(
            spoiled_config_raw
        )
        manifest["config"]["size"] = len(spoiled_config_raw)
        with self.assertRaisesRegex(
            CanonicalError, r"oci config\.rootfs\.diff_ids\[0\]"
        ):
            self._validate_oci_fixture(
                canonical.canonicalize(manifest), spoiled_config_raw, layers
            )

    def test_oci_entrypoint_and_profile_modes_are_exact(self) -> None:
        cases = (
            (0o554, 0o444, "layer filesystem entrypoint: mode must be 0555"),
            (0o555, 0o440, "layer filesystem profile: mode must be 0444"),
        )
        for entrypoint_mode, profile_mode, expected in cases:
            with self.subTest(expected=expected):
                manifest_raw, config_raw, layers, _profile, _source = (
                    self._oci_closure_fixture(
                        entrypoint_mode=entrypoint_mode, profile_mode=profile_mode
                    )
                )
                with self.assertRaisesRegex(CanonicalError, expected):
                    self._validate_oci_fixture(manifest_raw, config_raw, layers)

    @covers_abuse_cases("OCI_EMBEDDED_PROFILE_DIGEST_SUBSTITUTION")
    def test_default_oci_closure_binds_the_embedded_profile_digest(self) -> None:
        valid_manifest, valid_config, valid_layers, valid_profile, valid_source = (
            self._oci_closure_fixture()
        )
        oci.validate_image_closure(
            valid_manifest,
            config_raw=valid_config,
            layer_blobs_by_digest=valid_layers,
            artifact_id="oci-wallet-provider",
            source_commit=valid_source,
            release_version="1.0.0",
            active_local_profile_manifest_sha256=canonical.sha256_hex(
                valid_profile
            ),
        )
        manifest_raw, config_raw, layers, expected_profile, source_commit = (
            self._oci_closure_fixture(
                embedded_profile_bytes=b'{"profile":"different"}'
            )
        )
        _mapped_rejection(
            self,
            "OCI_EMBEDDED_PROFILE_DIGEST_SUBSTITUTION",
            ac1_property="OCI_EMBEDDED_PROFILE_DIGEST",
            fixture=manifest_raw,
            expected_rejection="layer filesystem embedded profile digest",
            operation=lambda exact: oci.validate_image_closure(
                exact,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=canonical.sha256_hex(
                    expected_profile
                ),
            ),
        )

    @covers_abuse_cases("OCI_PRIVILEGED_MODE")
    def test_oci_layer_rejects_setid_and_sticky_mode_bits(self) -> None:
        privileged = _ustar(
            [{"path": "unsafe-mode", "mode": 0o7755, "content": b"payload"}]
        )
        _mapped_rejection(
            self,
            "OCI_PRIVILEGED_MODE",
            ac1_property="OCI_LAYER_UNPRIVILEGED_MODE",
            fixture=privileged,
            expected_rejection="setuid, setgid or sticky bits are prohibited",
            operation=lambda exact: oci.validate_layer_archive(
                exact, media_type="application/vnd.oci.image.layer.v1.tar"
            ),
        )
        for mode in (0o4755, 0o2755, 0o1755):
            fixture = str(mode).encode("ascii")
            operation = lambda exact: oci._require_unprivileged_mode(
                int(exact), "oci layer mode fixture"
            )
            _ac1_rejection(
                self,
                "OCI_LAYER_UNPRIVILEGED_MODE",
                fixture=fixture,
                expected_rejection="setuid, setgid or sticky bits are prohibited",
                operation=operation,
            )

    @covers_abuse_cases("OCI_SPECIAL_FILE_TYPE")
    def test_oci_layer_rejects_devices_fifos_and_hard_links(self) -> None:
        expected = "device, FIFO, socket and hard-link entries are prohibited"
        hard_link = _ustar(
            [{"path": "hard-link", "type": tarfile.LNKTYPE, "linkname": "target"}]
        )
        _mapped_rejection(
            self,
            "OCI_SPECIAL_FILE_TYPE",
            ac1_property="OCI_LAYER_SAFE_ENTRY_TYPE",
            fixture=hard_link,
            expected_rejection=expected,
            operation=lambda exact: oci.validate_layer_archive(
                exact, media_type="application/vnd.oci.image.layer.v1.tar"
            ),
        )
        for entry_type in ("BLOCK_DEVICE", "CHARACTER_DEVICE", "FIFO", "SOCKET"):
            _ac1_rejection(
                self,
                "OCI_LAYER_SAFE_ENTRY_TYPE",
                fixture=entry_type.encode("ascii"),
                expected_rejection=expected,
                operation=lambda exact: oci._require_safe_entry_type(
                    exact.decode("ascii"), "oci layer type fixture"
                ),
            )

    def test_oci_whiteouts_require_the_full_standard_entry_shape(self) -> None:
        standard_whiteouts = (
            {"path": "root/.wh.victim", "mode": 0o600},
            {"path": "root/.wh..wh..opq", "mode": 0o600},
        )
        for row in standard_whiteouts:
            with self.subTest(standard=row["path"]):
                oci.validate_layer_archive(
                    _ustar([row]),
                    media_type="application/vnd.oci.image.layer.v1.tar",
                )

        malformed = (
            (
                {"path": "root/.wh.victim", "type": tarfile.CHRTYPE},
                "device, FIFO",
            ),
            (
                {"path": "root/.wh.victim", "type": tarfile.BLKTYPE},
                "device, FIFO",
            ),
            (
                {"path": "root/.wh.victim", "type": tarfile.FIFOTYPE},
                "device, FIFO",
            ),
            (
                {
                    "path": "root/.wh.victim",
                    "type": tarfile.SYMTYPE,
                    "linkname": "victim",
                },
                "whiteout must be an empty regular file",
            ),
            (
                {"path": "root/.wh.victim", "type": tarfile.DIRTYPE},
                "whiteout must be an empty regular file",
            ),
            (
                {"path": "root/.wh.victim", "content": b"not-empty"},
                "whiteout must be an empty regular file",
            ),
            ({"path": "root/.wh.victim", "mode": 0o666}, "world-writable"),
            ({"path": "root/.wh.victim", "mode": 0o4644}, "setuid, setgid or sticky"),
        )
        for row, expected in malformed:
            with self.subTest(row=row), self.assertRaisesRegex(
                CanonicalError, expected
            ):
                oci.validate_layer_archive(
                    _ustar([row]),
                    media_type="application/vnd.oci.image.layer.v1.tar",
                )

    def test_oci_directory_whiteout_removes_descendants_and_is_rejected_by_closure(self) -> None:
        profile_bytes = b'{"profile":"fixture"}'
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        profile_digest = canonical.sha256_hex(profile_bytes)
        base_uncompressed = _ustar(
            [
                {
                    "path": "opt/bgow/bin/entrypoint",
                    "mode": 0o555,
                    "content": b"#!/bin/sh\n",
                },
                {
                    "path": "opt/bgow/bin2/sibling",
                    "mode": 0o444,
                    "content": b"keep",
                },
                {
                    "path": "opt/bgow/profile/active-local-profile-manifest.json",
                    "mode": 0o444,
                    "content": profile_bytes,
                },
            ]
        )
        base_layer = gzip.compress(base_uncompressed, mtime=0)
        base_layer_digest = "sha256:" + canonical.sha256_hex(base_layer)

        def build_two_layer(whiteout_path: str) -> tuple[bytes, bytes, dict[str, bytes]]:
            upper_uncompressed = _ustar(
                [{"path": whiteout_path, "mode": 0o600}]
            )
            upper_layer = gzip.compress(upper_uncompressed, mtime=0)
            upper_digest = "sha256:" + canonical.sha256_hex(upper_layer)
            config = {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "65532:65532",
                    "Env": [],
                    "Entrypoint": [oci.ENTRYPOINT],
                    "Cmd": [],
                    "WorkingDir": oci.WORKING_DIR,
                    "Labels": {
                        "org.opencontainers.image.revision": source_commit,
                        "org.opencontainers.image.version": "1.0.0",
                        "bg.open-wallet.artifact-id": "oci-wallet-provider",
                        "bg.open-wallet.active-local-profile-manifest-sha256": profile_digest,
                    },
                },
                "rootfs": {
                    "type": "layers",
                    "diff_ids": [
                        "sha256:" + canonical.sha256_hex(base_uncompressed),
                        "sha256:" + canonical.sha256_hex(upper_uncompressed),
                    ],
                },
                "history": [],
            }
            config_raw = canonical.canonicalize(config)
            manifest_raw = canonical.canonicalize(
                {
                    "schemaVersion": 2,
                    "mediaType": oci.MANIFEST_MEDIA_TYPE,
                    "config": {
                        "mediaType": oci.CONFIG_MEDIA_TYPE,
                        "digest": "sha256:" + canonical.sha256_hex(config_raw),
                        "size": len(config_raw),
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": base_layer_digest,
                            "size": len(base_layer),
                        },
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": upper_digest,
                            "size": len(upper_layer),
                        },
                    ],
                }
            )
            return manifest_raw, config_raw, {base_layer_digest: base_layer, upper_digest: upper_layer}

        for whiteout_path, expected_error in (
            ("opt/bgow/.wh.profile", "active-local-profile-manifest.*absent"),
            ("opt/bgow/.wh.bin", "entrypoint.*absent"),
        ):
            with self.subTest(whiteout_path=whiteout_path):
                manifest_raw, config_raw, layers = build_two_layer(whiteout_path)
                with self.assertRaisesRegex(CanonicalError, expected_error):
                    oci.validate_image_closure(
                        manifest_raw,
                        config_raw=config_raw,
                        layer_blobs_by_digest=layers,
                        artifact_id="oci-wallet-provider",
                        source_commit=source_commit,
                        release_version="1.0.0",
                        active_local_profile_manifest_sha256=profile_digest,
                        active_local_profile_manifest_bytes=profile_bytes,
                    )

        # Sibling directory with a shared prefix (/opt/bgow/bin2) must survive .wh.bin.
        filesystem: dict[str, dict[str, object]] = {}
        oci._apply_layer(
            filesystem,
            oci.parse_ustar(base_uncompressed, label="oci layer"),
            0,
        )
        oci._apply_layer(
            filesystem,
            oci.parse_ustar(
                _ustar([{"path": "opt/bgow/.wh.bin", "mode": 0o600}]),
                label="oci layer",
            ),
            1,
        )
        self.assertNotIn("/opt/bgow/bin/entrypoint", filesystem)
        self.assertIn("/opt/bgow/bin2/sibling", filesystem)

    @covers_abuse_cases("OCI_ENTRYPOINT_SYMLINK")
    def test_oci_closure_requires_a_regular_file_entrypoint(self) -> None:
        _ac1_rejection(
            self,
            "OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH",
            fixture=b"missing entrypoint",
            expected_rejection="entrypoint.*absent",
            operation=lambda _exact: oci._require_entrypoint_present(None),
        )
        manifest_raw, config_raw, layers, profile_bytes, source_commit = (
            self._oci_closure_fixture(entrypoint_type=tarfile.SYMTYPE)
        )
        _mapped_rejection(
            self,
            "OCI_ENTRYPOINT_SYMLINK",
            ac1_property="OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH",
            fixture=manifest_raw,
            expected_rejection="entrypoint: must be a regular file, not SYMBOLIC_LINK",
            operation=lambda exact: oci.validate_image_closure(
                exact,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=canonical.sha256_hex(
                    profile_bytes
                ),
                active_local_profile_manifest_bytes=profile_bytes,
            ),
        )

    @covers_abuse_cases("OCI_DESCRIPTOR_OR_LAYER_SUBSTITUTION")
    def test_oci_layer_safety_is_derived_from_descriptor_bound_tar_bytes(self) -> None:
        profile_bytes = b'{"profile":"fixture"}'
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        profile_digest = canonical.sha256_hex(profile_bytes)
        with self.assertRaises(CanonicalError):
            oci.validate_layer_archive(
                gzip.compress(
                    _ustar([{"path": "../evil", "content": b"outside"}]),
                    mtime=0,
                ),
                media_type="application/vnd.oci.image.layer.v1.tar+gzip",
            )

        def closure(
            entrypoint_mode: int,
            entrypoint_uid: int = 0,
            entrypoint_gid: int = 0,
            profile_uid: int = 0,
            profile_gid: int = 0,
        ) -> tuple[bytes, bytes, dict[str, bytes]]:
            uncompressed = _ustar(
                [
                    {
                        "path": "opt/bgow/bin/entrypoint",
                        "mode": entrypoint_mode,
                        "uid": entrypoint_uid,
                        "gid": entrypoint_gid,
                        "content": b"#!/bin/sh\n",
                    },
                    {
                        "path": "opt/bgow/profile/active-local-profile-manifest.json",
                        "mode": 0o444,
                        "uid": profile_uid,
                        "gid": profile_gid,
                        "content": profile_bytes,
                    },
                ]
            )
            layer = gzip.compress(uncompressed, mtime=0)
            config = {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "65532:65532",
                    "Env": [],
                    "Entrypoint": [oci.ENTRYPOINT],
                    "Cmd": [],
                    "WorkingDir": oci.WORKING_DIR,
                    "Labels": {
                        "org.opencontainers.image.revision": source_commit,
                        "org.opencontainers.image.version": "1.0.0",
                        "bg.open-wallet.artifact-id": "oci-wallet-provider",
                        "bg.open-wallet.active-local-profile-manifest-sha256": profile_digest,
                    },
                },
                "rootfs": {
                    "type": "layers",
                    "diff_ids": ["sha256:" + canonical.sha256_hex(uncompressed)],
                },
                "history": [],
            }
            config_raw = canonical.canonicalize(config)
            layer_digest = "sha256:" + canonical.sha256_hex(layer)
            manifest = {
                "schemaVersion": 2,
                "mediaType": oci.MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": oci.CONFIG_MEDIA_TYPE,
                    "digest": "sha256:" + canonical.sha256_hex(config_raw),
                    "size": len(config_raw),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": layer_digest,
                        "size": len(layer),
                    }
                ],
            }
            return canonical.canonicalize(manifest), config_raw, {layer_digest: layer}

        manifest_raw, config_raw, layers = closure(0o555)
        oci.validate_image_closure(
            manifest_raw,
            config_raw=config_raw,
            layer_blobs_by_digest=layers,
            artifact_id="oci-wallet-provider",
            source_commit=source_commit,
            release_version="1.0.0",
            active_local_profile_manifest_sha256=profile_digest,
            active_local_profile_manifest_bytes=profile_bytes,
        )
        combined_mismatch = canonical.load_canonical(
            manifest_raw, "combined descriptor mismatch fixture"
        )
        combined_mismatch["config"]["digest"] = "sha256:" + "a" * 64
        combined_mismatch["config"]["size"] = len(config_raw) + 1

        def reject_combined_descriptor_mismatch() -> None:
            _mapped_rejection(
                self,
                "OCI_DESCRIPTOR_OR_LAYER_SUBSTITUTION",
                ac1_property="OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE",
                fixture=canonical.canonicalize(combined_mismatch),
                expected_rejection=r"oci manifest\.config\.size",
                operation=lambda exact: oci.validate_image_closure(
                    exact,
                    config_raw=config_raw,
                    layer_blobs_by_digest=layers,
                    artifact_id="oci-wallet-provider",
                    source_commit=source_commit,
                    release_version="1.0.0",
                    active_local_profile_manifest_sha256=profile_digest,
                    active_local_profile_manifest_bytes=profile_bytes,
                ),
            )

        if (
            _ACTIVE_AC1_DELETION_PROOF
            != "OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE"
        ):
            reject_combined_descriptor_mismatch()
        for field, replacement in (
            ("size", len(config_raw) + 1),
            ("digest", "sha256:" + "a" * 64),
        ):
            mismatched_manifest = canonical.load_canonical(
                manifest_raw, f"mismatched descriptor {field} fixture"
            )
            mismatched_manifest["config"][field] = replacement
            rejection = rf"oci manifest\.config\.{field}"
            _ac1_rejection(
                self,
                "OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE",
                fixture=canonical.canonicalize(mismatched_manifest),
                expected_rejection=rejection,
                operation=lambda exact: oci.validate_image_closure(
                    exact,
                    config_raw=config_raw,
                    layer_blobs_by_digest=layers,
                    artifact_id="oci-wallet-provider",
                    source_commit=source_commit,
                    release_version="1.0.0",
                    active_local_profile_manifest_sha256=profile_digest,
                    active_local_profile_manifest_bytes=profile_bytes,
                ),
            )
        if (
            _ACTIVE_AC1_DELETION_PROOF
            == "OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE"
        ):
            reject_combined_descriptor_mismatch()

        provenance = canonical.load_canonical(
            read("provenance-statement.jcs.json"), "provenance"
        )
        artifact_digest = canonical.sha256_hex(manifest_raw)
        provenance["subject"][0]["digest"]["sha256"] = artifact_digest
        provenance_raw = canonical.canonicalize(provenance)
        dsse_raw = _dsse_envelope(provenance_raw)
        genesis = canonical.load_canonical(
            read("manifest-genesis.jcs.json"), "manifest"
        )
        oci.validate_signed_image_closure(
            manifest_raw,
            config_raw=config_raw,
            layer_blobs_by_digest=layers,
            active_local_profile_manifest_bytes=profile_bytes,
            cosign_dsse_raw=dsse_raw,
            provenance_payload_raw=provenance_raw,
            artifact_id="oci-wallet-provider",
            artifact_digest=artifact_digest,
            source_commit=source_commit,
            release_version="1.0.0",
            implementation_lock_index_digest=genesis[
                "implementation_lock_index_digest"
            ],
            cosign_public_key_spki_der=_fixture_p256_spki(
                "provenance fixture"
            ),
        )
        wrong_subject = copy.deepcopy(provenance)
        wrong_subject["subject"][0]["name"] = "oci-key-broker"
        wrong_payload = canonical.canonicalize(wrong_subject)
        # Re-sign the changed payload so signature verification succeeds and
        # this rejection can only come from provenance subject semantics.
        wrong_dsse = _dsse_envelope(wrong_payload)
        with self.assertRaises(CanonicalError):
            oci.validate_signed_image_closure(
                manifest_raw,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                active_local_profile_manifest_bytes=profile_bytes,
                cosign_dsse_raw=wrong_dsse,
                provenance_payload_raw=wrong_payload,
                artifact_id="oci-wallet-provider",
                artifact_digest=artifact_digest,
                source_commit=source_commit,
                release_version="1.0.0",
                implementation_lock_index_digest=genesis[
                    "implementation_lock_index_digest"
                ],
                cosign_public_key_spki_der=_fixture_p256_spki(
                    "provenance fixture"
                ),
            )

        # Recompute every descriptor after making the bytes unsafe. A trusted
        # caller table would still say 0555; byte-derived admission sees 0777.
        manifest_raw, config_raw, layers = closure(0o777)
        with self.assertRaises(CanonicalError) as raised:
            oci.validate_image_closure(
                manifest_raw,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=profile_digest,
                active_local_profile_manifest_bytes=profile_bytes,
            )
        self.assertIn("world-writable", str(raised.exception))

        manifest_raw, config_raw, layers = closure(0o555, 1000, 1000)
        with self.assertRaises(CanonicalError) as raised:
            oci.validate_image_closure(
                manifest_raw,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=profile_digest,
                active_local_profile_manifest_bytes=profile_bytes,
            )
        self.assertIn("root owned", str(raised.exception))

        manifest_raw, config_raw, layers = closure(
            0o555, profile_uid=1000, profile_gid=1000
        )
        with self.assertRaisesRegex(CanonicalError, "profile: must be root owned"):
            oci.validate_image_closure(
                manifest_raw,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=profile_digest,
                active_local_profile_manifest_bytes=profile_bytes,
            )

    @covers_abuse_cases("OCI_EMBEDDED_PROFILE_SUBSTITUTION")
    def test_embedded_profile_exact_bytes_are_not_only_a_digest_string_check(self) -> None:
        expected = b'{"profile":"expected"}'
        digest = canonical.sha256_hex(expected)
        filesystem = {
            oci.ENTRYPOINT: {
                "type": "REGULAR_FILE",
                "uid": 0,
                "gid": 0,
                "mode": 0o555,
                "content": b"entrypoint",
            },
            oci.EMBEDDED_PROFILE_PATH: {
                "type": "REGULAR_FILE",
                "uid": 0,
                "gid": 0,
                "mode": 0o444,
                "content": b'{"profile":"different"}',
            },
        }
        # Simulate a digest oracle collision so this regression exercises only
        # the exact-byte comparison. Deleting that comparison makes it green.
        with mock.patch.object(canonical, "sha256_hex", return_value=digest):
            _mapped_rejection(
                self,
                "OCI_EMBEDDED_PROFILE_SUBSTITUTION",
                ac1_property="OCI_EMBEDDED_PROFILE_EXACT_BYTES",
                fixture=filesystem[oci.EMBEDDED_PROFILE_PATH]["content"],
                expected_rejection="exact bytes",
                operation=lambda exact: oci._validate_final_filesystem(  # type: ignore[attr-defined]
                    {
                        **filesystem,
                        oci.EMBEDDED_PROFILE_PATH: {
                            **filesystem[oci.EMBEDDED_PROFILE_PATH],
                            "content": exact,
                        },
                    },
                    active_local_profile_manifest_sha256=digest,
                    active_local_profile_manifest_bytes=expected,
                ),
            )

    @covers_abuse_cases("OCI_PATH_TYPE_CONFLICT")
    def test_oci_changeset_rejects_a_non_directory_as_an_entry_parent(self) -> None:
        conflicting = _ustar(
            [
                {"path": "parent", "content": b"regular file"},
                {"path": "parent/child", "content": b"cannot have a file parent"},
            ]
        )
        with self.assertRaisesRegex(CanonicalError, "is not a directory"):
            oci.validate_layer_archive(
                conflicting,
                media_type="application/vnd.oci.image.layer.v1.tar",
            )
        replacement = _ustar(
            [
                {"path": "parent/child", "content": b"existing child"},
                {"path": "parent", "content": b"cannot replace a parent"},
            ]
        )
        _mapped_rejection(
            self,
            "OCI_PATH_TYPE_CONFLICT",
            ac1_property="OCI_LAYER_NON_DIRECTORY_REPLACES_PARENT",
            fixture=replacement,
            expected_rejection="cannot replace an entry parent",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar",
            ),
        )

    def test_oci_layer_rejects_distinct_names_for_one_resolved_path(self) -> None:
        for alias in ("dir//file", "dir/./file"):
            with self.subTest(alias=alias), self.assertRaisesRegex(
                CanonicalError, "duplicate path within one layer"
            ):
                oci.validate_layer_archive(
                    _ustar(
                        [
                            {"path": "dir/file", "content": b"first"},
                            {"path": alias, "content": b"replacement"},
                        ]
                    ),
                    media_type="application/vnd.oci.image.layer.v1.tar",
                )

    def test_oci_whiteouts_apply_only_to_lower_layers_and_require_directory_ancestors(
        self,
    ) -> None:
        profile_bytes = b'{"profile":"fixture"}'
        source_commit = "1f2e3d4c5b6a798807162534435261708f9e0d1c"
        profile_digest = canonical.sha256_hex(profile_bytes)

        def build_closure(
            uncompressed_layers: list[bytes],
        ) -> tuple[bytes, bytes, dict[str, bytes]]:
            compressed_layers = [
                gzip.compress(raw, mtime=0) for raw in uncompressed_layers
            ]
            layer_digests = [
                "sha256:" + canonical.sha256_hex(blob) for blob in compressed_layers
            ]
            config = {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "65532:65532",
                    "Env": [],
                    "Entrypoint": [oci.ENTRYPOINT],
                    "Cmd": [],
                    "WorkingDir": oci.WORKING_DIR,
                    "Labels": {
                        "org.opencontainers.image.revision": source_commit,
                        "org.opencontainers.image.version": "1.0.0",
                        "bg.open-wallet.artifact-id": "oci-wallet-provider",
                        "bg.open-wallet.active-local-profile-manifest-sha256": profile_digest,
                    },
                },
                "rootfs": {
                    "type": "layers",
                    "diff_ids": [
                        "sha256:" + canonical.sha256_hex(raw)
                        for raw in uncompressed_layers
                    ],
                },
                "history": [],
            }
            config_raw = canonical.canonicalize(config)
            manifest_raw = canonical.canonicalize(
                {
                    "schemaVersion": 2,
                    "mediaType": oci.MANIFEST_MEDIA_TYPE,
                    "config": {
                        "mediaType": oci.CONFIG_MEDIA_TYPE,
                        "digest": "sha256:" + canonical.sha256_hex(config_raw),
                        "size": len(config_raw),
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": digest,
                            "size": len(blob),
                        }
                        for digest, blob in zip(layer_digests, compressed_layers)
                    ],
                }
            )
            return manifest_raw, config_raw, dict(zip(layer_digests, compressed_layers))

        # (a) Same-layer whiteout must not erase a symlink defined in the same layer.
        same_layer = _ustar(
            [
                {
                    "path": "opt/bgow/bin",
                    "type": tarfile.SYMTYPE,
                    "linkname": "/evil",
                },
                {"path": "opt/bgow/.wh.bin", "mode": 0o600},
                {
                    "path": "opt/bgow/bin/entrypoint",
                    "mode": 0o555,
                    "content": b"#!/bin/sh\n",
                },
                {
                    "path": "opt/bgow/profile/active-local-profile-manifest.json",
                    "mode": 0o444,
                    "content": profile_bytes,
                },
            ]
        )
        manifest_raw, config_raw, layers = build_closure([same_layer])
        with self.assertRaisesRegex(CanonicalError, "is not a directory"):
            oci.validate_image_closure(
                manifest_raw,
                config_raw=config_raw,
                layer_blobs_by_digest=layers,
                artifact_id="oci-wallet-provider",
                source_commit=source_commit,
                release_version="1.0.0",
                active_local_profile_manifest_sha256=profile_digest,
                active_local_profile_manifest_bytes=profile_bytes,
            )

        # (b) Whiteout beneath a lower-layer symlink ancestor must be rejected.
        base_with_symlink = _ustar(
            [
                {
                    "path": "opt/bgow/alias",
                    "type": tarfile.SYMTYPE,
                    "linkname": "/evil",
                },
                {
                    "path": "opt/bgow/bin/entrypoint",
                    "mode": 0o555,
                    "content": b"#!/bin/sh\n",
                },
                {
                    "path": "opt/bgow/profile/active-local-profile-manifest.json",
                    "mode": 0o444,
                    "content": profile_bytes,
                },
            ]
        )
        for whiteout_path in (
            "opt/bgow/alias/.wh.entrypoint",
            "opt/bgow/alias/.wh..wh..opq",
        ):
            with self.subTest(whiteout_path=whiteout_path):
                upper_whiteout = _ustar([{"path": whiteout_path, "mode": 0o600}])
                manifest_raw, config_raw, layers = build_closure(
                    [base_with_symlink, upper_whiteout]
                )
                with self.assertRaisesRegex(CanonicalError, "is not a directory"):
                    oci.validate_image_closure(
                        manifest_raw,
                        config_raw=config_raw,
                        layer_blobs_by_digest=layers,
                        artifact_id="oci-wallet-provider",
                        source_commit=source_commit,
                        release_version="1.0.0",
                        active_local_profile_manifest_sha256=profile_digest,
                        active_local_profile_manifest_bytes=profile_bytes,
                    )


class ArchiveSafetyTests(unittest.TestCase):
    def test_osv_refuses_ambiguous_end_records_and_unaccounted_members(self) -> None:
        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        valid_row = {
            "path": "OSV-valid.json",
            "method": zipfile.ZIP_STORED,
            "content": b'{"id":"OSV-2026-1","modified":"2026-08-01T00:00:00Z"}',
        }
        hidden_invalid_row = {
            "path": "OSV-hidden-invalid.json",
            "method": zipfile.ZIP_STORED,
            "content": b'{"id":"OSV-2026-hidden"}',
        }
        ordinary = _zip_bytes([valid_row, hidden_invalid_row])
        with self.assertRaisesRegex(CanonicalError, "missing required members"):
            supply_chain.validate_osv_archive(ordinary, schema_raw=schema)

        extended = _zip_with_second_structural_end_record(ordinary)
        with self.assertRaisesRegex(CanonicalError, "multiple structurally valid"):
            archives.find_exact_zip_eocd(extended, "ambiguous OSV fixture")
        with self.assertRaisesRegex(CanonicalError, "multiple structurally valid"):
            supply_chain.validate_osv_archive(extended, schema_raw=schema)

        single_end_with_gap = _zip_with_undeclared_gap(
            _zip_bytes([valid_row]), b"unaccounted member-region octets"
        )
        with self.assertRaisesRegex(CanonicalError, "undeclared bytes"):
            supply_chain.validate_osv_archive(
                single_end_with_gap, schema_raw=schema
            )

    def test_zip_comments_containing_eocd_marker_use_the_real_end_record(
        self,
    ) -> None:
        comments = (b"ordinary comment", b"ordinary PK\x05\x06 comment")
        apk_rows = [
            {
                "path": "classes.dex",
                "method": zipfile.ZIP_STORED,
                "content": b"stored dex bytes",
            }
        ]
        info_plist = plistlib.dumps(
            {
                "CFBundleExecutable": "BGOpenWallet",
                "CFBundleIdentifier": "bg.openwallet.synthetic.fixture",
            }
        )
        ipa_rows = [
            {
                "path": "Payload/BGOpenWallet.app/Info.plist",
                "content": info_plist,
            },
            {
                "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                "content": MACH_O_FIXTURE,
            },
            {
                "path": "Payload/BGOpenWallet.app/marker-payload.bin",
                "content": (
                    b"ordinary payload before "
                    + MACH_O_FIXTURE
                    + b" PK\x01\x02 PK\x03\x04 PK\x07\x08 APK Sig Block 42"
                ),
            },
        ]
        for comment in comments:
            with self.subTest(comment=comment):
                apk = _zip_bytes(apk_rows, comment=comment)
                archives.validate_apk_archive(apk)
                supply_chain._require_exact_zip_extent(  # type: ignore[attr-defined]
                    apk, "OSV all.zip fixture"
                )

                ipa = _zip_bytes(ipa_rows, comment=comment)
                archives.validate_ipa_archive(ipa)
                with mock.patch.object(
                    evidence,
                    "_macho_signature_digests",
                    return_value={
                        "code_directory_sha256": "a" * 64,
                        "code_signature_superblob_sha256": "b" * 64,
                        "effective_entitlements_sha256": "c" * 64,
                    },
                ):
                    derived = evidence._derive_ipa_code_objects(  # type: ignore[attr-defined]
                        ipa
                    )
                self.assertEqual(
                    set(derived), {"Payload/BGOpenWallet.app"}
                )

        def arithmetic_eocd(offset: int) -> bytes:
            return struct.pack(
                "<4s4H2LH",
                b"PK\x05\x06",
                0,
                0,
                1,
                1,
                offset,
                0,
                0,
            )

        no_comment = _zip_bytes(apk_rows)
        true_eocd = no_comment.rfind(b"PK\x05\x06")
        arithmetic_comment = arithmetic_eocd(true_eocd + 22)
        two_candidate_archive = _zip_bytes(apk_rows, comment=arithmetic_comment)
        selected, _record = archives.find_exact_zip_eocd(
            two_candidate_archive, "two-candidate ZIP fixture"
        )
        self.assertEqual(selected, true_eocd)
        self.assertEqual(two_candidate_archive.rfind(b"PK\x05\x06"), true_eocd + 22)
        archives.validate_apk_archive(two_candidate_archive)
        supply_chain._require_exact_zip_extent(  # type: ignore[attr-defined]
            two_candidate_archive, "two-candidate OSV extent fixture"
        )

        schema = base64.b64decode(
            b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
        )
        osv_row = {
            "path": "OSV-2026-1.json",
            "method": zipfile.ZIP_STORED,
            "content": json.dumps(
                {"id": "OSV-2026-1", "modified": "2026-08-01T00:00:00Z"}
            ).encode(),
        }
        osv_plain = _zip_bytes([osv_row])
        osv_true_eocd = osv_plain.rfind(b"PK\x05\x06")
        osv_two_candidates = _zip_bytes(
            [osv_row], comment=arithmetic_eocd(osv_true_eocd + 22)
        )
        self.assertEqual(
            supply_chain.validate_osv_archive(
                osv_two_candidates, schema_raw=schema
            )["entries"],
            1,
        )

        marker_archive = _zip_bytes(apk_rows, comment=comments[1])
        actual_eocd = len(marker_archive) - 22 - len(comments[1])
        out_of_range = bytearray(marker_archive)
        central_size = struct.unpack_from("<L", out_of_range, actual_eocd + 12)[0]
        struct.pack_into("<L", out_of_range, actual_eocd + 12, central_size + 1)
        invalid_archives = {
            "absent": b"not a ZIP archive",
            "inconsistent-comment": marker_archive[:-1],
            "out-of-range-central-directory": bytes(out_of_range),
            "trailing-octet": _zip_bytes(
                apk_rows, comment=comments[0]
            )
            + b"x",
            "appended-arithmetic-eocd": no_comment
            + arithmetic_eocd(len(no_comment)),
        }
        for case, invalid in invalid_archives.items():
            for lane, operation in (
                ("apk", archives.validate_apk_archive),
                (
                    "osv",
                    lambda raw: supply_chain._require_exact_zip_extent(  # type: ignore[attr-defined]
                        raw, "OSV all.zip fixture"
                    ),
                ),
                (
                    "shared-locator",
                    lambda raw: archives.find_exact_zip_eocd(
                        raw, "shared ZIP fixture"
                    ),
                ),
            ):
                with self.subTest(case=case, lane=lane), self.assertRaises(
                    CanonicalError
                ):
                    operation(invalid)

    def test_signed_apk_block_is_admitted_but_undeclared_gap_still_rejects(
        self,
    ) -> None:
        marker_payload = _zip_bytes(
            [
                {
                    "path": "classes.dex",
                    "method": zipfile.ZIP_STORED,
                    "content": b"member payload may end APK Sig Block 42",
                }
            ]
        )
        marker_control = _zip_bytes(
            [
                {
                    "path": "classes.dex",
                    "method": zipfile.ZIP_STORED,
                    "content": b"member payload may end APK Sig Block 41",
                }
            ]
        )
        for raw in (marker_control, marker_payload):
            with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
                self.assertIsNone(archive.testzip())
            archives.validate_apk_archive(raw)
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "SCAN_android-wallet-apk_ARTIFACT_DIGEST",
                raw,
                role_objects={},
                time_proof_public_key_spki_der=b"unused",
                dsse_public_key_spki_der=b"unused",
            )
        marker_payload_signed = _zip_with_apk_signing_block(marker_payload)
        archives.validate_apk_archive(marker_payload_signed)
        with self.assertRaisesRegex(CanonicalError, "undeclared bytes"):
            archives.validate_apk_archive(
                _zip_with_undeclared_gap(marker_payload, b"not-a-signing-block")
            )

        unsigned = _zip_bytes(
            [
                {"path": "AndroidManifest.xml", "content": b"manifest"},
                {
                    "path": "classes.dex",
                    "method": zipfile.ZIP_STORED,
                    "content": b"dex-bytecode ending APK Sig Block 42",
                },
                {"path": "resources.arsc", "content": b"resources"},
            ]
        )
        signed = _zip_with_apk_signing_block(unsigned)
        with zipfile.ZipFile(io.BytesIO(signed), "r") as archive:
            self.assertEqual(
                archive.namelist(),
                ["AndroidManifest.xml", "classes.dex", "resources.arsc"],
            )
            self.assertIsNone(archive.testzip())

        for role in (
            "SCAN_android-verifier-apk_ARTIFACT_DIGEST",
            "SCAN_android-wallet-apk_ARTIFACT_DIGEST",
        ):
            with self.subTest(role=role):
                publication._validate_role_bytes(  # type: ignore[attr-defined]
                    role,
                    signed,
                    role_objects={},
                    time_proof_public_key_spki_der=b"unused",
                    dsse_public_key_spki_der=b"unused",
                )

        undeclared = _zip_with_undeclared_gap(unsigned, b"not-an-apk-signing-block")
        with self.assertRaisesRegex(CanonicalError, "undeclared bytes"):
            archives.validate_apk_archive(undeclared)
        with self.assertRaisesRegex(CanonicalError, "undeclared bytes"):
            archives.validate_ipa_archive(signed)

    def test_ac1_value_pins_flip_public_ipa_artifact_decisions(self) -> None:
        physical = load_profile()["distribution"]["release_artifact_set"][
            "ios_artifact_byte_contracts"
        ]["physical"]
        exercised: set[str] = set()

        def flip(property_id: str, boundary: bytes, beyond: bytes, rejection: str) -> None:
            with self.subTest(property_id=property_id):
                _ac1_public_artifact_decision_flip(
                    self,
                    property_id,
                    boundary_artifact=boundary,
                    beyond_artifact=beyond,
                    public_entrypoint=archives.validate_ipa_archive,
                    operation=archives.validate_ipa_archive,
                    expected_rejection=rejection,
                )
            exercised.add(property_id)

        ipa_base_rows = [
            {
                "path": "Payload/A.app/file",
                "method": zipfile.ZIP_STORED,
                "content": b"value-proof",
            }
        ]
        ipa_base = _zip_bytes(ipa_base_rows)
        flip(
            "IPA_SINGLE_PAYLOAD_APP_BUNDLE",
            ipa_base,
            _zip_bytes(
                [
                    *ipa_base_rows,
                    {
                        "path": "Payload/B.app/file",
                        "method": zipfile.ZIP_STORED,
                        "content": b"second",
                    },
                ]
            ),
            "expected exactly one Payload app bundle",
        )

        allowed_methods = [
            int(value.rsplit("_", 1)[1])
            for value in physical["zip_methods_allowed"]
        ]
        for allowed in allowed_methods:
            flip(
                "ZIP_METHOD_ALLOWLIST",
                _zip_bytes(
                    [{"path": "Payload/A.app/file", "method": allowed, "content": b"x"}]
                ),
                _zip_bytes(
                    [
                        {
                            "path": "Payload/A.app/file",
                            "method": zipfile.ZIP_BZIP2,
                            "content": b"x",
                        }
                    ]
                ),
                "only STORED.*DEFLATE|unsupported ZIP compression method",
            )

        self.assertEqual(
            archives.IPA_STORED_FILE_MAXIMUM_BYTES,
            physical["stored_file_maximum_bytes"],
        )
        with mock.patch.object(
            archives, "IPA_STORED_FILE_MAXIMUM_BYTES", len(ipa_base)
        ):
            flip(
                "IPA_STORED_FILE_MAXIMUM_BYTES",
                ipa_base,
                ipa_base + b"x",
                "stored file exceeds",
            )

        ipa_two = _zip_bytes(
            [
                *ipa_base_rows,
                {
                    "path": "Payload/A.app/second",
                    "method": zipfile.ZIP_STORED,
                    "content": b"x",
                },
            ]
        )
        self.assertEqual(
            archives.IPA_ENTRY_COUNT_MAXIMUM, physical["entry_count_maximum"]
        )
        with mock.patch.object(archives, "IPA_ENTRY_COUNT_MAXIMUM", 1):
            flip("IPA_ENTRY_COUNT_MAXIMUM", ipa_base, ipa_two, "more than 1 entries")

        total_boundary = _zip_bytes(
            [
                {"path": "Payload/A.app/a", "method": 0, "content": b"aaaa"},
                {"path": "Payload/A.app/b", "method": 0, "content": b"bbbb"},
            ]
        )
        total_beyond = _zip_bytes(
            [
                {"path": "Payload/A.app/a", "method": 0, "content": b"aaaa"},
                {"path": "Payload/A.app/b", "method": 0, "content": b"bbbbb"},
            ]
        )
        self.assertEqual(
            archives.IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES,
            physical["uncompressed_total_maximum_bytes"],
        )
        with mock.patch.object(archives, "IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES", 8):
            flip(
                "IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
                total_boundary,
                total_beyond,
                "total uncompressed size exceeds",
            )

        single_boundary = _zip_bytes(
            [{"path": "Payload/A.app/file", "method": 0, "content": b"1234"}]
        )
        single_beyond = _zip_bytes(
            [{"path": "Payload/A.app/file", "method": 0, "content": b"12345"}]
        )
        self.assertEqual(
            archives.IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES,
            physical["uncompressed_single_entry_maximum_bytes"],
        )
        with mock.patch.object(
            archives, "IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES", 4
        ):
            flip(
                "IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
                single_boundary,
                single_beyond,
                "single-entry uncompressed bound",
            )

        ratio_boundary = _zip_bytes(
            [{"path": "Payload/A.app/file", "method": 0, "content": b"x" * 64}]
        )
        ratio_beyond = _zip_bytes(
            [
                {
                    "path": "Payload/A.app/file",
                    "method": zipfile.ZIP_DEFLATED,
                    "content": b"x" * 1024,
                }
            ]
        )
        self.assertEqual(
            archives.IPA_COMPRESSION_RATIO_MAXIMUM,
            physical["compression_ratio_maximum"],
        )
        with mock.patch.object(archives, "IPA_COMPRESSION_RATIO_MAXIMUM", 1):
            flip(
                "IPA_COMPRESSION_RATIO_MAXIMUM",
                ratio_boundary,
                ratio_beyond,
                "compression ratio exceeds",
            )

        def path_of_length(target: int) -> str:
            components = ["Payload", "A.app"]
            while len("/".join(components).encode("utf-8")) < target:
                current = len("/".join(components).encode("utf-8"))
                components.append("a" * min(255, target - current - 1))
            value = "/".join(components)
            if len(value.encode("utf-8")) != target:
                raise AssertionError("could not construct exact IPA path boundary")
            return value

        path_maximum = physical["path_utf8_maximum_bytes"]
        path_boundary = path_of_length(path_maximum)
        flip(
            "IPA_PATH_UTF8_MAXIMUM_BYTES",
            _zip_bytes([{"path": path_boundary, "method": 0, "content": b"x"}]),
            _zip_bytes([{"path": path_boundary + "b", "method": 0, "content": b"x"}]),
            "path exceeds",
        )

        component_maximum = physical["path_component_utf8_maximum_bytes"]
        flip(
            "IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
            _zip_bytes(
                [{"path": "Payload/A.app/" + "a" * component_maximum, "method": 0, "content": b"x"}]
            ),
            _zip_bytes(
                [{"path": "Payload/A.app/" + "a" * (component_maximum + 1), "method": 0, "content": b"x"}]
            ),
            "path component exceeds",
        )

        depth_maximum = physical["path_depth_maximum"]
        depth_boundary = "/".join(["Payload", "A.app"] + ["a"] * (depth_maximum - 2))
        flip(
            "IPA_PATH_DEPTH_MAXIMUM",
            _zip_bytes([{"path": depth_boundary, "method": 0, "content": b"x"}]),
            _zip_bytes([{"path": depth_boundary + "/a", "method": 0, "content": b"x"}]),
            "path depth exceeds",
        )

        def symlink_chain(count: int) -> bytes:
            rows = [{"path": "Payload/A.app/target", "method": 0, "content": b"x"}]
            for index in range(count):
                target = f"l{index + 1:02d}" if index + 1 < count else "target"
                rows.append(
                    {
                        "path": f"Payload/A.app/l{index:02d}",
                        "method": 0,
                        "mode": 0o120777,
                        "content": target.encode("utf-8"),
                    }
                )
            return _zip_bytes(rows)

        chain_maximum = physical["symlink_chain_depth_maximum"]
        flip(
            "IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM",
            symlink_chain(chain_maximum),
            symlink_chain(chain_maximum + 1),
            "symbolic-link chain exceeds",
        )

        expected = {
            value
            for value in AC1_VALUE_PINNED_IDS
            if value.startswith("IPA_") or value == "ZIP_METHOD_ALLOWLIST"
        }
        self.assertEqual(exercised, expected)

    def test_ac1_value_pins_flip_public_simulator_artifact_decisions(self) -> None:
        simulator = load_profile()["distribution"]["release_artifact_set"][
            "ios_artifact_byte_contracts"
        ]["simulator"]
        root = simulator["root_entry"].rstrip("/")
        exercised: set[str] = set()

        def flip(property_id: str, boundary: bytes, beyond: bytes, rejection: str) -> None:
            with self.subTest(property_id=property_id):
                _ac1_public_artifact_decision_flip(
                    self,
                    property_id,
                    boundary_artifact=boundary,
                    beyond_artifact=beyond,
                    public_entrypoint=archives.validate_simulator_tar_archive,
                    operation=archives.validate_simulator_tar_archive,
                    expected_rejection=rejection,
                )
            exercised.add(property_id)

        base_rows = [
            {"path": root + "/", "type": tarfile.DIRTYPE, "mode": 0o755},
            {"path": root + "/file", "mode": 0o644, "content": b"x"},
        ]
        base = _ustar(base_rows)

        bad_magic = bytearray(base)
        bad_magic[257:263] = b"broken"
        bad_magic = bytearray(_rewrite_ustar_header_checksum(bytes(bad_magic)))
        flip(
            "USTAR_MAGIC_AND_VERSION",
            base,
            bytes(bad_magic),
            "POSIX ustar headers|ustar magic",
        )

        prohibited_typeflags = {
            "HARD_LINK": tarfile.LNKTYPE,
            "BLOCK_DEVICE": tarfile.BLKTYPE,
            "CHARACTER_DEVICE": tarfile.CHRTYPE,
            "FIFO": tarfile.FIFOTYPE,
            "SOCKET": b"s",
        }
        for prohibited in simulator["prohibited_entry_types"]:
            row = {
                "path": root + "/bad-" + prohibited.lower(),
                "type": prohibited_typeflags[prohibited],
                "mode": 0o644,
            }
            if prohibited == "HARD_LINK":
                row["linkname"] = "file"
            prohibited_artifact = _ustar([base_rows[0], row])
            flip(
                "USTAR_TYPEFLAG_ALLOWLIST",
                base,
                prohibited_artifact,
                "unsupported tar typeflag|prohibited",
            )
            flip(
                "SIMULATOR_ENTRY_TYPE_ALLOWLIST",
                base,
                prohibited_artifact,
                "unsupported tar typeflag|prohibited",
            )

        flip(
            "USTAR_TERMINATION_TWO_ZERO_BLOCKS",
            base,
            base + b"\0" * 512,
            "exactly two zero blocks|trailing octets",
        )

        wrong_root = copy.deepcopy(base_rows)
        wrong_root[0]["path"] = "profile-distinct.app/"
        wrong_root[1]["path"] = "profile-distinct.app/file"
        flip(
            "SIMULATOR_ROOT_ENTRY_FIRST",
            base,
            _ustar(wrong_root),
            "first entry must be",
        )

        self.assertEqual(
            simulator["header_normalization"],
            "UID_GID_MTIME_ZERO_UNAME_GNAME_EMPTY_CHECKSUM_RECOMPUTED",
        )
        for field, bad_value in (
            ("uid", 1),
            ("gid", 1),
            ("mtime", 1),
            ("uname", "builder"),
            ("gname", "builder"),
        ):
            rows = copy.deepcopy(base_rows)
            rows[1][field] = bad_value
            flip(
                "SIMULATOR_HEADER_NORMALIZATION",
                base,
                _ustar(rows),
                rf"{field}: must be normalized to",
            )

        mode_values = [
            int(value, 8)
            for value in re.findall(r"0[0-7]{3}", simulator["mode_normalization"])
        ]
        directory_mode, symlink_mode = mode_values[:2]
        wrong_directory = copy.deepcopy(base_rows)
        wrong_directory[0]["mode"] = directory_mode ^ 1
        flip(
            "SIMULATOR_DIRECTORY_MODE_0755",
            base,
            _ustar(wrong_directory),
            "mode: must be 0755",
        )

        symlink_boundary = [
            base_rows[0],
            {
                "path": root + "/a-link",
                "type": tarfile.SYMTYPE,
                "mode": symlink_mode,
                "linkname": "z-target",
            },
            {"path": root + "/z-target", "mode": 0o644, "content": b"x"},
        ]
        symlink_beyond = copy.deepcopy(symlink_boundary)
        symlink_beyond[1]["mode"] = symlink_mode ^ 1
        flip(
            "SIMULATOR_SYMLINK_MODE_0777",
            _ustar(symlink_boundary),
            _ustar(symlink_beyond),
            "mode: must be 0777",
        )

        self.assertEqual(
            archives.TAR_STORED_FILE_MAXIMUM_BYTES,
            simulator["stored_file_maximum_bytes"],
        )
        with mock.patch.object(archives, "TAR_STORED_FILE_MAXIMUM_BYTES", len(base)):
            flip(
                "SIMULATOR_STORED_FILE_MAXIMUM_BYTES",
                base,
                base + b"\0",
                "stored file exceeds",
            )

        three_entries = _ustar(
            [
                *base_rows,
                {"path": root + "/second", "mode": 0o644, "content": b"x"},
            ]
        )
        self.assertEqual(
            archives.TAR_ENTRY_COUNT_MAXIMUM, simulator["entry_count_maximum"]
        )
        with mock.patch.object(archives, "TAR_ENTRY_COUNT_MAXIMUM", 2):
            flip(
                "SIMULATOR_ENTRY_COUNT_MAXIMUM",
                base,
                three_entries,
                "more than 2 entries",
            )

        total_boundary = _ustar(
            [
                base_rows[0],
                {"path": root + "/a", "content": b"aaaa"},
                {"path": root + "/b", "content": b"bbbb"},
            ]
        )
        total_beyond = _ustar(
            [
                base_rows[0],
                {"path": root + "/a", "content": b"aaaa"},
                {"path": root + "/b", "content": b"bbbbb"},
            ]
        )
        self.assertEqual(
            archives.TAR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES,
            simulator["uncompressed_total_maximum_bytes"],
        )
        with mock.patch.object(archives, "TAR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES", 8):
            flip(
                "SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES",
                total_boundary,
                total_beyond,
                "total uncompressed size exceeds",
            )

        single_boundary = _ustar(
            [base_rows[0], {"path": root + "/file", "content": b"1234"}]
        )
        single_beyond = _ustar(
            [base_rows[0], {"path": root + "/file", "content": b"12345"}]
        )
        self.assertEqual(
            archives.TAR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES,
            simulator["uncompressed_single_entry_maximum_bytes"],
        )
        with mock.patch.object(
            archives, "TAR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES", 4
        ):
            flip(
                "SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES",
                single_boundary,
                single_beyond,
                "single-entry bound",
            )

        component_maximum = simulator["path_component_utf8_maximum_bytes"]
        component_boundary = [
            base_rows[0],
            {
                "path": root + "/" + "a" * component_maximum + "/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": root + "/" + "a" * component_maximum + "/file",
                "content": b"x",
            },
        ]
        component_beyond = copy.deepcopy(component_boundary)
        component_beyond[1]["path"] = (
            root + "/" + "a" * (component_maximum + 1) + "/"
        )
        component_beyond[2]["path"] = (
            root + "/" + "a" * (component_maximum + 1) + "/file"
        )
        flip(
            "SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES",
            _ustar(component_boundary),
            _ustar(component_beyond),
            "path component exceeds",
        )

        def depth_artifact(depth: int) -> bytes:
            rows: list[dict] = [base_rows[0]]
            components = [root]
            for index in range(1, depth):
                components.append("a")
                directory = index < depth - 1
                rows.append(
                    {
                        "path": "/".join(components) + ("/" if directory else ""),
                        "type": tarfile.DIRTYPE if directory else tarfile.REGTYPE,
                        "mode": 0o755 if directory else 0o644,
                        "content": b"" if directory else b"x",
                    }
                )
            raw = _ustar(rows)
            for index, row in enumerate(rows):
                path_octets = row["path"].encode("utf-8")
                if len(path_octets) <= 100:
                    continue
                split = max(
                    position
                    for position, octet in enumerate(path_octets)
                    if octet == ord("/")
                    and 0 < position <= 155
                    and len(path_octets) - position - 1 <= 100
                )
                mutable = bytearray(raw)
                header = index * 512
                name = path_octets[split + 1 :]
                prefix = path_octets[:split]
                mutable[header : header + 100] = name + b"\0" * (100 - len(name))
                mutable[header + 345 : header + 500] = (
                    prefix + b"\0" * (155 - len(prefix))
                )
                raw = _rewrite_ustar_header_checksum(bytes(mutable), offset=header)
            return raw

        depth_maximum = simulator["path_depth_maximum"]
        flip(
            "SIMULATOR_PATH_DEPTH_MAXIMUM",
            depth_artifact(depth_maximum),
            depth_artifact(depth_maximum + 1),
            "path depth exceeds",
        )

        def chain_artifact(count: int) -> bytes:
            rows: list[dict] = [base_rows[0]]
            for index in range(count):
                target = f"l{index + 1:02d}" if index + 1 < count else "z-target"
                rows.append(
                    {
                        "path": f"{root}/l{index:02d}",
                        "type": tarfile.SYMTYPE,
                        "mode": 0o777,
                        "linkname": target,
                    }
                )
            rows.append({"path": root + "/z-target", "content": b"x"})
            return _ustar(rows)

        chain_maximum = simulator["symlink_chain_depth_maximum"]
        flip(
            "SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM",
            chain_artifact(chain_maximum),
            chain_artifact(chain_maximum + 1),
            "symbolic-link chain exceeds",
        )

        expected = {
            value
            for value in AC1_VALUE_PINNED_IDS
            if not value.startswith(("OCI_", "IPA_"))
            and value != "ZIP_METHOD_ALLOWLIST"
        }
        self.assertEqual(exercised, expected)

    @covers_abuse_cases("ANDROID_APK_TRAVERSAL")
    def test_android_apk_parser_rejects_traversal_from_parsed_zip_octets(self) -> None:
        valid = _zip_bytes(
            [
                {"path": "AndroidManifest.xml", "content": b"manifest"},
                {"path": "classes.dex", "content": b"dex"},
            ]
        )
        result = archives.validate_apk_archive(valid)
        self.assertEqual(result["entries"], 2)
        traversal = _zip_bytes(
            [
                {"path": "AndroidManifest.xml", "content": b"manifest"},
                {"path": "../outside", "content": b"escape"},
            ]
        )
        _mapped_rejection(
            self,
            "ANDROID_APK_TRAVERSAL",
            fixture=traversal,
            expected_rejection="traversal",
            operation=archives.validate_apk_archive,
        )

    def test_archive_traversal_rejects_on_both_pinned_surfaces(self) -> None:
        ipa = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": b"executable",
                },
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": b"plist",
                },
                {
                    "path": "Payload/BGOpenWallet.app/./hidden",
                    "content": b"hidden",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_PATH_TRAVERSAL_COMPONENT",
            fixture=ipa,
            expected_rejection="relative traversal components are prohibited",
            operation=archives.validate_ipa_archive,
        )

        simulator = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/./hidden",
                    "content": b"hidden",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_PATH_TRAVERSAL_COMPONENT",
            fixture=simulator,
            expected_rejection="relative traversal components are prohibited",
            operation=archives.validate_simulator_tar_archive,
        )

    def test_simulator_symlink_cycle_ac1_decision(self) -> None:
        simulator = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/A",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "B/child",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/B",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "A/child",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_SYMLINK_CYCLE",
            fixture=simulator,
            expected_rejection="symbolic-link cycle",
            operation=archives.validate_simulator_tar_archive,
        )

    def test_ac1_public_archive_surfaces_reach_decisions(self) -> None:
        """Reach archive decisions through only the two profile-pinned APIs."""

        archives.validate_ipa_archive(
            _zip_bytes(
                [
                    {
                        "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                        "content": b"executable",
                    },
                    {
                        "path": "Payload/BGOpenWallet.app/Info.plist",
                        "content": b"plist",
                    },
                    {
                        "path": "Payload/BGOpenWallet.app/Link",
                        "mode": 0o120777,
                        "content": b"BGOpenWallet",
                    },
                ]
            )
        )

        class UnseekableZipSink(io.BytesIO):
            def seekable(self) -> bool:
                return False

            def seek(self, *_args: Any, **_kwargs: Any) -> int:
                raise io.UnsupportedOperation

        descriptor_sink = UnseekableZipSink()
        with zipfile.ZipFile(
            descriptor_sink, "w", compression=zipfile.ZIP_STORED
        ) as descriptor_archive:
            descriptor_archive.writestr(
                "Payload/BGOpenWallet.app/BGOpenWallet", b"executable"
            )
            descriptor_archive.writestr(
                "Payload/BGOpenWallet.app/Info.plist", b"plist"
            )
        descriptor_ipa = descriptor_sink.getvalue()
        self.assertIn(b"PK\x07\x08", descriptor_ipa)
        archives.validate_ipa_archive(descriptor_ipa)

        archives.validate_simulator_tar_archive(
            _ustar(
                [
                    {
                        "path": "bg-open-wallet-synthetic.app/",
                        "type": tarfile.DIRTYPE,
                        "mode": 0o755,
                    },
                    {
                        "path": "bg-open-wallet-synthetic.app/Alias",
                        "type": tarfile.SYMTYPE,
                        "mode": 0o777,
                        "linkname": "BGOpenWallet",
                    },
                    {
                        "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                        "mode": 0o755,
                        "content": MACH_O_FIXTURE,
                    },
                ]
            )
        )

    def test_ac1_archive_individual_enforcements(self) -> None:
        valid_ipa_rows = [
            {
                "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                "content": b"executable",
            },
            {
                "path": "Payload/BGOpenWallet.app/Info.plist",
                "content": b"plist",
            },
        ]
        archives.validate_ipa_archive(_zip_bytes(valid_ipa_rows))
        valid_simulator_rows = [
            {
                "path": "bg-open-wallet-synthetic.app/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                "mode": 0o755,
                "content": MACH_O_FIXTURE,
            },
        ]
        archives.validate_simulator_tar_archive(_ustar(valid_simulator_rows))
        valid_apk = _zip_bytes(
            [{"path": "AndroidManifest.xml", "content": b"manifest"}]
        )
        archives.validate_apk_archive(valid_apk)

        symlink_escape = _zip_bytes(
            [
                *valid_ipa_rows,
                {
                    "path": "Payload/BGOpenWallet.app/link",
                    "mode": 0o120777,
                    "content": b"../Other.app/secret",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_SYMLINK_WITHIN_ROOT",
            fixture=symlink_escape,
            expected_rejection="outside the permitted root",
            operation=archives.validate_ipa_archive,
        )

        for target in ("/Info.plist", "Info\x00.plist"):
            _ac1_rejection(
                self,
                "ARCHIVE_SYMLINK_RELATIVE_TARGET",
                fixture=target.encode("utf-8"),
                expected_rejection="must be relative",
                operation=lambda exact: archives._require_relative_symlink_target(
                    exact.decode("utf-8"), "archive symlink fixture"
                ),
            )

        simulator_escape = _ustar(
            [
                *valid_simulator_rows,
                {
                    "path": "bg-open-wallet-synthetic.app/link",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "../outside",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_SYMLINK_WITHIN_ROOT",
            fixture=simulator_escape,
            expected_rejection="outside the permitted root",
            operation=archives.validate_simulator_tar_archive,
        )

        non_nfc_simulator_path = _ustar(
            [
                *valid_simulator_rows,
                {
                    "path": "bg-open-wallet-synthetic.app/e\u0301vidence",
                    "content": b"decomposed path",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_PATH_NFC",
            fixture=non_nfc_simulator_path,
            expected_rejection="not UTF-8 NFC normalized",
            operation=archives.validate_simulator_tar_archive,
        )
        non_nfc_ipa_path = _zip_bytes(
            [
                *valid_ipa_rows,
                {
                    "path": "Payload/BGOpenWallet.app/e\u0301vidence",
                    "content": b"decomposed path",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_PATH_NFC",
            fixture=non_nfc_ipa_path,
            expected_rejection="not UTF-8 NFC normalized",
            operation=archives.validate_ipa_archive,
        )

        simulator_case_collision = _ustar(
            [
                valid_simulator_rows[0],
                {
                    "path": "bg-open-wallet-synthetic.app/INFO.PLIST",
                    "content": b"first",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/Info.plist",
                    "content": b"second",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_CASE_COLLIDING_PATH",
            fixture=simulator_case_collision,
            expected_rejection="case-colliding path",
            operation=archives.validate_simulator_tar_archive,
        )
        ipa_case_collision = _zip_bytes(
            [
                *valid_ipa_rows,
                {
                    "path": "Payload/BGOpenWallet.app/NOTICE",
                    "content": b"first",
                },
                {
                    "path": "Payload/BGOpenWallet.app/notice",
                    "content": b"second",
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_CASE_COLLIDING_PATH",
            fixture=ipa_case_collision,
            expected_rejection="case-colliding path",
            operation=archives.validate_ipa_archive,
        )

        bzip2_apk = _zip_bytes(
            [
                {
                    "path": "AndroidManifest.xml",
                    "method": zipfile.ZIP_BZIP2,
                    "content": b"manifest",
                }
            ]
        )
        _ac1_rejection(
            self,
            "APK_METHOD_ALLOWLIST",
            fixture=bzip2_apk,
            expected_rejection="only STORED.*DEFLATE",
            operation=archives.validate_apk_archive,
        )
        symlink_apk = _zip_bytes(
            [
                {"path": "AndroidManifest.xml", "content": b"manifest"},
                {
                    "path": "assets/link",
                    "mode": 0o120777,
                    "content": b"../outside",
                },
            ]
        )
        _ac1_rejection(
            self,
            "APK_SYMLINK_PROHIBITION",
            fixture=symlink_apk,
            expected_rejection="symbolic links are prohibited",
            operation=archives.validate_apk_archive,
        )

        wrong_mode = copy.deepcopy(valid_simulator_rows)
        wrong_mode[0]["mode"] = 0o700
        with self.assertRaisesRegex(CanonicalError, "mode: must be 0755"):
            archives.validate_simulator_tar_archive(_ustar(wrong_mode))

    def test_ac1_simulator_profile_values_have_row_owned_enforcements(self) -> None:
        simulator = load_profile()["distribution"]["release_artifact_set"][
            "ios_artifact_byte_contracts"
        ]["simulator"]
        root = simulator["root_entry"]
        modes = simulator["mode_normalization"]
        mode_values = [int(value, 8) for value in re.findall(r"0[0-7]{3}", modes)]
        directory_mode, symlink_mode = mode_values[:2]

        archives._require_simulator_root_entry(root)
        _ac1_rejection(
            self,
            "SIMULATOR_ROOT_ENTRY_FIRST",
            fixture=(root + "profile-distinct/").encode("utf-8"),
            expected_rejection="first entry must be",
            operation=lambda exact: archives._require_simulator_root_entry(
                exact.decode("utf-8")
            ),
        )

        admitted_child = root.rstrip("/") + "/child"
        archives._require_simulator_entry_under_root(admitted_child, "root fixture")
        _ac1_rejection(
            self,
            "SIMULATOR_ENTRY_UNDER_ROOT",
            fixture=b"profile-distinct.app/child",
            expected_rejection="every entry must live under",
            operation=lambda exact: archives._require_simulator_entry_under_root(
                exact.decode("utf-8"), "root fixture"
            ),
        )

        archives._require_simulator_entry_order(b"b", b"a", 1)
        _ac1_rejection(
            self,
            "SIMULATOR_ENTRY_ORDER_ASCENDING",
            fixture=b"b\0a",
            expected_rejection="not UTF-8 path-octet ascending",
            operation=lambda exact: archives._require_simulator_entry_order(
                exact.split(b"\0")[1], exact.split(b"\0")[0], 1
            ),
        )

        parent = root.rstrip("/")
        child = parent + "/child"
        archives._require_simulator_parent_before_child(
            child, parent, {root}, 1
        )
        _ac1_rejection(
            self,
            "SIMULATOR_PARENT_DIRECTORY_BEFORE_CHILD",
            fixture=child.encode("utf-8"),
            expected_rejection="does not precede its child",
            operation=lambda exact: archives._require_simulator_parent_before_child(
                exact.decode("utf-8"), parent, set(), 1
            ),
        )

        normalized = {"uid": 0, "gid": 0, "mtime": 0, "uname": "", "gname": ""}
        self.assertEqual(
            simulator["header_normalization"],
            "UID_GID_MTIME_ZERO_UNAME_GNAME_EMPTY_CHECKSUM_RECOMPUTED",
        )
        archives._require_simulator_header_normalization(normalized, "header fixture")
        for field, bad_value in (
            ("uid", 1),
            ("gid", 1),
            ("mtime", 1),
            ("uname", "builder"),
            ("gname", "builder"),
        ):
            nonnormalized = {**normalized, field: bad_value}
            _ac1_rejection(
                self,
                "SIMULATOR_HEADER_NORMALIZATION",
                fixture=canonical.canonicalize(nonnormalized),
                expected_rejection=rf"{field}: must be normalized to",
                operation=lambda exact: archives._require_simulator_header_normalization(
                    canonical.load_canonical(exact, "header fixture"),
                    "header fixture",
                ),
            )

        for property_id, expected, enforce in (
            (
                "SIMULATOR_DIRECTORY_MODE_0755",
                directory_mode,
                archives._require_simulator_directory_mode,
            ),
            (
                "SIMULATOR_SYMLINK_MODE_0777",
                symlink_mode,
                archives._require_simulator_symlink_mode,
            ),
        ):
            enforce(expected, "mode fixture")
            _ac1_rejection(
                self,
                property_id,
                fixture=str(expected ^ 0o1).encode("ascii"),
                expected_rejection="mode: must be",
                operation=lambda exact, check=enforce: check(
                    int(exact), "mode fixture"
                ),
            )

        allowed = simulator["allowed_entry_types"]
        prohibited = simulator["prohibited_entry_types"]
        for entry_type in allowed:
            archives._require_simulator_entry_type(entry_type, "type fixture")
        for entry_type in prohibited:
            _ac1_rejection(
                self,
                "SIMULATOR_ENTRY_TYPE_ALLOWLIST",
                fixture=entry_type.encode("utf-8"),
                expected_rejection=rf"type: {re.escape(entry_type)} is prohibited",
                operation=lambda exact: archives._require_simulator_entry_type(
                    exact.decode("utf-8"), "type fixture"
                ),
            )

    def test_ac1_archive_byte_structure_rows_have_owned_enforcements(self) -> None:
        contracts = load_profile()["distribution"]["release_artifact_set"][
            "ios_artifact_byte_contracts"
        ]
        physical = contracts["physical"]
        simulator = contracts["simulator"]

        ipa_base = [
            {
                "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                "content": b"executable",
            },
            {
                "path": "Payload/BGOpenWallet.app/Info.plist",
                "content": b"plist",
            },
        ]
        simulator_root = {
            "path": "bg-open-wallet-synthetic.app/",
            "type": tarfile.DIRTYPE,
            "mode": 0o755,
        }
        for path in ("/absolute", "back\\slash", "nul\x00path"):
            _ac1_rejection(
                self,
                "ARCHIVE_PATH_ABSOLUTE_BACKSLASH_OR_NUL",
                fixture=path.encode("utf-8"),
                expected_rejection="absolute, backslash or NUL",
                operation=lambda exact: archives._require_archive_path_spelling(
                    exact.decode("utf-8"), "archive path fixture"
                ),
            )

        for fixture, operation in (
            (
                _zip_bytes(
                    [
                        *ipa_base,
                        {
                            "path": "Payload/BGOpenWallet.app/duplicate",
                            "content": b"first",
                        },
                        {
                            "path": "Payload/BGOpenWallet.app/duplicate",
                            "content": b"second",
                        },
                    ]
                ),
                archives.validate_ipa_archive,
            ),
            (
                _ustar(
                    [
                        simulator_root,
                        {
                            "path": "bg-open-wallet-synthetic.app/duplicate",
                            "content": b"first",
                        },
                        {
                            "path": "bg-open-wallet-synthetic.app/duplicate",
                            "content": b"second",
                        },
                    ]
                ),
                archives.validate_simulator_tar_archive,
            ),
        ):
            _ac1_rejection(
                self,
                "ARCHIVE_DUPLICATE_PATH",
                fixture=fixture,
                expected_rejection="duplicate path",
                operation=operation,
            )

        self.assertEqual(
            physical["required_payload_app_cardinality"],
            "EXACTLY_ONE_PAYLOAD_APP_BUNDLE",
        )
        archives._require_single_ipa_bundle({"Wallet.app"})
        _ac1_rejection(
            self,
            "IPA_SINGLE_PAYLOAD_APP_BUNDLE",
            fixture=canonical.canonicalize(["One.app", "Two.app"]),
            expected_rejection="expected exactly one",
            operation=lambda exact: archives._require_single_ipa_bundle(
                set(canonical.load_canonical(exact, "bundle fixture"))
            ),
        )
        _ac1_rejection(
            self,
            "IPA_SINGLE_PAYLOAD_APP_BUNDLE",
            fixture=canonical.canonicalize(
                [{"path": "Payload/Other.app/file"}]
            ),
            expected_rejection="outside the sole Payload app bundle",
            operation=lambda exact: archives._require_ipa_entries_under_bundle(
                canonical.load_canonical(exact, "IPA bundle containment fixture"),
                "One.app",
            ),
        )

        allowed_methods = [
            int(value.rsplit("_", 1)[1]) for value in physical["zip_methods_allowed"]
        ]
        for method in allowed_methods:
            archives._require_ipa_zip_method(method, "zip method fixture")
        _ac1_rejection(
            self,
            "ZIP_METHOD_ALLOWLIST",
            fixture=b"12",
            expected_rejection="only STORED.*DEFLATE",
            operation=lambda exact: archives._require_ipa_zip_method(
                int(exact), "zip method fixture"
            ),
        )

        termination = simulator["archive_termination"]
        block_size = int(re.search(r"(\d+)_OCTET", termination).group(1))
        aligned_ustar = _ustar([{"path": "ordinary", "content": b"x"}])
        archives.parse_ustar(
            aligned_ustar,
            label="alignment control",
            exact_two_zero_blocks=True,
        )
        _ac1_rejection(
            self,
            "USTAR_BLOCK_ALIGNMENT",
            fixture=aligned_ustar + b"x",
            expected_rejection="not 512-octet aligned",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="alignment fixture",
                exact_two_zero_blocks=True,
            ),
        )

        invalid_utf8_ustar = bytearray(aligned_ustar)
        invalid_utf8_ustar[0] = 0xFF
        invalid_utf8_ustar = bytearray(
            _rewrite_ustar_header_checksum(bytes(invalid_utf8_ustar))
        )
        _ac1_rejection(
            self,
            "USTAR_HEADER_FIELD_UTF8",
            fixture=bytes(invalid_utf8_ustar),
            expected_rejection="expected UTF-8",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="utf8 fixture",
                exact_two_zero_blocks=True,
            ),
        )

        oversized_payload = bytearray(aligned_ustar)
        oversized_payload[124:136] = b"77777777777\0"
        oversized_payload = bytearray(
            _rewrite_ustar_header_checksum(bytes(oversized_payload))
        )
        _ac1_rejection(
            self,
            "USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS",
            fixture=bytes(oversized_payload),
            expected_rejection="truncated file payload",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="bounds fixture",
                exact_two_zero_blocks=True,
            ),
        )

        self.assertEqual(
            physical["zip64_encryption_multidisk_or_overlapping_entry_ranges"],
            "PROHIBITED",
        )
        archives._reject_zip64(1, 1, 100, 100, "zip64 fixture")
        for values in (
            [0xFFFF, 1, 100, 100],
            [1, 0xFFFF, 100, 100],
            [1, 1, 0xFFFFFFFF, 100],
            [1, 1, 100, 0xFFFFFFFF],
        ):
            _ac1_rejection(
                self,
                "ZIP64_PROHIBITED",
                fixture=canonical.canonicalize(values),
                expected_rejection="ZIP64 is outside",
                operation=lambda exact: archives._reject_zip64(
                    *canonical.load_canonical(exact, "zip64 fixture"),
                    "zip64 fixture",
                ),
            )

        archives._reject_zip_encryption(0, "encryption fixture", 0)
        _ac1_rejection(
            self,
            "ZIP_ENCRYPTION_PROHIBITED",
            fixture=b"1",
            expected_rejection="encrypted ZIP entries are prohibited",
            operation=lambda exact: archives._reject_zip_encryption(
                int(exact), "encryption fixture", 0
            ),
        )

        archives._require_single_disk_zip(0, 0, 1, 1, "multidisk fixture")
        for values, rejection in (
            ([1, 0, 1, 1], "multi-disk ZIP archives are prohibited"),
            ([0, 1, 1, 1], "multi-disk ZIP archives are prohibited"),
            ([0, 0, 0, 1], "split central directories are prohibited"),
        ):
            _ac1_rejection(
                self,
                "ZIP_MULTIDISK_PROHIBITED",
                fixture=canonical.canonicalize(values),
                expected_rejection=rejection,
                operation=lambda exact: archives._require_single_disk_zip(
                    *canonical.load_canonical(exact, "multidisk fixture"),
                    "multidisk fixture",
                ),
            )

        archives._require_nonoverlapping_zip_ranges(
            ordered_offsets=[0, 100], label="range fixture"
        )
        _ac1_rejection(
            self,
            "ZIP_OVERLAPPING_ENTRY_RANGES",
            fixture=canonical.canonicalize([0, 0]),
            expected_rejection="local header offsets repeat",
            operation=lambda exact: archives._require_nonoverlapping_zip_ranges(
                ordered_offsets=canonical.load_canonical(exact, "range fixture"),
                label="range fixture",
            ),
        )
        _ac1_rejection(
            self,
            "ZIP_OVERLAPPING_ENTRY_RANGES",
            fixture=canonical.canonicalize([101, 100]),
            expected_rejection="overlaps another record",
            operation=lambda exact: archives._require_nonoverlapping_zip_ranges(
                data_end=canonical.load_canonical(exact, "range fixture")[0],
                boundary=canonical.load_canonical(exact, "range fixture")[1],
                label="range fixture",
            ),
        )

        central_values = (1, 2, 3)
        valid_descriptor = struct.pack("<3L", *central_values)
        archives._require_zip_data_descriptor_consistency(
            flags=0x08,
            descriptor=valid_descriptor,
            local_values=(0, 0, 0),
            central_values=central_values,
            label="descriptor fixture",
            index=0,
        )
        _ac1_rejection(
            self,
            "ZIP_DATA_DESCRIPTOR_CONSISTENCY",
            fixture=b"invalid extent",
            expected_rejection="invalid extent",
            operation=lambda exact: archives._require_zip_data_descriptor_consistency(
                flags=0x08,
                descriptor=exact,
                local_values=(0, 0, 0),
                central_values=(0, 0, 0),
                label="descriptor fixture",
                index=0,
            ),
        )
        _ac1_rejection(
            self,
            "ZIP_DATA_DESCRIPTOR_CONSISTENCY",
            fixture=b"undeclared",
            expected_rejection="undeclared bytes",
            operation=lambda exact: archives._require_zip_data_descriptor_consistency(
                flags=0,
                descriptor=exact,
                local_values=central_values,
                central_values=central_values,
                label="descriptor fixture",
                index=0,
            ),
        )
        _ac1_rejection(
            self,
            "ZIP_DATA_DESCRIPTOR_CONSISTENCY",
            fixture=canonical.canonicalize([0, 2, 3]),
            expected_rejection="local and central sizes or CRC differ",
            operation=lambda exact: archives._require_zip_data_descriptor_consistency(
                flags=0,
                descriptor=b"",
                local_values=tuple(
                    canonical.load_canonical(exact, "descriptor fixture")
                ),
                central_values=central_values,
                label="descriptor fixture",
                index=0,
            ),
        )
        for descriptor_values, local_values, rejection in (
            ((9, 2, 3), (0, 0, 0), "differs from its central row"),
            ((1, 9, 3), (0, 0, 0), "differs from its central row"),
            ((1, 2, 9), (0, 0, 0), "differs from its central row"),
            ((1, 2, 3), (9, 0, 0), "local descriptor placeholders"),
            ((1, 2, 3), (0, 9, 0), "local descriptor placeholders"),
            ((1, 2, 3), (0, 0, 9), "local descriptor placeholders"),
        ):
            fixture = canonical.canonicalize(
                {"descriptor": list(descriptor_values), "local": list(local_values)}
            )
            _ac1_rejection(
                self,
                "ZIP_DATA_DESCRIPTOR_CONSISTENCY",
                fixture=fixture,
                expected_rejection=rejection,
                operation=lambda exact: (
                    lambda values: archives._require_zip_data_descriptor_consistency(
                        flags=0x08,
                        descriptor=struct.pack("<3L", *values["descriptor"]),
                        local_values=tuple(values["local"]),
                        central_values=central_values,
                        label="descriptor fixture",
                        index=0,
                    )
                )(canonical.load_canonical(exact, "descriptor fixture")),
            )

    def test_ac1_ustar_parser_individual_enforcements(self) -> None:
        raw = _ustar(
            [
                {"path": f"entry-{index}", "content": b""}
                for index in range(5)
            ]
        )
        final_header = 4 * 512

        def mutate_header(location: slice, replacement: bytes) -> bytes:
            spoiled = bytearray(raw)
            spoiled[location] = replacement
            return _rewrite_ustar_header_checksum(
                bytes(spoiled), offset=final_header
            )

        base256_uid = mutate_header(
            slice(final_header + 108, final_header + 116),
            b"\x80" + (b"\0" * 7),
        )
        _ac1_rejection(
            self,
            "USTAR_BASE256_NUMERIC_FIELD",
            fixture=base256_uid,
            expected_rejection="base-256 tar integers are prohibited",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="simulator base256 fixture",
                exact_two_zero_blocks=True,
            ),
        )

        non_octal_uid = mutate_header(
            slice(final_header + 108, final_header + 116), b"0000008\0"
        )
        _ac1_rejection(
            self,
            "USTAR_ASCII_OCTAL_NUMERIC_FIELD",
            fixture=non_octal_uid,
            expected_rejection="expected an ASCII octal integer",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="simulator non-octal fixture",
                exact_two_zero_blocks=True,
            ),
        )

        for typeflag in (b"x", b"g", b"L", b"K", b"S"):
            unsupported_typeflag = mutate_header(
                slice(final_header + 156, final_header + 157), typeflag
            )
            _ac1_rejection(
                self,
                "USTAR_TYPEFLAG_ALLOWLIST",
                fixture=unsupported_typeflag,
                expected_rejection="unsupported tar typeflag",
                operation=lambda exact: archives.parse_ustar(
                    exact,
                    label="simulator typeflag fixture",
                    exact_two_zero_blocks=True,
                ),
            )
        unsupported_typeflag = mutate_header(
            slice(final_header + 156, final_header + 157), b"7"
        )
        _ac1_rejection(
            self,
            "USTAR_TYPEFLAG_ALLOWLIST",
            fixture=unsupported_typeflag,
            expected_rejection="unsupported tar typeflag",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="simulator typeflag fixture",
                exact_two_zero_blocks=True,
            ),
        )

    def test_ac1_ustar_structural_individual_enforcements(self) -> None:
        raw = _ustar([{"path": "ordinary", "content": b"x"}])
        archives.parse_ustar(raw, label="structural ustar control")

        wrong_magic = bytearray(raw)
        wrong_magic[257:263] = b"notust"
        wrong_magic = bytearray(
            _rewrite_ustar_header_checksum(bytes(wrong_magic))
        )
        _ac1_rejection(
            self,
            "USTAR_MAGIC_AND_VERSION",
            fixture=bytes(wrong_magic),
            expected_rejection="POSIX ustar headers",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar magic fixture",
                exact_two_zero_blocks=True,
            ),
        )

        wrong_version = bytearray(raw)
        wrong_version[263:265] = b"01"
        wrong_version = bytearray(
            _rewrite_ustar_header_checksum(bytes(wrong_version))
        )
        _ac1_rejection(
            self,
            "USTAR_MAGIC_AND_VERSION",
            fixture=bytes(wrong_version),
            expected_rejection="POSIX ustar headers",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar version fixture",
                exact_two_zero_blocks=True,
            ),
        )

        wrong_checksum = bytearray(raw)
        wrong_checksum[114] = ord("1")
        _ac1_rejection(
            self,
            "USTAR_HEADER_CHECKSUM",
            fixture=bytes(wrong_checksum),
            expected_rejection="header checksum",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar checksum fixture",
                exact_two_zero_blocks=True,
            ),
        )

        nonzero_padding = bytearray(raw)
        nonzero_padding[513] = 1
        _ac1_rejection(
            self,
            "USTAR_ZERO_PADDING_AFTER_PAYLOAD",
            fixture=bytes(nonzero_padding),
            expected_rejection="nonzero tar padding octets",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar padding fixture",
                exact_two_zero_blocks=True,
            ),
        )

        first = raw[:-1024]
        second = _ustar([{"path": "second", "content": b"y"}])
        header_after_zero = first + (b"\0" * 512) + second
        _ac1_rejection(
            self,
            "USTAR_NO_HEADER_AFTER_ZERO_BLOCK",
            fixture=header_after_zero,
            expected_rejection="nonzero header follows a zero block",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar header-after-zero fixture",
                exact_two_zero_blocks=True,
            ),
        )

        one_zero_block = raw[:-512]
        _ac1_rejection(
            self,
            "USTAR_TERMINATION_TWO_ZERO_BLOCKS",
            fixture=one_zero_block,
            expected_rejection="must end with at least 2 zero blocks",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="ustar termination fixture",
                exact_two_zero_blocks=True,
            ),
        )
        _ac1_rejection(
            self,
            "USTAR_TERMINATION_TWO_ZERO_BLOCKS",
            fixture=canonical.canonicalize([1024, 512]),
            expected_rejection="immediately after the last entry",
            operation=lambda exact: archives._require_ustar_terminator_immediately_after_last_entry(
                *canonical.load_canonical(exact, "terminator position fixture"),
                "ustar terminator position fixture",
            ),
        )

    def test_ustar_accepts_a_standard_full_width_checksum(self) -> None:
        component = unicodedata.normalize("NFC", "я" * 45)
        path = f"bg-open-wallet-synthetic.app/{component}/{component}"
        self.assertEqual(len(path.encode("utf-8")), 210)
        self.assertTrue(all(len(part.encode("utf-8")) <= 100 for part in path.split("/")))
        header = tarfile.TarInfo(path).tobuf(format=tarfile.USTAR_FORMAT)
        checksum_field = header[148:156]
        self.assertRegex(checksum_field, rb"^[1-7][0-7]{5}\x00 $")
        rows = archives.parse_ustar(
            header + (b"\0" * 1024), label="full-width checksum ustar"
        )
        self.assertEqual(rows[0]["path"], path)

    def test_ac1_outstanding_archive_rules_are_now_decided_from_octets(self) -> None:
        ipa = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": b"executable",
                },
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": b"plist",
                },
            ]
        )
        archives.validate_ipa_archive(ipa)
        _ac1_rejection(
            self,
            "ZIP_NO_PREPENDED_OR_TRAILING_BYTES",
            fixture=ipa + b"non-zip-octet",
            expected_rejection="prepended or trailing",
            operation=archives.validate_ipa_archive,
        )

        simulator = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        archives.validate_simulator_tar_archive(simulator)
        space_terminated = bytearray(simulator)
        self.assertEqual(space_terminated[108:116], b"0000000\0")
        space_terminated[108:116] = b"0000000 "
        archives.validate_simulator_tar_archive(
            _rewrite_ustar_header_checksum(bytes(space_terminated))
        )
        nonzero_padded = bytearray(simulator)
        nonzero_padded[108:116] = b"      0\0"
        nonzero_padded = bytearray(
            _rewrite_ustar_header_checksum(bytes(nonzero_padded))
        )
        with self.assertRaisesRegex(CanonicalError, "zero-padded ASCII octal"):
            archives.validate_simulator_tar_archive(bytes(nonzero_padded))

        component_a = "a" * 40
        component_b = "b" * 40
        component_c = "c" * 30
        root = "bg-open-wallet-synthetic.app"
        long_rows = [
            {"path": root + "/", "type": tarfile.DIRTYPE, "mode": 0o755},
            {
                "path": f"{root}/{component_a}/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": f"{root}/{component_a}/{component_b}/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": f"{root}/{component_a}/{component_b}/{component_c}",
                "content": b"ordinary",
            },
        ]
        canonical_split = _ustar(long_rows)
        for index, row in enumerate(long_rows):
            path_octets = row["path"].encode("utf-8")
            if len(path_octets) <= 100:
                continue
            split = max(
                position
                for position, octet in enumerate(path_octets)
                if octet == ord("/")
                and 0 < position <= 155
                and len(path_octets) - position - 1 <= 100
            )
            header = index * 512
            canonical_mutable = bytearray(canonical_split)
            canonical_name = path_octets[split + 1 :]
            canonical_prefix = path_octets[:split]
            canonical_mutable[header : header + 100] = (
                canonical_name + b"\0" * (100 - len(canonical_name))
            )
            canonical_mutable[header + 345 : header + 500] = (
                canonical_prefix + b"\0" * (155 - len(canonical_prefix))
            )
            canonical_split = _rewrite_ustar_header_checksum(
                bytes(canonical_mutable), offset=header
            )
        archives.validate_simulator_tar_archive(canonical_split)
        header_offset = 3 * 512
        alternate_prefix = f"{root}/{component_a}".encode("utf-8")
        alternate_name = f"{component_b}/{component_c}".encode("utf-8")
        nonlongest = bytearray(canonical_split)
        nonlongest[header_offset : header_offset + 100] = (
            alternate_name + b"\0" * (100 - len(alternate_name))
        )
        nonlongest[header_offset + 345 : header_offset + 500] = (
            alternate_prefix + b"\0" * (155 - len(alternate_prefix))
        )
        nonlongest = _rewrite_ustar_header_checksum(
            bytes(nonlongest), offset=header_offset
        )
        _ac1_rejection(
            self,
            "USTAR_NAME_PREFIX_SPLIT",
            fixture=nonlongest,
            expected_rejection="unique longest valid split",
            operation=archives.validate_simulator_tar_archive,
        )

        declared_plist = plistlib.dumps(
            {"CFBundleExecutable": "DeclaredExecutable"},
            fmt=plistlib.FMT_BINARY,
            sort_keys=True,
        )
        declared_rows = [
            {"path": root + "/", "type": tarfile.DIRTYPE, "mode": 0o755},
            {
                "path": root + "/DeclaredExecutable",
                "mode": 0o755,
                "content": b"not-mach-o-but-declared",
            },
            {"path": root + "/Info.plist", "content": declared_plist},
        ]
        archives.validate_simulator_tar_archive(_ustar(declared_rows))
        declared_rows[1]["mode"] = 0o644
        _ac1_rejection(
            self,
            "SIMULATOR_REGULAR_MODE_0755_OR_0644",
            fixture=_ustar(declared_rows),
            expected_rejection="must be 0755",
            operation=archives.validate_simulator_tar_archive,
        )

    def test_apk_and_ipa_reject_distinct_names_for_one_resolved_path(self) -> None:
        apk = _zip_bytes(
            [
                {"path": "dir/file", "content": b"first"},
                {"path": "dir//file", "content": b"replacement"},
            ]
        )
        with self.assertRaisesRegex(CanonicalError, "duplicate path"):
            archives.validate_apk_archive(apk)

        ipa = _zip_bytes(
            [
                {"path": "Payload/App.app/Info.plist", "content": b"first"},
                {
                    "path": "Payload/App.app//Info.plist",
                    "content": b"replacement",
                },
            ]
        )
        with self.assertRaisesRegex(CanonicalError, "duplicate path"):
            archives.validate_ipa_archive(ipa)

    @covers_abuse_cases("ZIP_HEADER_IDENTITY_SUBSTITUTION")
    def test_zip_local_and_central_headers_are_bound(self) -> None:
        raw = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": b"executable",
                },
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": b"plist",
                },
            ]
        )
        archives.validate_ipa_archive(raw)
        local = raw.index(b"PK\x03\x04")
        spoiled = bytearray(raw)
        spoiled[local + 8 : local + 10] = struct.pack("<H", zipfile.ZIP_STORED)
        _mapped_rejection(
            self,
            "ZIP_HEADER_IDENTITY_SUBSTITUTION",
            fixture=bytes(spoiled),
            expected_rejection="local and central",
            operation=archives.validate_ipa_archive,
        )

        identity_cases = (
            (
                b"central-directory-offset-identity",
                archives._require_zip_local_offset_identity,
                (b"not-local", "zip identity fixture", 0),
            ),
            (
                b"local-central-name-identity",
                archives._require_zip_local_name_identity,
                (b"local", b"central", "zip identity fixture", 0),
            ),
            (
                b"local-central-flags-identity",
                archives._require_zip_local_flags_identity,
                (1, 0, "zip identity fixture", 0),
            ),
            (
                b"local-central-method-identity",
                archives._require_zip_local_method_identity,
                (1, 0, "zip identity fixture", 0),
            ),
            (
                b"local-central-crc-identity",
                archives._require_zip_local_crc_identity,
                (1, 2, 0, "zip identity fixture", 0),
            ),
            (
                b"local-central-compressed-size-identity",
                archives._require_zip_local_compressed_size_identity,
                (1, 2, 0, "zip identity fixture", 0),
            ),
            (
                b"local-central-uncompressed-size-identity",
                archives._require_zip_local_uncompressed_size_identity,
                (1, 2, 0, "zip identity fixture", 0),
            ),
        )
        for fixture, check, arguments in identity_cases:
            _ac1_rejection(
                self,
                "ZIP_LOCAL_CENTRAL_HEADER_IDENTITY",
                fixture=fixture,
                expected_rejection="local and central header identity differs",
                operation=lambda _exact, enforce=check, values=arguments: enforce(
                    *values
                ),
            )
        _ac1_rejection(
            self,
            "ZIP_LOCAL_CENTRAL_HEADER_IDENTITY",
            fixture=b"sizes",
            expected_rejection="local and central header identity differs",
            operation=lambda _exact: archives._require_zip_local_sizes_identity(
                (1, 1), (2, 2), 0, "zip identity fixture", 0
            ),
        )

    @covers_abuse_cases("ARCHIVE_SYMLINK_CYCLE")
    def test_ipa_and_simulator_symlink_cycles_reject(self) -> None:
        ipa = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": b"executable",
                },
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": b"plist",
                },
                {
                    "path": "Payload/BGOpenWallet.app/A",
                    "mode": 0o120777,
                    "content": b"B",
                },
                {
                    "path": "Payload/BGOpenWallet.app/B",
                    "mode": 0o120777,
                    "content": b"A",
                },
            ]
        )
        _mapped_rejection(
            self,
            "ARCHIVE_SYMLINK_CYCLE",
            fixture=ipa,
            expected_rejection="symbolic-link cycle",
            operation=archives.validate_ipa_archive,
        )

        simulator = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/A",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "B",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/B",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "A",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        with self.assertRaisesRegex(CanonicalError, "symbolic-link cycle"):
            archives.validate_simulator_tar_archive(simulator)

        component_ipa = _zip_bytes(
            [
                {
                    "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                    "content": b"executable",
                },
                {
                    "path": "Payload/BGOpenWallet.app/Info.plist",
                    "content": b"plist",
                },
                {
                    "path": "Payload/BGOpenWallet.app/A",
                    "mode": 0o120777,
                    "content": b"B/child",
                },
                {
                    "path": "Payload/BGOpenWallet.app/B",
                    "mode": 0o120777,
                    "content": b"A/child",
                },
            ]
        )
        with self.assertRaisesRegex(CanonicalError, "symbolic-link cycle"):
            archives.validate_ipa_archive(component_ipa)

        component_simulator = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/A",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "B/child",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/B",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "A/child",
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        _ac1_rejection(
            self,
            "ARCHIVE_SYMLINK_CYCLE",
            fixture=component_simulator,
            expected_rejection="symbolic-link cycle",
            operation=archives.validate_simulator_tar_archive,
        )

    def test_all_three_profile_scan_artifact_roles_dispatch_to_their_parser(self) -> None:
        key = _fixture_p256_spki("irrelevant scan key")
        class ParserReached(Exception):
            pass

        cases = (
            (
                "SCAN_android-verifier-apk_ARTIFACT_DIGEST",
                "validate_apk_archive",
            ),
            (
                "SCAN_android-wallet-apk_ARTIFACT_DIGEST",
                "validate_apk_archive",
            ),
            (
                "SCAN_ios-wallet-physical-ipa_ARTIFACT_DIGEST",
                "validate_ipa_archive",
            ),
        )
        for role, parser in cases:
            with self.subTest(role=role), mock.patch.object(
                archives, parser, side_effect=ParserReached(role)
            ):
                with self.assertRaisesRegex(ParserReached, role):
                    publication._validate_role_bytes(  # type: ignore[attr-defined]
                        role,
                        b"validity is decided only by the selected parser",
                        role_objects={},
                        time_proof_public_key_spki_der=key,
                        dsse_public_key_spki_der=key,
                    )

    @covers_abuse_cases("ARCHIVE_PATH_ESCAPE")
    def test_ipa_component_containment_check_is_independently_exercised(self) -> None:
        ipa_rows = [
            {
                "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                "content": b"executable",
            },
            {
                "path": "Payload/BGOpenWallet.app/Info.plist",
                "content": b"plist",
            },
        ]
        archives.validate_ipa_archive(_zip_bytes(ipa_rows))
        simulator_rows = [
            {
                "path": "bg-open-wallet-synthetic.app/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                "mode": 0o755,
                "content": MACH_O_FIXTURE,
            },
        ]
        archives.validate_simulator_tar_archive(_ustar(simulator_rows))
        mapped_fixture = _zip_bytes(
            [
                *ipa_rows,
                {
                    "path": "Payload/BGOpenWallet.application/ordinary-file",
                    "content": b"outside the component root",
                },
            ]
        )
        _mapped_rejection(
            self,
            "ARCHIVE_PATH_ESCAPE",
            ac1_property="ARCHIVE_CONTAINMENT_BY_RESOLVED_COMPONENTS",
            fixture=mapped_fixture,
            expected_rejection="outside the sole Payload app bundle",
            expected_value=False,
            operation=lambda _exact: archives._path_is_at_or_below(
                "Payload/BGOpenWallet.application/ordinary-file",
                "Payload/BGOpenWallet.app",
            ),
        )

    @covers_abuse_cases("ARCHIVE_USTAR_CONFUSION")
    def test_simulator_component_containment_check_is_independently_exercised(self) -> None:
        rows = [
            {
                "path": "bg-open-wallet-synthetic.app/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                "mode": 0o755,
                "content": b"executable",
            },
            {
                "path": "bg-open-wallet-synthetic.application",
                "content": b"outside the component root",
            },
        ]
        with mock.patch.object(
            archives,
            "_simulator_executable_paths",
            return_value={"bg-open-wallet-synthetic.app/BGOpenWallet"},
        ):
            _mapped_rejection(
                self,
                "ARCHIVE_USTAR_CONFUSION",
                fixture=_ustar(rows),
                expected_rejection="every entry must live under",
                operation=archives.validate_simulator_tar_archive,
            )

    def test_ipa_positive_and_byte_level_negatives(self) -> None:
        rows = [
            {
                "path": "Payload/BGOpenWallet.app/BGOpenWallet",
                "content": b"executable",
            },
            {
                "path": "Payload/BGOpenWallet.app/Info.plist",
                "content": b"plist",
            },
        ]
        raw = _zip_bytes(rows)
        result = archives.validate_ipa_archive(raw)
        self.assertEqual(result["payload_app_bundle"], "BGOpenWallet.app")

        with self.assertRaises(CanonicalError):
            archives.validate_ipa_archive(b"prefix" + raw)
        with self.assertRaises(CanonicalError):
            archives.validate_ipa_archive(raw + b"suffix")
        for spoiled in (
            [*rows, {"path": "Payload/Second.app/Second", "content": b"x"}],
            [*rows, {"path": "Payload/BGOpenWallet.app/../escape", "content": b"x"}],
            [*rows, {"path": "/Payload/BGOpenWallet.app/abs", "content": b"x"}],
            [*rows, {"path": "Payload/BGOpenWallet.app/x", "method": zipfile.ZIP_BZIP2, "content": b"x"}],
            [*rows, {"path": "Payload/BGOpenWallet.app/INFO.PLIST", "content": b"x"}],
            [
                *rows,
                {
                    "path": "Payload/BGOpenWallet.app/link",
                    "mode": 0o120777,
                    "content": b"../../../etc/passwd",
                },
            ],
            [
                *rows,
                {
                    "path": "Payload/BGOpenWallet.application/evil",
                    "content": b"evil",
                },
                {
                    "path": "Payload/BGOpenWallet.app/link",
                    "mode": 0o120777,
                    "content": b"../BGOpenWallet.application/evil",
                },
            ],
        ):
            with self.assertRaises(CanonicalError, msg=str(spoiled[-1])):
                archives.validate_ipa_archive(_zip_bytes(spoiled))

    def test_ustar_magic_and_version_are_required_after_checksum_recomputation(self) -> None:
        raw = _ustar([{"path": "file", "content": b"content"}])
        mutations = (
            (slice(257, 263), b"notar\0"),
            (slice(263, 265), b"99"),
        )
        for location, replacement in mutations:
            with self.subTest(location=(location.start, location.stop)):
                spoiled = bytearray(raw)
                spoiled[location] = replacement
                exact = _rewrite_ustar_header_checksum(bytes(spoiled))
                with self.assertRaisesRegex(
                    CanonicalError, "every entry must use POSIX ustar headers"
                ):
                    archives.parse_ustar(exact, label="ustar identity fixture")

    def test_ustar_requires_two_end_of_archive_zero_blocks(self) -> None:
        raw = _ustar([{"path": "file", "content": b"content"}])
        one_zero_block = raw[:-512]
        with self.assertRaisesRegex(CanonicalError, "must end with at least 2 zero blocks"):
            archives.parse_ustar(one_zero_block, label="ustar terminator fixture")

    def test_simulator_rejects_every_octet_after_its_exact_terminator(self) -> None:
        raw = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        archives.validate_simulator_tar_archive(raw)
        _ac1_rejection(
            self,
            "USTAR_NO_TRAILING_OCTETS",
            fixture=raw + (b"\0" * 512),
            expected_rejection="exactly 2 512-octet zero blocks and no trailing octets",
            operation=archives.validate_simulator_tar_archive,
        )
        nonzero_trailing_block = b"nonzero" + (b"\0" * (512 - len(b"nonzero")))
        _ac1_rejection(
            self,
            "USTAR_NO_TRAILING_OCTETS",
            fixture=raw + nonzero_trailing_block,
            expected_rejection="nonzero octets follow the tar terminator",
            operation=lambda exact: archives.parse_ustar(
                exact,
                label="generic ustar trailing fixture",
                exact_two_zero_blocks=False,
            ),
        )

    def test_simulator_ustar_header_utf8_decision(self) -> None:
        for field_name in ("name", "prefix", "link target", "uname", "gname"):
            _ac1_rejection(
                self,
                "USTAR_HEADER_FIELD_UTF8",
                fixture=b"\xff",
                expected_rejection="expected UTF-8",
                operation=lambda exact, field=field_name: archives._tar_simulator_header_text(
                    exact, f"simulator {field} UTF-8 fixture"
                ),
            )

    def test_extracted_tar_utf8_checks_preserve_zero_one_two_octet_admission_and_output(
        self,
    ) -> None:
        """Compare both extracted lanes with the former strict decoder exhaustively."""

        def fields():
            yield b""
            for first in range(256):
                yield bytes((first,))
            for first in range(256):
                for second in range(256):
                    yield bytes((first, second))

        for parser in (
            archives._tar_oci_path_text,
            archives._tar_simulator_header_text,
        ):
            expected_hash = hashlib.sha256()
            extracted_hash = hashlib.sha256()
            compared = 0
            for field in fields():
                compared += 1
                prefix = field.split(b"\0", 1)[0]
                try:
                    expected_text = prefix.decode("utf-8")
                except UnicodeDecodeError:
                    expected = b"REJECT"
                else:
                    expected = b"ADMIT\0" + expected_text.encode("utf-8")

                try:
                    extracted_text = parser(field, "extracted UTF-8 equivalence")
                except CanonicalError:
                    extracted = b"REJECT"
                else:
                    extracted = b"ADMIT\0" + extracted_text.encode("utf-8")

                expected_hash.update(len(field).to_bytes(1, "big") + field + expected)
                extracted_hash.update(len(field).to_bytes(1, "big") + field + extracted)
                if extracted != expected:
                    self.fail(
                        f"{parser.__name__} changed admission/output for {field!r}: "
                        f"expected {expected!r}, got {extracted!r}"
                    )

            self.assertEqual(compared, 1 + 256 + (256 * 256))
            self.assertEqual(extracted_hash.hexdigest(), expected_hash.hexdigest())

    def test_simulator_parser_checks_reach_the_simulator_decision(self) -> None:
        valid_raw = _ustar(
            [
                {
                    "path": "bg-open-wallet-synthetic.app/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                    "mode": 0o755,
                    "content": MACH_O_FIXTURE,
                },
            ]
        )
        valid_entries = archives.parse_ustar(
            valid_raw,
            label="simulator parser control",
            exact_two_zero_blocks=True,
        )

        def through_simulator(
            fixture: bytes, check: Callable[[bytes], None]
        ) -> dict[str, Any]:
            def isolated_parser(_raw: bytes, **_kwargs: Any) -> list[dict[str, Any]]:
                check(fixture)
                return copy.deepcopy(valid_entries)

            with mock.patch.object(archives, "parse_ustar", new=isolated_parser):
                return archives.validate_simulator_tar_archive(fixture)

        _ac1_rejection(
            self,
            "USTAR_BLOCK_ALIGNMENT",
            fixture=b"x" * 513,
            expected_rejection="not 512-octet aligned",
            operation=lambda exact: through_simulator(
                exact,
                lambda value: archives._require_ustar_block_alignment(
                    len(value), "alignment fixture"
                ),
            ),
        )
        _ac1_rejection(
            self,
            "USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS",
            fixture=canonical.canonicalize([1025, 1024]),
            expected_rejection="truncated file payload",
            operation=lambda exact: through_simulator(
                exact,
                lambda value: archives._require_ustar_declared_payload_bounds(
                    *canonical.load_canonical(value, "bounds fixture"),
                    "bounds fixture",
                ),
            ),
        )
        _ac1_rejection(
            self,
            "USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS",
            fixture=canonical.canonicalize([1536, 1024]),
            expected_rejection="truncated file payload",
            operation=lambda exact: through_simulator(
                exact,
                lambda value: archives._require_ustar_padded_payload_bounds(
                    *canonical.load_canonical(value, "padded bounds fixture"),
                    "padded bounds fixture",
                ),
            ),
        )
        _ac1_rejection(
            self,
            "USTAR_NO_HEADER_AFTER_ZERO_BLOCK",
            fixture=b"1",
            expected_rejection="nonzero header follows a zero block",
            operation=lambda exact: through_simulator(
                exact,
                lambda value: archives._reject_ustar_header_after_zero_block(
                    int(value), "header-after-zero fixture"
                ),
            ),
        )

    @covers_abuse_cases("OCI_TAR_TRAILING_NONZERO")
    def test_oci_layer_rejects_nonzero_octets_after_the_tar_terminator(self) -> None:
        logical = _ustar([{"path": "one.txt", "content": b"one"}])
        payload = b"PAYLOAD" + (b"\0" * (512 - len(b"PAYLOAD")))
        stored = logical + (b"\0" * (10240 - len(logical) - len(payload))) + payload
        self.assertEqual(len(stored), 10240)
        compressed = gzip.compress(stored, mtime=0)
        _mapped_rejection(
            self,
            "OCI_TAR_TRAILING_NONZERO",
            fixture=compressed,
            expected_rejection="oci layer: nonzero octets follow the tar terminator",
            operation=lambda exact: oci.validate_layer_archive(
                exact,
                media_type="application/vnd.oci.image.layer.v1.tar+gzip",
            ),
        )

    def test_ustar_rejects_nonzero_file_padding(self) -> None:
        raw = bytearray(_ustar([{"path": "file", "content": b"x"}]))
        raw[512 + 1] = 1
        with self.assertRaisesRegex(CanonicalError, "nonzero tar padding octets"):
            archives.parse_ustar(bytes(raw), label="ustar padding fixture")

    def test_ustar_rejects_a_nonzero_header_after_one_zero_block(self) -> None:
        first = _ustar([{"path": "first", "content": b"first"}])[:-1024]
        second = _ustar([{"path": "second", "content": b"second"}])
        separated = first + (b"\0" * 512) + second
        with self.assertRaisesRegex(CanonicalError, "nonzero header follows a zero block"):
            archives.parse_ustar(separated, label="ustar zero/header fixture")

    def test_simulator_ustar_positive_and_negatives(self) -> None:
        rows = [
            {
                "path": "bg-open-wallet-synthetic.app/",
                "type": tarfile.DIRTYPE,
                "mode": 0o755,
            },
            {
                "path": "bg-open-wallet-synthetic.app/BGOpenWallet",
                "mode": 0o755,
                "content": MACH_O_FIXTURE,
            },
            {
                "path": "bg-open-wallet-synthetic.app/Info.plist",
                "content": b"plist",
            },
        ]
        raw = _ustar(rows)
        archives.validate_simulator_tar_archive(raw)
        with self.assertRaises(CanonicalError):
            archives.validate_simulator_tar_archive(raw + (b"\0" * 512))
        for spoiled in (
            [*rows, {"path": "bg-open-wallet-synthetic.app/dev", "type": tarfile.CHRTYPE}],
            [*rows, {"path": "bg-open-wallet-synthetic.app/hard", "type": tarfile.LNKTYPE}],
            [*rows, {"path": "elsewhere/file", "content": b"x"}],
            [
                *rows,
                {
                    "path": "bg-open-wallet-synthetic.app/link",
                    "type": tarfile.SYMTYPE,
                    "mode": 0o777,
                    "linkname": "../bg-open-wallet-synthetic.application/evil",
                },
                {
                    "path": "bg-open-wallet-synthetic.application/",
                    "type": tarfile.DIRTYPE,
                    "mode": 0o755,
                },
                {
                    "path": "bg-open-wallet-synthetic.application/evil",
                    "content": b"evil",
                },
            ],
        ):
            with self.assertRaises(CanonicalError):
                archives.validate_simulator_tar_archive(_ustar(spoiled))
        stamped = copy.deepcopy(rows)
        stamped[1]["mtime"] = 1754006400
        with self.assertRaises(CanonicalError):
            archives.validate_simulator_tar_archive(_ustar(stamped))
        orphan = [
            rows[0],
            rows[1],
            {"path": "bg-open-wallet-synthetic.app/sub/deep", "content": b"x"},
        ]
        with self.assertRaises(CanonicalError):
            archives.validate_simulator_tar_archive(_ustar(orphan))
        out_of_order = [rows[0], rows[2], rows[1]]
        with self.assertRaises(CanonicalError):
            archives.validate_simulator_tar_archive(_ustar(out_of_order))
        corrupted = bytearray(raw)
        corrupted[0] ^= 1
        with self.assertRaises(CanonicalError) as raised:
            archives.validate_simulator_tar_archive(bytes(corrupted))
        self.assertIn("checksum", str(raised.exception))


class MobileAssessmentTests(unittest.TestCase):
    @staticmethod
    def _tool_row() -> dict:
        toolchains = json.loads(
            (REPOSITORY_ROOT / "scripts/build/toolchains.lock.json").read_text(encoding="utf-8")
        )
        return toolchains["mobile_static_assessment"]

    def _qualification_lock(
        self, *, row: dict | None = None, platform: str = "ANDROID", **changes
    ) -> bytes:
        toolchains_raw = (
            REPOSITORY_ROOT / mobile_assessment.TOOLCHAINS_LOCK_PATH
        ).read_bytes()
        value = {
            "schema_version": 1,
            "profile_id": artifact_set_module.PROFILE_ID,
            "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
            "owner_task": "BGOW-001.48" if platform == "ANDROID" else "BGOW-001.49",
            "status": "ACCEPTED_QUALIFICATION_INPUT",
            "run_id": FIXTURE_RUN_ID,
            "toolchains_lock_sha256": canonical.sha256_hex(toolchains_raw),
            "static_assessment_tool": self._tool_row() if row is None else row,
        }
        value.update(changes)
        return canonical.canonicalize(value)

    def _result(self, qualification_lock: bytes, **changes) -> dict:
        row = self._tool_row()
        toolchains_raw = (
            REPOSITORY_ROOT / mobile_assessment.TOOLCHAINS_LOCK_PATH
        ).read_bytes()
        value = {
            "schema_version": 1,
            "profile_id": artifact_set_module.PROFILE_ID,
            "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
            "run_id": FIXTURE_RUN_ID,
            "platform": "ANDROID",
            "artifact_id": "android-wallet-apk",
            "artifact_sha256": "a" * 64,
            "assessment_request_sha256": "b" * 64,
            "qualification_lock_sha256": canonical.sha256_hex(qualification_lock),
            "toolchains_lock_sha256": canonical.sha256_hex(toolchains_raw),
            "static_assessment_tool": row,
            "assessed_at": "2026-08-01T00:00:00Z",
            "trusted_time_proof_jws_sha256": "e" * 64,
            "redaction_evidence_sha256": "f" * 64,
            "findings": [],
            "counts": {
                "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
                "INFO": 0, "UNKNOWN": 0, "ALLOWLISTED": 0,
            },
            "allowlist_matches": [],
            "outcome": "PASS",
        }
        value.update(changes)
        return value

    @covers_abuse_cases("MOBSF_MALFORMED_FINDING")
    def test_each_mobsf_finding_is_schema_validated_before_counting(self) -> None:
        qualification = self._qualification_lock()
        malformed = self._result(
            qualification,
            findings=[{"severity": "INFO"}],
            counts={
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 1,
                "UNKNOWN": 0,
                "ALLOWLISTED": 0,
            },
        )
        _mapped_rejection(
            self,
            "MOBSF_MALFORMED_FINDING",
            fixture=canonical.canonicalize(malformed),
            expected_rejection="finding|exact fields mismatch",
            operation=lambda exact: mobile_assessment.validate_normalized_result(
                exact,
                accepted_qualification_lock_bytes=qualification,
            ),
        )

    @covers_abuse_cases("MOBSF_COORDINATED_LOCK_DRIFT")
    def test_the_authoritative_row_must_be_byte_identical_in_both_locks(self) -> None:
        row = self._tool_row()
        qualification = self._qualification_lock()
        mobile_assessment.validate_normalized_result(
            canonical.canonicalize(self._result(qualification)),
            accepted_qualification_lock_bytes=qualification,
        )

        drifted = dict(row)
        drifted["version"] = "4.5.2"
        drifted_qualification = self._qualification_lock(row=drifted)
        # Keep the result and authoritative toolchains row identical.  This
        # isolates the qualification-lock comparison: deleting only that
        # comparison must make this named regression fail.
        _mapped_rejection(
            self,
            "MOBSF_COORDINATED_LOCK_DRIFT",
            fixture=canonical.canonicalize(self._result(drifted_qualification)),
            expected_rejection="platform qualification lock",
            operation=lambda exact: mobile_assessment.validate_normalized_result(
                exact,
                accepted_qualification_lock_bytes=drifted_qualification,
            ),
        )
        with self.assertRaises(CanonicalError) as raised:
            mobile_assessment.validate_normalized_result(
                canonical.canonicalize(
                    self._result(
                        drifted_qualification, static_assessment_tool=drifted
                    )
                ),
                accepted_qualification_lock_bytes=drifted_qualification,
            )
        self.assertIn("byte-identical", str(raised.exception))

        wrong_status = self._qualification_lock(status="PENDING")
        with self.assertRaises(CanonicalError) as raised:
            mobile_assessment.validate_normalized_result(
                canonical.canonicalize(self._result(wrong_status)),
                accepted_qualification_lock_bytes=wrong_status,
            )
        self.assertIn("status", str(raised.exception))

        for field in ("qualification_lock_sha256", "toolchains_lock_sha256"):
            with self.assertRaises(CanonicalError, msg=field) as raised:
                mobile_assessment.validate_normalized_result(
                    canonical.canonicalize(
                        self._result(qualification, **{field: "f" * 64})
                    ),
                    accepted_qualification_lock_bytes=qualification,
                )
            self.assertIn(field, str(raised.exception))

    @covers_abuse_cases("MOBSF_NONPASS_PUBLICATION")
    def test_a_non_pass_outcome_rejects_before_dsse_or_native_evidence(self) -> None:
        qualification = self._qualification_lock()
        for outcome in ("FAIL", "INDETERMINATE", "pass", ""):
            with self.assertRaises(CanonicalError, msg=outcome) as raised:
                mobile_assessment.validate_normalized_result(
                    canonical.canonicalize(
                        self._result(qualification, outcome=outcome)
                    ),
                    accepted_qualification_lock_bytes=qualification,
                )
            self.assertIn("outcome", str(raised.exception))

        # Isolate the semantic guard from the generated schema's independent
        # PASS const.  Deleting only _require_pass_outcome must make this exact
        # regression fail instead of remaining green at the schema neighbour.
        schema_admitted_nonpass = self._result(qualification, outcome="FAIL")
        with mock.patch.object(
            evidence,
            "validate_generated_evidence",
            return_value=schema_admitted_nonpass,
        ):
            _mapped_rejection(
                self,
                "MOBSF_NONPASS_PUBLICATION",
                fixture=canonical.canonicalize(schema_admitted_nonpass),
                expected_rejection="outcome",
                operation=lambda exact: mobile_assessment.validate_normalized_result(
                    exact,
                    accepted_qualification_lock_bytes=qualification,
                ),
            )

    def test_a_severity_count_that_does_not_recompute_rejects(self) -> None:
        qualification = self._qualification_lock()
        counts = {
            "CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
            "INFO": 0, "UNKNOWN": 0, "ALLOWLISTED": 0,
        }
        with self.assertRaises(CanonicalError):
            mobile_assessment.validate_normalized_result(
                canonical.canonicalize(
                    self._result(qualification, counts=counts)
                ),
                accepted_qualification_lock_bytes=qualification,
            )

    def test_a_wrong_platform_artifact_pair_rejects(self) -> None:
        qualification = self._qualification_lock()
        with self.assertRaises(CanonicalError):
            mobile_assessment.validate_normalized_result(
                canonical.canonicalize(
                    self._result(
                        qualification,
                        platform="IOS",
                        artifact_id="android-wallet-apk",
                    )
                ),
                accepted_qualification_lock_bytes=qualification,
            )

    def test_publication_result_dispatch_reaches_the_mobsf_semantic_validator(
        self,
    ) -> None:
        qualification = self._qualification_lock()
        qualifications = {"android-wallet-apk": qualification}
        key = _fixture_p256_spki("MobSF publication semantic fixture")
        valid = self._result(qualification)
        publication._validate_role_bytes(  # type: ignore[attr-defined]
            "SCAN_android-wallet-apk_RESULT_DIGEST",
            canonical.canonicalize(valid),
            role_objects={},
            time_proof_public_key_spki_der=key,
            dsse_public_key_spki_der=key,
            qualification_locks_by_artifact_id=qualifications,
        )
        drifted = copy.deepcopy(valid)
        drifted["static_assessment_tool"]["version"] = "4.5.2"
        drifted["counts"]["HIGH"] = 7
        with self.assertRaisesRegex(CanonicalError, "byte-identical"):
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "SCAN_android-wallet-apk_RESULT_DIGEST",
                canonical.canonicalize(drifted),
                role_objects={},
                time_proof_public_key_spki_der=key,
                dsse_public_key_spki_der=key,
                qualification_locks_by_artifact_id=qualifications,
            )


class PublicationRoutingTests(unittest.TestCase):
    @covers_abuse_cases("TRIVY_PUBLICATION_SELF_ORIGIN")
    def test_trivy_publication_values_use_independent_expected_objects(self) -> None:
        key = _fixture_p256_spki("independent Trivy publication fixture")
        source_commit = "a" * 40
        preactivation = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
                "owner_task": "BGOW-001.04",
                "baseline_versions_lock_sha256": "1" * 64,
                "tool_id": "TRIVY",
                "source_commit": source_commit,
                "image_digest": "sha256:" + "2" * 64,
                "rebuild_recipe_digest": "sha256:" + "3" * 64,
                "source_diff_digest": "sha256:" + "4" * 64,
                "review_evidence_digest": "sha256:" + "5" * 64,
                "vulnerability_feed_bundle_digest": "sha256:" + "6" * 64,
                "vulnerability_feed_snapshot_at": "2026-08-01T00:00:00Z",
            }
        )
        common = {
            "role_objects": {"TRIVY_PREACTIVATION_DIGEST": preactivation},
            "time_proof_public_key_spki_der": key,
            "dsse_public_key_spki_der": key,
        }
        rebuild = canonical.canonicalize(
            {
                "schema_version": 1,
                "tool_id": "TRIVY",
                "tool_version": "0.0.0-fixture",
                "source_commit": "b" * 40,
                "builder": "CLEAN_INDEPENDENT",
                "network": "DISABLED",
                "secrets": "NONE",
                "source_mount": "READ_ONLY",
                "commands": [["go", "build", "./cmd/trivy"]],
            }
        )
        _mapped_rejection(
            self,
            "TRIVY_PUBLICATION_SELF_ORIGIN",
            fixture=rebuild,
            expected_rejection="source_commit",
            operation=lambda exact: publication._validate_role_bytes(  # type: ignore[attr-defined]
                "TRIVY_REBUILD_RECIPE_DIGEST", exact, **common
            ),
        )
        source_diff = canonical.canonicalize(
            {
                "schema_version": 1,
                "source_commit": "b" * 40,
                "known_safe_source_commit": "c" * 40,
                "changed_paths": [],
                "binary_changes": False,
            }
        )
        with self.assertRaisesRegex(CanonicalError, "source_commit"):
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "TRIVY_SOURCE_DIFF_DIGEST", source_diff, **common
            )
        manifest_raw = b"independently supplied image manifest"
        review = canonical.canonicalize(
            {
                "schema_version": 1,
                "source_diff_digest": "d" * 64,
                "image_digest": "sha256:" + canonical.sha256_hex(manifest_raw),
                "reviewer_roles": ["SECURITY", "SUPPLY_CHAIN"],
                "reviewed_at": "2026-08-01T00:00:00Z",
                "outcome": "PASS",
            }
        )
        review_objects = {
            "TRIVY_SOURCE_DIFF_DIGEST": source_diff,
            "TRIVY_IMAGE_MANIFEST_DIGEST": manifest_raw,
        }
        with self.assertRaisesRegex(CanonicalError, "source_diff_digest"):
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "TRIVY_REVIEW_EVIDENCE_DIGEST",
                review,
                role_objects=review_objects,
                time_proof_public_key_spki_der=key,
                dsse_public_key_spki_der=key,
            )
        wrong_image = canonical.canonicalize(
            {
                "schema_version": 1,
                "source_diff_digest": canonical.sha256_hex(source_diff),
                "image_digest": "sha256:" + "e" * 64,
                "reviewer_roles": ["SECURITY", "SUPPLY_CHAIN"],
                "reviewed_at": "2026-08-01T00:00:00Z",
                "outcome": "PASS",
            }
        )
        with self.assertRaisesRegex(CanonicalError, "image_digest"):
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "TRIVY_REVIEW_EVIDENCE_DIGEST",
                wrong_image,
                role_objects=review_objects,
                time_proof_public_key_spki_der=key,
                dsse_public_key_spki_der=key,
            )

    @covers_abuse_cases("OCI_LAYER_MEDIA_TYPE_NARROWING")
    def test_publication_accepts_every_profile_permitted_oci_layer_media_type(
        self,
    ) -> None:
        profile = load_profile()
        expected_media_types = tuple(
            profile["distribution"]["release_artifact_set"]
            ["oci_artifact_byte_contract"]["layer_media_type_allowlist"]
        )
        contract = publication.derive_publication_role_contract(profile)[
            "TRIVY_IMAGE_LAYER_DIGESTS[0]"
        ]
        self.assertEqual(contract.allowed_media_types, expected_media_types)
        self.assertEqual(oci.LAYER_MEDIA_TYPE_ALLOWLIST, expected_media_types)
        key = _fixture_p256_spki("OCI layer media fixture")
        compressors = {
            "application/vnd.oci.image.layer.v1.tar": lambda value: value,
            "application/vnd.oci.image.layer.v1.tar+gzip": lambda value: gzip.compress(
                value, mtime=0
            ),
            "application/vnd.oci.image.layer.v1.tar+zstd": _zstd_compress,
        }
        valid_tar = _ustar([{"path": "root/file", "content": b"content"}])
        unsafe_tar = _ustar([{"path": "../escape", "content": b"content"}])
        for media_type in expected_media_types:
            with self.subTest(media_type=media_type):
                layer = compressors[media_type](valid_tar)
                manifest = canonical.canonicalize(
                    {
                        "schemaVersion": 2,
                        "mediaType": oci.MANIFEST_MEDIA_TYPE,
                        "config": {
                            "mediaType": oci.CONFIG_MEDIA_TYPE,
                            "digest": "sha256:" + "a" * 64,
                            "size": 1,
                        },
                        "layers": [
                            {
                                "mediaType": media_type,
                                "digest": "sha256:" + canonical.sha256_hex(layer),
                                "size": len(layer),
                            }
                        ],
                    }
                )
                publication._validate_role_bytes(  # type: ignore[attr-defined]
                    "TRIVY_IMAGE_LAYER_DIGESTS[0]",
                    layer,
                    role_objects={"TRIVY_IMAGE_MANIFEST_DIGEST": manifest},
                    time_proof_public_key_spki_der=key,
                    dsse_public_key_spki_der=key,
                )

                unsafe_layer = compressors[media_type](unsafe_tar)
                unsafe_manifest = canonical.canonicalize(
                    {
                        "schemaVersion": 2,
                        "mediaType": oci.MANIFEST_MEDIA_TYPE,
                        "config": {
                            "mediaType": oci.CONFIG_MEDIA_TYPE,
                            "digest": "sha256:" + "a" * 64,
                            "size": 1,
                        },
                        "layers": [
                            {
                                "mediaType": media_type,
                                "digest": "sha256:"
                                + canonical.sha256_hex(unsafe_layer),
                                "size": len(unsafe_layer),
                            }
                        ],
                    }
                )
                with self.assertRaisesRegex(CanonicalError, "unsafe path component"):
                    publication._validate_role_bytes(  # type: ignore[attr-defined]
                        "TRIVY_IMAGE_LAYER_DIGESTS[0]",
                        unsafe_layer,
                        role_objects={
                            "TRIVY_IMAGE_MANIFEST_DIGEST": unsafe_manifest
                        },
                        time_proof_public_key_spki_der=key,
                        dsse_public_key_spki_der=key,
                    )
        for unsupported_media_type in (
            "application/vnd.oci.image.layer.v1.tar+attacker",
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "application/octet-stream",
        ):
            self.assertNotIn(unsupported_media_type, expected_media_types)
            # Isolate the layer decoder's source-of-truth enforcement from the
            # independently profile-derived publication-role allowlist below.
            _mapped_rejection(
                self,
                "OCI_LAYER_MEDIA_TYPE_NARROWING",
                ac1_property="OCI_LAYER_MEDIA_TYPE_ALLOWLIST",
                fixture=valid_tar,
                expected_rejection="allowed layer type",
                operation=lambda exact, media_type=unsupported_media_type: (
                    oci.validate_layer_archive(exact, media_type=media_type)
                ),
            )
            unsupported_manifest = canonical.canonicalize(
                {
                    "schemaVersion": 2,
                    "mediaType": oci.MANIFEST_MEDIA_TYPE,
                    "config": {
                        "mediaType": oci.CONFIG_MEDIA_TYPE,
                        "digest": "sha256:" + "a" * 64,
                        "size": 1,
                    },
                    "layers": [
                        {
                            "mediaType": unsupported_media_type,
                            "digest": "sha256:" + canonical.sha256_hex(valid_tar),
                            "size": len(valid_tar),
                        }
                    ],
                }
            )
            with self.assertRaisesRegex(
                CanonicalError, "allowed layer type|not permitted"
            ):
                publication._validate_role_bytes(  # type: ignore[attr-defined]
                    "TRIVY_IMAGE_LAYER_DIGESTS[0]",
                    valid_tar,
                    role_objects={
                        "TRIVY_IMAGE_MANIFEST_DIGEST": unsupported_manifest
                    },
                    time_proof_public_key_spki_der=key,
                    dsse_public_key_spki_der=key,
                )

    def test_zstd_without_declared_content_size_is_streamed_under_the_bound(
        self,
    ) -> None:
        raw = _ustar([{"path": "file", "content": b"content"}])
        self.assertEqual(len(raw), 2048)
        frame = _zstd_compress_without_content_size(raw)
        self.assertEqual(len(frame), 82)

        library = ctypes.util.find_library("zstd")
        self.assertIsNotNone(library)
        zstd = ctypes.CDLL(library)
        zstd.ZSTD_getFrameContentSize.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        zstd.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
        frame_source = ctypes.create_string_buffer(frame)
        self.assertEqual(
            int(zstd.ZSTD_getFrameContentSize(frame_source, len(frame))),
            0xFFFFFFFFFFFFFFFF,
        )

        admitted = oci.validate_layer_archive(
            frame,
            media_type="application/vnd.oci.image.layer.v1.tar+zstd",
        )
        self.assertEqual(admitted["entries"], 1)
        self.assertEqual(admitted["uncompressed_sha256"], hashlib.sha256(raw).hexdigest())

        with mock.patch.object(
            oci, "CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES", len(raw) - 1
        ):
            with self.assertRaisesRegex(CanonicalError, "output exceeds the closure bound"):
                oci.validate_layer_archive(
                    frame,
                    media_type="application/vnd.oci.image.layer.v1.tar+zstd",
                )

    def test_raw_and_gzip_layers_enforce_the_standalone_output_bound(self) -> None:
        raw = _ustar([{"path": "file", "content": b"content"}])
        self.assertEqual(len(raw), 2048)
        layers = {
            "application/vnd.oci.image.layer.v1.tar": raw,
            "application/vnd.oci.image.layer.v1.tar+gzip": gzip.compress(
                raw, mtime=0
            ),
        }
        for media_type, layer in layers.items():
            with self.subTest(control=media_type):
                admitted = oci.validate_layer_archive(layer, media_type=media_type)
                self.assertEqual(admitted["entries"], 1)
                self.assertEqual(
                    admitted["uncompressed_sha256"], hashlib.sha256(raw).hexdigest()
                )

        with mock.patch.object(
            oci, "CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES", len(raw) - 1
        ):
            for media_type, layer in layers.items():
                with self.subTest(bounded=media_type), self.assertRaisesRegex(
                    CanonicalError, "(raw|gzip) output exceeds the closure bound"
                ):
                    oci.validate_layer_archive(layer, media_type=media_type)

    @covers_abuse_cases("FEED_TIME_PROOF_SUBSTITUTION")
    def test_feed_time_proofs_bind_the_supplied_bytes(self) -> None:
        proof = _trusted_time_proof()
        proof_digest = canonical.sha256_hex(proof)
        bundle = {
            "feeds": [
                {
                    "feed_id": feed_id,
                    "fetched_at": "2026-08-01T00:00:00Z",
                    "fetched_at_time_proof_jws_sha256": proof_digest,
                }
                for feed_id in ("OSV", "TRIVY_DB", "TRIVY_JAVA_DB")
            ],
            "generated_at": "2026-08-01T00:00:00Z",
            "generated_at_time_proof_jws_sha256": proof_digest,
        }
        key = _fixture_p256_spki("trusted time fixture")
        publication._validate_feed_time_proof_bindings(  # type: ignore[attr-defined]
            bundle,
            [proof, proof, proof, proof],
            run_id=FIXTURE_RUN_ID,
            time_proof_public_key_spki_der=key,
        )
        substituted = copy.deepcopy(bundle)
        substituted["feeds"][0]["fetched_at_time_proof_jws_sha256"] = "f" * 64
        _mapped_rejection(
            self,
            "FEED_TIME_PROOF_SUBSTITUTION",
            fixture=canonical.canonicalize(substituted),
            expected_rejection="exact bytes",
            operation=lambda exact: publication._validate_feed_time_proof_bindings(  # type: ignore[attr-defined]
                canonical.load_canonical(exact, "feed-time negative fixture"),
                [proof, proof, proof, proof],
                run_id=FIXTURE_RUN_ID,
                time_proof_public_key_spki_der=key,
            ),
        )

    def test_publication_dispatches_oci_roles_to_the_relation_checking_closure(
        self,
    ) -> None:
        class ClosureReached(Exception):
            pass

        manifest = canonical.canonicalize(
            {
                "schemaVersion": 2,
                "mediaType": oci.MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": oci.CONFIG_MEDIA_TYPE,
                    "digest": "sha256:" + "a" * 64,
                    "size": 1,
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": "sha256:" + "b" * 64,
                        "size": 1,
                    }
                ],
            }
        )
        roles = {
            "TRIVY_IMAGE_MANIFEST_DIGEST": manifest,
            "TRIVY_IMAGE_CONFIG_DIGEST": b"x",
            "TRIVY_IMAGE_LAYER_DIGESTS[0]": b"y",
        }
        with mock.patch.object(
            oci,
            "validate_image_closure",
            side_effect=ClosureReached("relation closure reached"),
        ), self.assertRaisesRegex(ClosureReached, "relation closure reached"):
            publication._validate_publication_image_closure(  # type: ignore[attr-defined]
                roles,
                "TRIVY",
                artifact_id="TRIVY",
                source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b"{}",
            )
        extra = dict(roles)
        extra["TRIVY_IMAGE_LAYER_DIGESTS[1]"] = b"extra"
        with self.assertRaisesRegex(
            CanonicalError, "layer roles do not equal every manifest layer"
        ):
            publication._validate_publication_image_closure(  # type: ignore[attr-defined]
                extra,
                "TRIVY",
                artifact_id="TRIVY",
                source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b"{}",
            )

    def test_publication_relations_invoke_both_complete_image_closures(self) -> None:
        trivy_manifest = b"trivy manifest"
        mobsf_manifest = b"mobsf manifest"
        rebuild = b"rebuild"
        source_diff = b"source diff"
        review = b"review"
        feed_bundle = b"bundle"
        roles = {
            "TRIVY_IMAGE_MANIFEST_DIGEST": trivy_manifest,
            "MOBSF_IMAGE_MANIFEST_DIGEST": mobsf_manifest,
            "TRIVY_PREACTIVATION_DIGEST": canonical.canonicalize(
                {
                    "tool_id": "TRIVY",
                    "source_commit": "a" * 40,
                    "image_digest": "sha256:"
                    + canonical.sha256_hex(trivy_manifest),
                    "rebuild_recipe_digest": "sha256:"
                    + canonical.sha256_hex(rebuild),
                    "source_diff_digest": "sha256:"
                    + canonical.sha256_hex(source_diff),
                    "review_evidence_digest": "sha256:"
                    + canonical.sha256_hex(review),
                    "vulnerability_feed_bundle_digest": "sha256:"
                    + canonical.sha256_hex(feed_bundle),
                }
            ),
            "TRIVY_REBUILD_RECIPE_DIGEST": rebuild,
            "TRIVY_SOURCE_DIFF_DIGEST": source_diff,
            "TRIVY_REVIEW_EVIDENCE_DIGEST": review,
            "MOBSF_STATIC_INPUT_DIGESTS[0]": canonical.canonicalize(
                {
                    "tool_id": "MOBSF",
                    "container_manifest_sha256": canonical.sha256_hex(
                        mobsf_manifest
                    ),
                }
            ),
            "TRIVY_FEED_BUNDLE_DIGEST": feed_bundle,
            "TRIVY_FEED_OBJECT_DIGESTS[0]": b"osv",
            "TRIVY_FEED_OBJECT_DIGESTS[1]": b"db manifest",
            "TRIVY_FEED_OBJECT_DIGESTS[2]": b"java manifest",
            "TRIVY_FEED_CONFIG_DIGESTS[0]": b"{}",
            "TRIVY_FEED_CONFIG_DIGESTS[1]": b"{}",
            "TRIVY_FEED_LAYER_DIGESTS[0]": b"db layer",
            "TRIVY_FEED_LAYER_DIGESTS[1]": b"java layer",
            "TRIVY_OSV_SCHEMA_DIGEST": b"schema",
            "TRIVY_TIME_PROOF_DIGESTS[0]": b"time proof",
        }
        qualifications = {
            artifact_id: b"lock"
            for artifact_id in publication.MOBILE_SCAN_ARTIFACTS
        }
        with mock.patch.object(
            publication, "_validate_publication_image_closure"
        ) as image_closure, mock.patch.object(
            supply_chain, "validate_feed_bundle_closure"
        ) as feed_closure, mock.patch.object(
            publication, "_validate_feed_time_proof_bindings"
        ):
            feed_closure.return_value = {"bundle": {"feeds": []}}
            publication._validate_publication_relations(  # type: ignore[attr-defined]
                {"run_id": FIXTURE_RUN_ID, "scans": []},
                role_objects=roles,
                qualification_locks_by_artifact_id=qualifications,
                release_source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b"{}",
                time_proof_public_key_spki_der=_fixture_p256_spki(
                    "unused empty scan fixture"
                ),
            )
        self.assertEqual(
            [call.args[1] for call in image_closure.call_args_list],
            ["TRIVY", "MOBSF"],
        )
        self.assertEqual(feed_closure.call_count, 1)
        self.assertEqual(
            feed_closure.call_args.kwargs["trivy_objects"],
            {
                "TRIVY_DB": (b"db manifest", b"{}", b"db layer"),
                "TRIVY_JAVA_DB": (b"java manifest", b"{}", b"java layer"),
            },
        )

    def test_all_seven_mobsf_static_inputs_are_exact_and_reachable(self) -> None:
        key = _fixture_p256_spki("MobSF static input fixture")
        toolchains = canonical.load_canonical(
            (REPOSITORY_ROOT / mobile_assessment.TOOLCHAINS_LOCK_PATH).read_bytes(),
            "toolchains",
        )
        mobsf = load_profile()["distribution"]["mobile_static_assessment"]
        rows = [
            canonical.canonicalize(toolchains["mobile_static_assessment"]),
            *[
                (REPOSITORY_ROOT / path).read_bytes()
                for path in mobsf["fixed_paths"].values()
            ],
        ]
        self.assertEqual(len(rows), 7)
        for index, raw in enumerate(rows):
            role = f"MOBSF_STATIC_INPUT_DIGESTS[{index}]"
            with self.subTest(role=role):
                publication._validate_role_bytes(  # type: ignore[attr-defined]
                    role,
                    raw,
                    role_objects={},
                    time_proof_public_key_spki_der=key,
                    dsse_public_key_spki_der=key,
                )

    @covers_abuse_cases(
        "PROTECTED_IPA_PUBLIC_DISCLOSURE",
        "PROTECTED_ROUTE_IDENTITY_SUBSTITUTION",
    )
    def test_the_physical_ipa_is_the_only_protected_artifact(self) -> None:
        artifact_set_raw = read("artifact-set.jcs.json")
        manifest_raw = read("manifest-genesis.jcs.json")
        manifest_jws = _manifest_jws(manifest_raw)
        manifest_key = _fixture_p256_spki("manifest fixture")
        rows = canonical.load_canonical(
            artifact_set_raw, "artifact set route fixture"
        )["artifacts"]
        protected_digest = next(
            row["artifact_digest"]
            for row in rows
            if row["artifact_id"] == publication.PROTECTED_ARTIFACT_ID
        )
        protected = publication.route_for(
            "artifact",
            digest=protected_digest,
            artifact_set_raw=artifact_set_raw,
            manifest_jws=manifest_jws,
            manifest_public_key_spki_der=manifest_key,
            accepted_manifest_history=[],
        )
        _mapped_rejection(
            self,
            "PROTECTED_IPA_PUBLIC_DISCLOSURE",
            fixture=artifact_set_raw,
            expected_rejection="return:route.public=false",
            operation=lambda exact: publication.route_for(
                "artifact",
                digest=protected_digest,
                artifact_set_raw=exact,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            ).public,
            expected_value=False,
        )
        self.assertEqual(protected.path_template, publication.PROTECTED_OBJECT_PATH_TEMPLATE)
        self.assertEqual(protected.cache_control, publication.PROTECTED_CACHE_CONTROL)
        for row in rows:
            if row["artifact_id"] == publication.PROTECTED_ARTIFACT_ID:
                continue
            route = publication.route_for(
                "artifact",
                digest=row["artifact_digest"],
                artifact_set_raw=artifact_set_raw,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            )
            self.assertTrue(route.public, msg=row["artifact_id"])
            self.assertEqual(route.cache_control, publication.PUBLIC_OBJECT_CACHE_CONTROL)
        with self.assertRaises(CanonicalError):
            publication.route_for("artifact")
        with self.assertRaises(CanonicalError):
            publication.route_for(
                "artifact",
                digest=protected_digest,
                artifact_set_raw=artifact_set_raw,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
                artifact_id="android-wallet-apk",
            )
        swapped = canonical.load_canonical(artifact_set_raw, "swapped artifact set")
        protected_row = next(
            row
            for row in swapped["artifacts"]
            if row["artifact_id"] == publication.PROTECTED_ARTIFACT_ID
        )
        public_row = next(
            row
            for row in swapped["artifacts"]
            if row["artifact_id"] != publication.PROTECTED_ARTIFACT_ID
        )
        protected_row["artifact_digest"], public_row["artifact_digest"] = (
            public_row["artifact_digest"],
            protected_row["artifact_digest"],
        )
        swapped_raw = canonical.canonicalize(swapped)
        artifact_set_module.validate_artifact_set(swapped_raw)
        _mapped_rejection(
            self,
            "PROTECTED_ROUTE_IDENTITY_SUBSTITUTION",
            fixture=swapped_raw,
            expected_rejection="digest from manifest",
            operation=lambda exact: publication.route_for(
                "artifact",
                digest=protected_digest,
                artifact_set_raw=exact,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            ),
        )

    @covers_abuse_cases("PROTECTED_IPA_PUBLIC_DISCLOSURE")
    def test_the_public_path_returns_one_constant_for_protected_and_unknown(self) -> None:
        artifact_set_raw = read("artifact-set.jcs.json")
        manifest_raw = read("manifest-genesis.jcs.json")
        manifest_jws = _manifest_jws(manifest_raw)
        manifest_key = _fixture_p256_spki("manifest fixture")
        protected = _artifact_row(publication.PROTECTED_ARTIFACT_ID)["artifact_digest"]
        public_bytes = b"known public object"
        known = canonical.sha256_hex(public_bytes)
        public = {known: public_bytes, protected: b"plaintext IPA bypass fixture"}
        unknown = "b" * 64
        self.assertEqual(
            publication.public_response_for(
                protected,
                public_objects_by_digest=public,
                artifact_set_raw=artifact_set_raw,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            ),
            (publication.CONSTANT_NOT_FOUND, b""),
        )
        self.assertEqual(
            publication.public_response_for(
                unknown,
                public_objects_by_digest=public,
                artifact_set_raw=artifact_set_raw,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            ),
            (publication.CONSTANT_NOT_FOUND, b""),
        )
        self.assertEqual(
            publication.public_response_for(
                known,
                public_objects_by_digest=public,
                artifact_set_raw=artifact_set_raw,
                manifest_jws=manifest_jws,
                manifest_public_key_spki_der=manifest_key,
                accepted_manifest_history=[],
            ),
            (200, public_bytes),
        )

    @covers_abuse_cases("PROTECTED_FETCH_PARTIAL_AUTHORIZATION")
    def test_a_protected_fetch_requires_every_binding(self) -> None:
        good = dict(
            workload_identity=publication.PROTECTED_WORKLOAD_IDENTITIES[0],
            run_id=FIXTURE_RUN_ID,
            digest="a" * 64,
            purpose="IOS_PHYSICAL_QUALIFICATION_REVERIFY",
            expected_run_id=FIXTURE_RUN_ID,
            expected_digest="a" * 64,
            trusted_time="2026-08-01T00:00:00Z",
        )
        record = publication.authorize_protected_fetch(**good)
        publication.validate_access_audit_record(record)
        for name, value in (
            ("workload_identity", "spiffe://bg-open-wallet.test/runner/other"),
            ("run_id", "BBEiM0RVZneImaq7zN3u_w"),
            ("digest", "b" * 64),
            ("purpose", "ARCHIVE_EXPORT"),
        ):
            spoiled = dict(good)
            spoiled[name] = value
            _mapped_rejection(
                self,
                "PROTECTED_FETCH_PARTIAL_AUTHORIZATION",
                fixture=canonical.canonicalize(spoiled),
                expected_rejection="protected fetch",
                operation=lambda exact: publication.authorize_protected_fetch(
                    **canonical.load_canonical(exact, "protected-fetch negative fixture")
                ),
            )

    def test_the_audit_record_never_carries_device_or_profile_bytes(self) -> None:
        record = {
            "decision": "ALLOW", "digest": "a" * 64, "purpose": "P",
            "run_id": FIXTURE_RUN_ID, "trusted_time": "2026-08-01T00:00:00Z",
            "workload_identity": publication.PROTECTED_WORKLOAD_IDENTITIES[0],
        }
        publication.validate_access_audit_record(record)
        for banned in publication.ACCESS_AUDIT_PROHIBITED_FIELDS:
            spoiled = dict(record)
            spoiled[banned] = "x"
            with self.assertRaises(CanonicalError, msg=banned):
                publication.validate_access_audit_record(spoiled)

    @covers_abuse_cases("PROTECTED_MAPPING_BYTE_SUBSTITUTION")
    def test_protected_encryption_mapping_retention_copy_and_erasure_records(self) -> None:
        stored = {
            "schema_version": 1,
            "artifact_id": publication.PROTECTED_ARTIFACT_ID,
            "run_id": FIXTURE_RUN_ID,
            "plaintext_sha256": "a" * 64,
            "encryption_algorithm": "AES-256-GCM",
            "data_key_bits": 256,
            "nonce_base64url": _b64url(bytes(range(12))),
            "authenticated_data": {
                "artifact_digest": "a" * 64,
                "run_id": FIXTURE_RUN_ID,
                "classification": "IOS_PHYSICAL_IPA",
            },
            "wrapped_data_key_sha256": "b" * 64,
            "ciphertext_sha256": "c" * 64,
            "storage_locations": ["PROTECTED_ENCRYPTED_REPLICA", "PROTECTED_PRIMARY"],
            "created_at": "2026-07-31T00:00:00Z",
            "delete_after": "2026-09-01T00:00:00Z",
            "legal_hold": False,
        }
        publication.validate_protected_object_inventory([stored])
        publication.validate_protected_retention(
            stored,
            planned_teardown="2026-08-01T00:00:00Z",
            referencing_manifest_expires_at=["2026-08-02T00:00:00Z"],
        )
        workforce_mapping_bytes = b"independent protected workforce mapping fixture"
        mapping = {
            "schema_version": 1,
            "public_approval_ref": _b64url(bytes(range(32))),
            "workforce_mapping_sha256": canonical.sha256_hex(
                workforce_mapping_bytes
            ),
            "created_at": "2026-08-01T00:00:00Z",
            "expires_at": "2027-01-28T00:00:00Z",
            "access_scope": "MOBILE_RELEASE_REVIEWERS_ONLY",
        }
        publication.validate_protected_mapping(
            mapping, workforce_mapping_bytes=workforce_mapping_bytes
        )
        substituted_mapping = b"different exact bytes"
        _mapped_rejection(
            self,
            "PROTECTED_MAPPING_BYTE_SUBSTITUTION",
            fixture=substituted_mapping,
            expected_rejection="exact referenced bytes",
            operation=lambda exact: publication.validate_protected_mapping(
                mapping, workforce_mapping_bytes=exact
            ),
        )
        deletion = {
            "schema_version": 1,
            "artifact_digest": "a" * 64,
            "deleted_at": "2026-09-01T00:00:00Z",
            "ciphertext_absent": True,
            "metadata_absent": True,
            "wrapped_data_key_destroyed": True,
            "restore_probe": "ABSENT_AFTER_RESTORE",
            "locations_checked": stored["storage_locations"],
            "outcome": "PASS",
        }
        publication.validate_deletion_evidence(deletion, protected_object=stored)

        copied = copy.deepcopy(stored)
        copied["storage_locations"].append("BACKUP")
        with self.assertRaises(CanonicalError):
            publication.validate_protected_object_record(copied)
        early = dict(stored)
        early["delete_after"] = "2026-08-31T23:59:59Z"
        with self.assertRaises(CanonicalError):
            publication.validate_protected_retention(
                early,
                planned_teardown="2026-08-01T00:00:00Z",
                referencing_manifest_expires_at=["2026-08-02T00:00:00Z"],
            )
        unerased = dict(deletion)
        unerased["wrapped_data_key_destroyed"] = False
        with self.assertRaises(CanonicalError):
            publication.validate_deletion_evidence(unerased, protected_object=stored)

    def test_typed_publication_and_reverification_closure_is_complete(self) -> None:
        blobs: dict[str, bytes] = {}

        def digest(label: str) -> str:
            raw = ("non-release fixture:" + label).encode("utf-8")
            value = canonical.sha256_hex(raw)
            blobs[value] = raw
            return value

        trivy = {
            "image_manifest_digest": digest("trivy image manifest"),
            "image_config_digest": digest("trivy image config"),
            "image_layer_digests": [
                digest("trivy image layer 0"),
                digest("trivy image layer 1"),
            ],
            "preactivation_digest": digest("trivy preactivation"),
            "rebuild_recipe_digest": digest("trivy rebuild"),
            "source_diff_digest": digest("trivy diff"),
            "review_evidence_digest": digest("trivy review"),
            "feed_bundle_digest": digest("trivy feed bundle"),
            "osv_schema_digest": digest("osv schema"),
            "feed_object_digests": [
                digest("osv object"),
                digest("trivy db object"),
                digest("trivy java db object"),
            ],
            "feed_config_digests": [
                digest("trivy db config"),
                digest("trivy java db config"),
            ],
            "feed_layer_digests": [
                digest("trivy db layer"),
                digest("trivy java db layer"),
            ],
            "time_proof_digests": [
                digest("osv fetch proof"),
                digest("trivy db fetch proof"),
                digest("trivy java fetch proof"),
                digest("feed generated proof"),
            ],
            "signature_bundle_digest": digest("trivy signature bundle"),
        }
        mobsf = {
            "image_manifest_digest": digest("mobsf image manifest"),
            "image_config_digest": digest("mobsf image config"),
            "image_layer_digests": [
                digest("mobsf image layer 0"),
                digest("mobsf image layer 1"),
            ],
            "static_input_digests": [
                digest("mobsf tool row"),
                digest("mobsf policy"),
                digest("mobsf config"),
                digest("mobsf command"),
                digest("mobsf rule data"),
                digest("mobsf request schema"),
                digest("mobsf result schema"),
            ],
        }
        scans = []
        for artifact_id in publication.MOBILE_SCAN_ARTIFACTS:
            scans.append(
                {
                    "artifact_id": artifact_id,
                    "artifact_digest": digest(artifact_id + " artifact"),
                    "request_digest": digest(artifact_id + " request"),
                    "result_digest": digest(artifact_id + " result"),
                    "redaction_digest": digest(artifact_id + " redaction"),
                    "time_proof_digest": digest(artifact_id + " time proof"),
                }
            )
        plan = {
            "schema_version": 1,
            "profile_id": artifact_set_module.PROFILE_ID,
            "run_id": FIXTURE_RUN_ID,
            "manifest_digest": canonical.sha256_hex(_manifest_jws()),
            "trivy": trivy,
            "mobsf": mobsf,
            "scans": scans,
            "objects": [],
        }
        expected_roles: dict[str, str] = {}
        for field, value in trivy.items():
            if isinstance(value, list):
                for index, item in enumerate(value):
                    expected_roles[item] = f"TRIVY_{field.upper()}[{index}]"
            else:
                expected_roles[value] = f"TRIVY_{field.upper()}"
        for field, value in mobsf.items():
            if isinstance(value, list):
                for index, item in enumerate(value):
                    expected_roles[item] = f"MOBSF_{field.upper()}[{index}]"
            else:
                expected_roles[value] = f"MOBSF_{field.upper()}"
        for scan in scans:
            for field in publication.SCAN_CLOSURE_FIELDS[1:]:
                expected_roles[scan[field]] = (
                    f"SCAN_{scan['artifact_id']}_{field.upper()}"
                )
        for value, role in expected_roles.items():
            plan["objects"].append(
                {
                    "digest": value,
                    "role": role,
                    "media_type": publication.media_type_for_publication_role(role),
                    "size": len(blobs[value]),
                    "access": (
                        "PROTECTED"
                        if role
                        == f"SCAN_{publication.PROTECTED_ARTIFACT_ID}_ARTIFACT_DIGEST"
                        else "PUBLIC"
                    ),
                }
            )
        raw = canonical.canonicalize(plan)
        registered_media_types = sorted(
            {row["media_type"] for row in plan["objects"]}
        )
        for index, row in enumerate(plan["objects"]):
            incompatible = next(
                media
                for media in registered_media_types
                if media != row["media_type"]
            )
            substituted = copy.deepcopy(plan)
            substituted["objects"][index]["media_type"] = incompatible
            with self.assertRaises(CanonicalError, msg=row["role"]) as raised:
                publication.validate_publication_plan(
                    canonical.canonicalize(substituted)
                )
            self.assertIn("media_type", str(raised.exception))
        protected_digest = next(
            scan["artifact_digest"]
            for scan in scans
            if scan["artifact_id"] == publication.PROTECTED_ARTIFACT_ID
        )
        public = {key: value for key, value in blobs.items() if key != protected_digest}
        protected = {protected_digest: blobs[protected_digest]}
        with self.assertRaises(CanonicalError) as raised:
            publication.reverify_publication_plan(
                raw,
                public_objects_by_digest=public,
                protected_objects_by_digest=protected,
                time_proof_public_key_spki_der=_fixture_p256_spki(
                    "trusted time fixture"
                ),
                dsse_public_key_spki_der=_fixture_p256_spki(
                    "provenance fixture"
                ),
                qualification_locks_by_artifact_id={
                    artifact_id: MobileAssessmentTests()._qualification_lock(
                        platform=(
                            "IOS"
                            if artifact_id == publication.PROTECTED_ARTIFACT_ID
                            else "ANDROID"
                        )
                    )
                    for artifact_id in publication.MOBILE_SCAN_ARTIFACTS
                },
                release_source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b'{"profile":"fixture"}',
            )
        self.assertIn(
            "oci manifest",
            str(raised.exception),
            "attempt-3 arbitrary bytes must reach and fail role-selected semantic admission",
        )
        missing = dict(public)
        del missing[trivy["preactivation_digest"]]
        with self.assertRaises(CanonicalError):
            publication.reverify_publication_plan(
                raw,
                public_objects_by_digest=missing,
                protected_objects_by_digest=protected,
                time_proof_public_key_spki_der=_fixture_p256_spki(
                    "trusted time fixture"
                ),
                dsse_public_key_spki_der=_fixture_p256_spki(
                    "provenance fixture"
                ),
                qualification_locks_by_artifact_id={
                    artifact_id: MobileAssessmentTests()._qualification_lock(
                        platform=(
                            "IOS"
                            if artifact_id == publication.PROTECTED_ARTIFACT_ID
                            else "ANDROID"
                        )
                    )
                    for artifact_id in publication.MOBILE_SCAN_ARTIFACTS
                },
                release_source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b'{"profile":"fixture"}',
            )
        leaked = dict(public)
        leaked[protected_digest] = protected[protected_digest]
        with self.assertRaises(CanonicalError):
            publication.reverify_publication_plan(
                raw,
                public_objects_by_digest=leaked,
                protected_objects_by_digest=protected,
                time_proof_public_key_spki_der=_fixture_p256_spki(
                    "trusted time fixture"
                ),
                dsse_public_key_spki_der=_fixture_p256_spki(
                    "provenance fixture"
                ),
                qualification_locks_by_artifact_id={
                    artifact_id: MobileAssessmentTests()._qualification_lock(
                        platform=(
                            "IOS"
                            if artifact_id == publication.PROTECTED_ARTIFACT_ID
                            else "ANDROID"
                        )
                    )
                    for artifact_id in publication.MOBILE_SCAN_ARTIFACTS
                },
                release_source_commit="a" * 40,
                release_version="1.0.0",
                active_local_profile_manifest_bytes=b'{"profile":"fixture"}',
            )

    @covers_abuse_cases("TYPED_CLOSURE_ROLE_SUBSTITUTION")
    def test_valid_wallet_request_rejects_under_every_incompatible_role(self) -> None:
        contracts = publication.derive_publication_role_contract(load_profile())
        self.assertEqual(contracts, publication.PUBLICATION_ROLE_CONTRACT)
        self.assertFalse(any("ios-wallet-simulator" in role for role in contracts))
        self.assertEqual(
            len([role for role in contracts if role.startswith("MOBSF_STATIC_INPUT")]),
            7,
        )
        self.assertEqual(
            len(
                [
                    role
                    for role in contracts
                    if "FEED_CONFIG_DIGESTS" in role
                    or "FEED_LAYER_DIGESTS" in role
                ]
            ),
            4,
        )
        key = _fixture_p256_spki("role rejection fixture")
        request = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
                "run_id": FIXTURE_RUN_ID,
                "platform": "ANDROID",
                "artifact_id": "android-wallet-apk",
                "artifact_filename": "android-wallet-apk.apk",
                "artifact_sha256": "a" * 64,
                "qualification_lock_sha256": "b" * 64,
                "toolchains_lock_sha256": "c" * 64,
                "assessed_at": "2026-08-01T00:00:00Z",
                "trusted_time_proof_jws_sha256": "d" * 64,
            }
        )
        qualifications = {
            "android-verifier-apk": MobileAssessmentTests()._qualification_lock(),
            "android-wallet-apk": MobileAssessmentTests()._qualification_lock(),
            "ios-wallet-physical-ipa": MobileAssessmentTests()._qualification_lock(
                platform="IOS"
            ),
        }
        compatible = "SCAN_android-wallet-apk_REQUEST_DIGEST"
        publication._validate_role_bytes(  # type: ignore[attr-defined]
            compatible,
            request,
            role_objects={},
            time_proof_public_key_spki_der=key,
            dsse_public_key_spki_der=key,
            qualification_locks_by_artifact_id=qualifications,
        )
        image_manifest = canonical.canonicalize(
            {
                "schemaVersion": 2,
                "mediaType": oci.MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": oci.CONFIG_MEDIA_TYPE,
                    "digest": "sha256:" + "1" * 64,
                    "size": 2,
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "digest": "sha256:" + "2" * 64,
                        "size": 1024,
                    }
                ],
            }
        )
        preactivation = canonical.canonicalize(
            {
                "schema_version": 1,
                "profile_id": artifact_set_module.PROFILE_ID,
                "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
                "owner_task": "BGOW-001.04",
                "baseline_versions_lock_sha256": "1" * 64,
                "tool_id": "TRIVY",
                "source_commit": "a" * 40,
                "image_digest": "sha256:" + "2" * 64,
                "rebuild_recipe_digest": "sha256:" + "3" * 64,
                "source_diff_digest": "sha256:" + "4" * 64,
                "review_evidence_digest": "sha256:" + "5" * 64,
                "vulnerability_feed_bundle_digest": "sha256:" + "6" * 64,
                "vulnerability_feed_snapshot_at": "2026-08-01T00:00:00Z",
            }
        )
        companion_objects = {
            "MOBSF_IMAGE_MANIFEST_DIGEST": image_manifest,
            "TRIVY_IMAGE_MANIFEST_DIGEST": image_manifest,
            "TRIVY_PREACTIVATION_DIGEST": preactivation,
            "TRIVY_SOURCE_DIFF_DIGEST": b"independently supplied source diff",
            "TRIVY_OSV_SCHEMA_DIGEST": base64.b64decode(
                b"".join(read("osv-schema-v1.8.0.json.b64").split()), validate=True
            ),
        }
        own_rejection_messages = {
            "MOBSF_IMAGE_LAYER_DIGESTS[0]": "oci layer: stored bytes are not 512-octet aligned",
            "TRIVY_IMAGE_LAYER_DIGESTS[0]": "oci layer: stored bytes are not 512-octet aligned",
            "TRIVY_REBUILD_RECIPE_DIGEST": "Trivy rebuild recipe: exact fields mismatch",
            "TRIVY_SOURCE_DIFF_DIGEST": "Trivy source diff: exact fields mismatch",
            "TRIVY_REVIEW_EVIDENCE_DIGEST": "Trivy review evidence: exact fields mismatch",
            "TRIVY_FEED_OBJECT_DIGESTS[0]": "OSV all.zip: ZIP end record is missing",
        }
        incompatible = sorted(set(contracts) - {compatible})
        mapped_role = incompatible[0]
        _mapped_rejection(
            self,
            "TYPED_CLOSURE_ROLE_SUBSTITUTION",
            fixture=request,
            expected_rejection="oci config: exact fields mismatch",
            operation=lambda exact: publication._validate_role_bytes(  # type: ignore[attr-defined]
                mapped_role,
                exact,
                role_objects=companion_objects,
                time_proof_public_key_spki_der=key,
                dsse_public_key_spki_der=key,
                qualification_locks_by_artifact_id=qualifications,
            ),
        )
        for role in incompatible[1:]:
            expected = own_rejection_messages.get(role)
            assertion = (
                self.assertRaisesRegex(CanonicalError, re.escape(expected))
                if expected is not None
                else self.assertRaises(CanonicalError)
            )
            with self.subTest(role=role), assertion:
                publication._validate_role_bytes(  # type: ignore[attr-defined]
                    role,
                    request,
                    role_objects=companion_objects,
                    time_proof_public_key_spki_der=key,
                    dsse_public_key_spki_der=key,
                    qualification_locks_by_artifact_id=qualifications,
                )

    def test_publication_role_cardinality_tracks_every_manifest_layer(self) -> None:
        fixed_roles = len(
            publication.derive_publication_role_contract(
                load_profile(),
                trivy_image_layer_count=1,
                mobsf_image_layer_count=1,
            )
        ) - 2
        self.assertEqual(fixed_roles, 44)
        for trivy_layers, mobsf_layers in ((1, 1), (2, 2), (3, 4)):
            with self.subTest(
                trivy_layers=trivy_layers, mobsf_layers=mobsf_layers
            ):
                contracts = publication.derive_publication_role_contract(
                    load_profile(),
                    trivy_image_layer_count=trivy_layers,
                    mobsf_image_layer_count=mobsf_layers,
                )
                self.assertEqual(
                    len(contracts),
                    fixed_roles + trivy_layers + mobsf_layers,
                )

    def test_response_bounds_equal_the_profile(self) -> None:
        expected = load_profile()["distribution"]["retrieval_contract"][
            "maximum_response_bytes_by_kind"
        ]
        self.assertEqual(publication.MAXIMUM_RESPONSE_BYTES_BY_KIND, expected)
        publication.validate_response_bound("manifest", 262144)
        with self.assertRaises(CanonicalError):
            publication.validate_response_bound("manifest", 262145)

    def test_trusted_time_publication_requires_a_real_signature(self) -> None:
        proof = _trusted_time_proof()
        key = _fixture_p256_spki("trusted time fixture")
        publication._validate_time_proof(  # type: ignore[attr-defined]
            proof, public_key_spki_der=key
        )
        forged = proof[:-1] + (b"A" if proof[-1:] != b"A" else b"B")
        with self.assertRaisesRegex(CanonicalError, "signature verification failed"):
            publication._validate_time_proof(  # type: ignore[attr-defined]
                forged, public_key_spki_der=key
            )

    def test_trivy_signature_bundle_binds_and_authenticates_its_closure(self) -> None:
        source_commit = "b" * 40
        role_objects = {
            "TRIVY_IMAGE_MANIFEST_DIGEST": b"image manifest bytes",
            "TRIVY_PREACTIVATION_DIGEST": canonical.canonicalize(
                {"source_commit": source_commit}
            ),
            "TRIVY_REBUILD_RECIPE_DIGEST": b"rebuild recipe bytes",
            "TRIVY_SOURCE_DIFF_DIGEST": b"source diff bytes",
            "TRIVY_REVIEW_EVIDENCE_DIGEST": b"review bytes",
            "TRIVY_FEED_BUNDLE_DIGEST": canonical.canonicalize(
                {"generated_at": "2026-08-01T00:00:00Z"}
            ),
        }
        predicate = {
            "schema_version": "bg-open-wallet.supply-chain-tool-trust/v1",
            "profile_id": artifact_set_module.PROFILE_ID,
            "execution_overlay": artifact_set_module.EXECUTION_OVERLAY,
            "run_id": FIXTURE_RUN_ID,
            "release_run_context_lock_sha256": "a" * 64,
            "tool_id": "TRIVY",
            "source_commit": source_commit,
            "image_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_IMAGE_MANIFEST_DIGEST"])
            ),
            "preactivation_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_PREACTIVATION_DIGEST"])
            ),
            "rebuild_recipe_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_REBUILD_RECIPE_DIGEST"])
            ),
            "source_diff_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_SOURCE_DIFF_DIGEST"])
            ),
            "review_evidence_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_REVIEW_EVIDENCE_DIGEST"])
            ),
            "vulnerability_feed_bundle_digest": (
                "sha256:"
                + canonical.sha256_hex(role_objects["TRIVY_FEED_BUNDLE_DIGEST"])
            ),
            "vulnerability_feed_snapshot_at": "2026-08-01T00:00:00Z",
            "activated_at": "2026-08-01T00:01:00Z",
        }
        payload = canonical.canonicalize(
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {
                        "name": "TRIVY_INTERNAL_OCI_IMAGE",
                        "digest": {
                            "sha256": canonical.sha256_hex(
                                role_objects["TRIVY_IMAGE_MANIFEST_DIGEST"]
                            )
                        },
                    }
                ],
                "predicateType": "urn:bg-open-wallet:supply-chain-tool-trust:v1",
                "predicate": predicate,
            }
        )
        raw = _dsse_envelope(
            payload,
            signer="supply chain fixture",
            logical_key="supply-chain-tool-signer",
        )
        key = _fixture_p256_spki("supply chain fixture")
        publication._validate_role_bytes(  # type: ignore[attr-defined]
            "TRIVY_SIGNATURE_BUNDLE_DIGEST",
            raw,
            role_objects=role_objects,
            time_proof_public_key_spki_der=key,
            dsse_public_key_spki_der=key,
        )
        forged = canonical.require_object(canonical.load_canonical(raw, "dsse"), "dsse")
        signature = base64.b64decode(forged["signatures"][0]["sig"])
        forged["signatures"][0]["sig"] = base64.b64encode(
            bytes([signature[0] ^ 1]) + signature[1:]
        ).decode("ascii")
        with self.assertRaisesRegex(CanonicalError, "signature verification failed"):
            publication._validate_role_bytes(  # type: ignore[attr-defined]
                "TRIVY_SIGNATURE_BUNDLE_DIGEST",
                canonical.canonicalize(forged),
                role_objects=role_objects,
                time_proof_public_key_spki_der=key,
                dsse_public_key_spki_der=key,
            )

    def test_role_registry_is_derived_from_exact_profile_locators(self) -> None:
        distribution = load_profile()["distribution"]
        retrieval = distribution["retrieval_contract"]
        self.assertEqual(
            publication.MAXIMUM_RESPONSE_BYTES_BY_KIND,
            retrieval["maximum_response_bytes_by_kind"],
        )
        self.assertEqual(
            publication.RESPONSE_CONTENT_TYPE_BY_KIND["manifest"],
            retrieval["manifest_media_type"],
        )
        self.assertEqual(
            publication.RESPONSE_CONTENT_TYPE_BY_KIND["artifact_set"],
            retrieval["artifact_set_media_type"],
        )
        for locator, kind in (
            ("implementation_lock_index", "implementation_lock_index"),
            ("release_candidate_cut_record", "release_candidate_cut_record"),
            ("implementation_lock_input", "implementation_lock_input"),
            (
                "release_verification_trust_capsule",
                "release_verification_trust_capsule",
            ),
            (
                "release_verification_trust_projection_history_object",
                "release_verification_trust_projection_history_object",
            ),
            ("transparency_bundle", "transparency_bundle"),
        ):
            self.assertEqual(
                publication.RESPONSE_CONTENT_TYPE_BY_KIND[kind],
                retrieval[locator]["media_type"],
                msg=locator,
            )
            self.assertEqual(
                publication.MAXIMUM_RESPONSE_BYTES_BY_KIND[kind],
                retrieval[locator]["maximum_response_bytes"],
                msg=locator,
            )
        self.assertEqual(
            publication.PUBLICATION_ROLE_CONTRACT,
            publication.derive_publication_role_contract(load_profile()),
        )
        with self.assertRaises(CanonicalError):
            publication.media_type_for_publication_role("INVENTED_ROLE")
        reduced = copy.deepcopy(load_profile())
        reduced["distribution"]["mobile_static_assessment"]["config_contract"][
            "platform_artifact_rows"
        ][0]["artifact_ids"].remove("android-wallet-apk")
        with self.assertRaisesRegex(CanonicalError, "artifact table drifted"):
            publication.derive_publication_role_contract(reduced)
        templates = distribution["release_artifact_set"]["artifact_templates"]
        self.assertEqual(len(templates), 21)
        for template in templates:
            role = f"SCAN_{template['artifact_id']}_ARTIFACT_DIGEST"
            if template["artifact_id"] in publication.MOBILE_SCAN_ARTIFACTS:
                self.assertEqual(
                    publication.media_type_for_publication_role(role),
                    template["media_type"],
                    msg=role,
                )
        owner_rows = distribution["implementation_lock_closure"][
            "required_owner_locks"
        ]
        self.assertEqual(len(owner_rows), 7)
        self.assertEqual(
            len(
                {
                    (row["path"], row["schema_path"], row["producer_task"])
                    for row in owner_rows
                }
            ),
            7,
        )

    @covers_abuse_cases(
        "REMOTE_OBJECT_BYTE_SUBSTITUTION", "RETRIEVAL_ARTIFACT_ID_SUBSTITUTION"
    )
    def test_remote_bytes_are_digest_and_size_checked_before_use(self) -> None:
        raw = b"remote object"
        digest = canonical.sha256_hex(raw)
        self.assertEqual(
            publication.validate_remote_object(
                raw, expected_digest=digest, kind="signature_evidence"
            ),
            raw,
        )
        _mapped_rejection(
            self,
            "REMOTE_OBJECT_BYTE_SUBSTITUTION",
            fixture=raw,
            expected_rejection="remote object response digest",
            operation=lambda exact: publication.validate_remote_object(
                exact, expected_digest="f" * 64, kind="signature_evidence"
            ),
        )
        publication.validate_retrieval_response(
            raw,
            expected_digest=digest,
            kind="signature_evidence",
            content_type="application/vnd.dsse.envelope.v1+json",
            redirect_count=0,
        )
        for change in (
            {"content_type": "application/octet-stream"},
            {"redirect_count": 1},
        ):
            arguments = {
                "expected_digest": digest,
                "kind": "signature_evidence",
                "content_type": "application/vnd.dsse.envelope.v1+json",
                "redirect_count": 0,
            }
            arguments.update(change)
            with self.assertRaises(CanonicalError):
                publication.validate_retrieval_response(raw, **arguments)

        artifact_set = canonical.load_canonical(
            read("artifact-set.jcs.json"), "artifact set"
        )
        artifact_set["artifacts"][0]["artifact_digest"] = digest
        other = next(
            row
            for row in artifact_set["artifacts"]
            if row["media_type"] != artifact_set["artifacts"][0]["media_type"]
        )
        artifact_set_raw = canonical.canonicalize(artifact_set)
        _mapped_rejection(
            self,
            "RETRIEVAL_ARTIFACT_ID_SUBSTITUTION",
            fixture=raw,
            expected_rejection="artifact_id consistency",
            operation=lambda exact: publication.validate_retrieval_response(
                exact,
                expected_digest=digest,
                kind="artifact",
                artifact_id=other["artifact_id"],
                artifact_set_raw=artifact_set_raw,
                content_type=other["media_type"],
                redirect_count=0,
            ),
        )

    def _assert_stored_octet_digest_lane_uses_public_retrieval(
        self, artifact_id: str
    ) -> None:
        raw = b"stored artifact octets"
        expected_digest = "f" * 64
        artifact_set = canonical.load_canonical(
            read("artifact-set.jcs.json"), "stored-octet artifact set fixture"
        )
        row = next(
            row for row in artifact_set["artifacts"] if row["artifact_id"] == artifact_id
        )
        row["artifact_digest"] = expected_digest
        with self.assertRaisesRegex(
            CanonicalError, "remote object response digest"
        ):
            publication.validate_retrieval_response(
                raw,
                expected_digest=expected_digest,
                kind="artifact",
                content_type="application/octet-stream",
                redirect_count=0,
                artifact_id=artifact_id,
                artifact_set_raw=canonical.canonicalize(artifact_set),
            )

    def test_ipa_stored_octet_digest_lane_uses_public_retrieval(self) -> None:
        self._assert_stored_octet_digest_lane_uses_public_retrieval(
            "ios-wallet-physical-ipa"
        )

    def test_simulator_stored_octet_digest_lane_uses_public_retrieval(self) -> None:
        self._assert_stored_octet_digest_lane_uses_public_retrieval(
            "ios-wallet-simulator-app-tar"
        )

    def test_the_manifest_response_bound_is_enforced_on_octets(self) -> None:
        genesis = read("manifest-genesis.jcs.json")
        key = _fixture_p256_spki("manifest fixture")
        jws = _manifest_jws(genesis)
        identity_module.validate_manifest_jws(jws, public_key_spki_der=key)
        oversize = jws + b"A" * identity_module.MANIFEST_MAXIMUM_BYTES
        with self.assertRaises(CanonicalError) as raised:
            identity_module.validate_manifest_jws(
                oversize, public_key_spki_der=key
            )
        self.assertIn("262144-octet bound", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
