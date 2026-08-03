"""The external post-candidate release-candidate cut record.

This module has a validator and no writer, and that is the whole point.

The record binds an exact release-candidate commit C. Its own bytes are
therefore created after C exists and can never be part of tree C. Committing
an instance would either be a lie about when it was made or a byte in C that
names C's own content. The elimination is: **commit no instance.** With no
instance in the tree there is nothing to be self-referential, so nothing has to
detect self-reference. ``assert_absent_from_tree`` turns that from an intention
into a checkable property of the repository.

The record's own owner is BGOW-001.45. This gate delivers the canonicalizer,
the validator and negative fixtures, and names the missing input.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from . import canonical
from .artifact_set import EXECUTION_OVERLAY, PROFILE_ID
from .canonical import CanonicalError

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

MEDIA_TYPE = "application/vnd.bg-open-wallet.release-candidate-cut-record.v1+jcs"
MAXIMUM_BYTES = 262144
OWNER_TASK = "BGOW-001.45"
FEED_FRESHNESS_EXCLUSIVE_SECONDS = 86400

EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "execution_overlay",
    "run_id",
    "source_commit",
    "release_run_context_lock_sha256",
    "implementation_lock_index_digest",
    "vulnerability_feed_bundle_digest",
    "candidate_cut_at",
    "candidate_cut_time_proof_jws_sha256",
)


def validate_cut_record(
    raw: bytes,
    *,
    run_id: str,
    feed_fetched_at: list[str],
    run_start: str,
    expires_at: str,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Semantically admit exact stored cut-record octets.

    Run identity, the immutable run horizon and all three feed timestamps are
    mandatory admission context.  Callers needing only the byte/schema check
    must say so explicitly by using :func:`validate_cut_record_structure`.
    """

    obj = validate_cut_record_structure(raw, repository_root=repository_root)
    canonical.require_const(obj["run_id"], run_id, "cut record.run_id")
    if not isinstance(feed_fetched_at, list) or len(feed_fetched_at) != 3:
        raise CanonicalError("cut record: exactly three feed fetched_at values are required")
    cut = canonical.instant(
        canonical.require_rfc3339_utc(obj["candidate_cut_at"], "cut record.candidate_cut_at")
    )
    start = canonical.instant(canonical.require_rfc3339_utc(run_start, "run_start"))
    expiry = canonical.instant(canonical.require_rfc3339_utc(expires_at, "expires_at"))
    if cut < start:
        raise CanonicalError("cut record.candidate_cut_at precedes the inclusive run start")
    if cut >= expiry:
        raise CanonicalError("cut record.candidate_cut_at is at or after the exclusive run expiry")
    fetches = [
        canonical.instant(canonical.require_rfc3339_utc(item, "feed fetched_at"))
        for item in feed_fetched_at
    ]
    if cut < max(fetches):
        raise CanonicalError("cut record.candidate_cut_at precedes a feed row fetch time")
    if cut - min(fetches) >= FEED_FRESHNESS_EXCLUSIVE_SECONDS:
        raise CanonicalError(
            "cut record.candidate_cut_at is not strictly within 24 hours of every feed fetch"
        )
    return obj


def validate_cut_record_structure(
    raw: bytes, *, repository_root: Path | None = None
) -> dict[str, Any]:
    """Validate the stored byte/schema/source-commit shape without admission."""

    if len(raw) > MAXIMUM_BYTES:
        raise CanonicalError(f"cut record exceeds {MAXIMUM_BYTES} stored octets")
    value = canonical.load_canonical(raw, "cut record")
    obj = canonical.require_exact_fields(value, EXACT_FIELDS, "cut record")
    canonical.require_const(obj["schema_version"], 1, "cut record.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "cut record.profile_id")
    canonical.require_const(
        obj["execution_overlay"], EXECUTION_OVERLAY, "cut record.execution_overlay"
    )
    canonical.require_run_id(obj["run_id"], "cut record.run_id")
    canonical.require_source_commit(obj["source_commit"], "cut record.source_commit")
    canonical.require_bare_digest(
        obj["release_run_context_lock_sha256"], "cut record.release_run_context_lock_sha256"
    )
    canonical.require_bare_digest(
        obj["implementation_lock_index_digest"], "cut record.implementation_lock_index_digest"
    )
    # The feed bundle digest is the one prefixed digest in this object; the
    # profile spells it sha256:<hex> while every other member is bare hex.
    canonical.require_prefixed_digest(
        obj["vulnerability_feed_bundle_digest"], "cut record.vulnerability_feed_bundle_digest"
    )
    canonical.require_bare_digest(
        obj["candidate_cut_time_proof_jws_sha256"], "cut record.candidate_cut_time_proof_jws_sha256"
    )
    cut_at = canonical.require_rfc3339_utc(obj["candidate_cut_at"], "cut record.candidate_cut_at")
    root = REPOSITORY_ROOT if repository_root is None else repository_root
    _require_source_commit_resolves(obj["source_commit"], root)
    return obj


def _require_source_commit_resolves(source_commit: str, root: Path) -> None:
    result = subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", f"{source_commit}^{{commit}}"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise CanonicalError(
            "cut record.source_commit does not resolve to a commit in this Git repository"
        )


def assert_absent_from_tree(root: Path | None = None) -> None:
    """Fail if any committed file is a valid cut record.

    This is the checkable form of the elimination. A record that validates here
    would be a post-candidate object living inside the candidate tree, which is
    the self-reference the criterion asks to be impossible rather than caught.
    """

    base = REPOSITORY_ROOT if root is None else root
    for directory in ("infra/platform/release", "scripts/release"):
        target = base / directory
        if not target.exists():
            continue
        for path in target.rglob("*"):
            if not path.is_file():
                continue
            # No filename exemption exists, deliberately. An exemption keyed on
            # a name would let a real record be committed under a name that
            # claimed to be a fixture. This task's own positive cut-record
            # vectors are therefore constructed in the regression rather than
            # committed, which is the same rule applied to itself.
            try:
                validate_cut_record_structure(path.read_bytes())
            except CanonicalError:
                continue
            _reject_committed_cut_record(path)


def _reject_committed_cut_record(path: Path) -> None:
    raise CanonicalError(
        f"a release-candidate cut record is committed inside the candidate tree: {path}"
    )
