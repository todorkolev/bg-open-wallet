#!/usr/bin/env python3
"""Shared SYNTHETIC_FULL_V1 control-execution kit.

This is the single execution path every later FULL implementation task uses to
turn one frozen control-plan row into one immutable, content-addressed result.

It does four things and refuses to do any of them partially:

* reads the FROZEN accepted FULL control plan and the applicable FULL readiness
  record, binds their exact bytes, and validates the record before it becomes
  execution authority: every member it declares is joined to the independent
  authority that states it -- the plan, the canonical interface register and
  the generator's own derivations from canon, the admission and domain vectors
  that were executed, and the artefact, schema, compatibility and fixture bytes
  those name -- not merely to a digest over the bytes the record itself names;
* resolves and captures every declared source slot from the producing task's
  real candidate execution -- a slot that is missing, or one the caller invented
  that the plan does not declare, fails closed rather than being skipped;
* runs the pinned predicate evaluator over those captured bytes and then
  exercises the row's canonical mutation as a can-fail proof: a predicate that
  still passes under its own declared mutation is not evidence, so it is
  refused;
* emits exactly one RFC 8785 JCS result carrying all eleven declared bindings to
  the exact candidate, plus an append-only Backlog ``Final Summary`` carrier for
  it whose digest is verified before the bytes are ever parsed. The carrier is
  read as the ledger reads a task file -- only its ``## Final Summary``, only
  records its own task owns -- and a ``Demo Pending`` carrier is a staged
  engineering handoff only, refused as final evidence, whose ``Done``
  checkpoint must be the same task carrying the same record bytes.

A digest only proves the bytes were not altered after they were addressed; a
malformed result re-addressed under its own digest is still malformed. So a
result is accepted only as the complete closed type ``execute_control`` emits:
exactly its members, the declared source slots in declared order, a source-set
digest re-derived from them, the row's own owner, disposition and mutation, and
the four run bindings the consumer expects rather than whatever the record says.

The evaluator itself is NOT forked. ``scripts/contracts/control_evaluator.py``
is the pinned evaluator for both overlays and stays byte-identical; this module
is the FULL execution adapter around it and records its digest as the
``EVALUATOR_ANCHOR_SHA256`` binding. The FULL predicate DEFINITIONS live beside
the generator in ``scripts/contracts/full_control_specs.py`` for the same
reason: definition and execution are separate concerns, and neither of them is
allowed to edit the parent overlay's sources.

Nothing here decides that a candidate is accepted. It produces one typed,
digest-bound statement about one control, and every disagreement between what
the plan declares and what the caller supplied is a refusal.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

import yaml

_REPO_MARKER = "scripts/contracts/control_evaluator.py"

CONTROL_PLAN_PATH = "packages/testkit/control-plans/synthetic-full-v1.json"
PARENT_CONTROL_PLAN_PATH = "packages/testkit/control-plans/synthetic-e2e-v1.json"
READINESS_PATH = "packages/contracts/readiness/synthetic-full-v1.json"
READINESS_SCHEMA_PATH = (
    "packages/contracts/readiness/contract-readiness/v1/synthetic-full-v1.schema.json"
)
INTERFACES_PATH = "docs/architecture/interfaces.md"
#: The parent overlay's executed domain-case vectors. An inherited contract's
#: FULL domain evidence IS this vector set; the candidate result rows name each
#: vector by digest.
PARENT_CONTRACT_VECTORS_PATH = (
    "packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json"
)
EVALUATOR_PATH = "scripts/contracts/control_evaluator.py"
DOMAIN_SPECS_PATH = "scripts/contracts/control_domain_specs.py"
FULL_PROFILE_ID = "synthetic-full-v1"
FULL_OVERLAY = "SYNTHETIC_FULL_V1"
PARENT_PROFILE_ID = "onboarding-synthetic-v1"
PARENT_OVERLAY = "SYNTHETIC_E2E_V1"
RESULT_MEDIA_TYPE = (
    "application/vnd.bg-open-wallet.full-control-execution-result.v1+jcs"
)
RESULT_SCHEMA_VERSION = "1.0.0"
#: The only decision the pinned evaluator derives for a satisfied predicate.
PASS_DECISION = "CONTROL_PREDICATE_SATISFIED"
HANDOFF_FENCE = "bgow-full-control-result"
HANDOFF_MAXIMUM_RECORDS = 30
#: A carrier is the Final Summary of a task in one of these ledger statuses. A
#: Demo Pending carrier is staged: it serves exact candidate/review-bound
#: engineering only, never the evidence index, FINAL or a human-demo
#: acceptance, until its owner has passed the final walkthrough and is Done.
STAGED_CARRIER_STATUS = "Demo Pending"
DONE_CARRIER_STATUS = "Done"
ENGINEERING_USE = "ENGINEERING"
FINAL_EVIDENCE_USE = "FINAL_EVIDENCE"

#: The eleven bindings every FULL control result must carry. The plan row
#: declares the same list; a row that declares a different set is refused rather
#: than reconciled, because the two lists disagreeing is the interesting event.
EXECUTION_BINDINGS = (
    "CANDIDATE_BUILD_SHA256",
    "CANONICAL_INPUT_SET_DIGEST",
    "CONTROL_ID",
    "CONTROL_PLAN_SHA256",
    "EVALUATOR_ANCHOR_SHA256",
    "EXECUTION_ANCHOR_SHA256",
    "EXECUTOR_MANIFEST_SHA256",
    "PREDICATE_SPEC_SHA256",
    "PRODUCER_MANIFEST_SHA256",
    "PROFILE_SHA256",
    "RUN_ID",
)

_DIGEST_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_RUN_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{22}\Z")
_CONTROL_RE = re.compile(r"\A(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2}\Z")
_TASK_RE = re.compile(r"\ABGOW-001\.[0-9]{2,3}\Z")
_SLOT_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
_EVALUATOR_REFUSAL_RE = re.compile(r"\ACONTROL_EVALUATOR_[A-Z0-9_]+(?::[^\n\r]*)?\Z")
_CANONICAL_CONTRACT_ROW_RE = re.compile(r'\A\| <a id="ctr-(\d{3})"></a>(CTR-\d{3}) \|')
_HANDOFF_FIELD_ORDER = ("selector", "digest", "candidate", "result")
#: The ledger's task-file grammar (automation/backlog_state.py): an H2 heading,
#: a CommonMark code-fence opener, and the Backlog.md summary boundaries, which
#: older tasks name SUMMARY and current ones FINAL_SUMMARY.
_H2_RE = re.compile(r"^##\s+(.+?)\s*$", re.M)
_FENCE_OPENER_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_SUMMARY_MARKER_RE = re.compile(r"SECTION:(?:FINAL_)?SUMMARY:")
_SUMMARY_BOUNDED_RE = re.compile(
    r"<!-- SECTION:((?:FINAL_)?SUMMARY):BEGIN -->(\n(?:.*\n)?)<!-- SECTION:\1:END -->",
    re.S,
)
#: Any line that looks like it opens a handoff record, however indented.
_HANDOFF_OPENER_LIKE_RE = re.compile(r"\s*(?:`{3,}|~{3,})\s*" + re.escape(HANDOFF_FENCE))

#: The closed member sets of one result. ``execute_control`` emits exactly these
#: and ``validate_result`` accepts exactly these.
_RESULT_MEMBERS = frozenset(
    {
        "bindings",
        "canonical_mutation",
        "derived_candidate_decision",
        "derived_outcome",
        "disposition",
        "execution_overlay",
        "media_type",
        "owning_task",
        "profile_id",
        "readiness_sha256",
        "result_uri",
        "schema_version",
        "selector",
        "source_set_sha256",
        "sources",
    }
)
_RESULT_SOURCE_MEMBERS = frozenset(
    {"artifact_type", "capture_path", "media_type", "sha256", "slot"}
)
_RESULT_MUTATION_MEMBERS = frozenset(
    {
        "mutation_id",
        "observed_outcome_without_mutation",
        "patch_sha256",
        "stable_error_code",
        "target_source",
    }
)

#: Each contract's four direct repository references and the digest of each.
_CONTRACT_REFERENCES = (
    ("artifact_uri", "artifact_sha256"),
    ("artifact_schema_uri", "artifact_schema_sha256"),
    ("admission_schema_uri", "admission_schema_sha256"),
    ("compatibility_evidence_uri", "compatibility_evidence_sha256"),
)
#: The readiness record's own evidence references and the digest of each.
_READINESS_REFERENCES = (
    ("contract_admission_evidence_uri", "contract_admission_evidence_sha256"),
    ("contract_case_evidence_uri", "contract_case_evidence_sha256"),
    ("parent_contract_case_evidence_uri", "parent_contract_case_evidence_sha256"),
)
#: The one contract whose readiness artefact is the control plan itself.
CONTROL_PLAN_CONTRACT = "CTR-020"
_MATERIALISED = "MATERIALISED_FULL_CONTRACT"
_INHERITED = "INHERITED_PARENT_CONTRACT"
#: What each class of contract row declares about its artefact and its domain
#: evidence. The class itself is not read from the row: it follows from the
#: canonical register (CTR-020, or a parent-disabled boundary FULL admits).
_CONTRACT_CLASS_MEMBERS = {
    CONTROL_PLAN_CONTRACT: {
        "artifact_media_type": "application/vnd.bg-open-wallet.implementation-control-plan.v1+jcs",
        "artifact_schema_uri": "repo:packages/contracts/evidence/implementation-control-plan/v1/synthetic-full-v1.schema.json",
        "domain_media_type": "application/vnd.bg-open-wallet.control-plan-readiness-result.v1+jcs",
    },
    _INHERITED: {
        "artifact_media_type": "application/vnd.bg-open-wallet.contract-profile.v1+jcs",
        "artifact_schema_uri": "repo:packages/contracts/meta/v1/contract-profile.schema.json",
        "domain_media_type": "application/vnd.bg-open-wallet.contract-test-result.v1+jcs",
    },
    _MATERIALISED: {
        "artifact_media_type": "application/vnd.bg-open-wallet.full-contract-profile.v1+jcs",
        "artifact_schema_uri": "repo:packages/contracts/meta/v1/full-contract-profile.schema.json",
        "domain_media_type": "application/vnd.bg-open-wallet.full-contract-case-result.v1+jcs",
    },
}


class FullControlExecutionError(ValueError):
    """Every refusal in this module. There is no partial success path."""


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _reject_constant(value: str) -> None:
    raise FullControlExecutionError(f"FULL_CONTROL_NON_FINITE_NUMBER:{value}")


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FullControlExecutionError(f"FULL_CONTROL_DUPLICATE_MEMBER:{key}")
        result[key] = value
    return result


def _jcs(value: Any) -> bytes:
    """RFC 8785 JCS for the JSON subset this kit emits."""
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _load_exact_jcs(raw: bytes, label: str) -> Any:
    if raw.startswith(b"\xef\xbb\xbf"):
        raise FullControlExecutionError(f"FULL_CONTROL_BOM_PROHIBITED:{label}")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise FullControlExecutionError(
            f"FULL_CONTROL_INVALID_JSON:{label}:{error}"
        ) from error
    if _jcs(value) != raw:
        raise FullControlExecutionError(f"FULL_CONTROL_NOT_EXACT_JCS:{label}")
    return value


def repository_root(start: Path | None = None) -> Path:
    """Resolve the repository root without trusting the caller's cwd."""
    current = (start or Path(__file__)).resolve()
    for candidate in (current, *current.parents):
        if candidate.is_dir() and (candidate / _REPO_MARKER).is_file():
            return candidate
    raise FullControlExecutionError("FULL_CONTROL_REPOSITORY_ROOT_NOT_FOUND")


def _read(repo: Path, relative: str) -> bytes:
    path = repo / relative
    try:
        return path.read_bytes()
    except OSError as error:
        raise FullControlExecutionError(
            f"FULL_CONTROL_INPUT_UNREADABLE:{relative}"
        ) from error


def execution_anchor_sha256() -> str:
    """Digest of this adapter's own source, bound into every result."""
    return _sha256(Path(__file__).resolve().read_bytes())


def evaluator_anchor_sha256(repo: Path) -> str:
    return _sha256(_read(repo, EVALUATOR_PATH))


def _pinned_evaluator(repo: Path):
    """Import the pinned evaluator without forking or editing it."""
    contracts = str((repo / "scripts" / "contracts").resolve())
    if contracts not in sys.path:
        sys.path.insert(0, contracts)
    try:
        import control_evaluator  # type: ignore
    except ImportError as error:  # pragma: no cover - packaging failure
        raise FullControlExecutionError(
            "FULL_CONTROL_EVALUATOR_UNAVAILABLE"
        ) from error
    return control_evaluator


def _foundation(repo: Path):
    """The repository's canonical derivations, the ones the generator uses.

    Reused rather than re-implemented so the readiness record is held to the
    exact schema semantics, canonical contract dispositions and standard
    selection it was generated under. Every one of them is derived from
    docs/ and baseline/ as committed at the generator's source base, never
    from the record or the working tree.
    """
    contracts = str((repo / "scripts" / "contracts").resolve())
    if contracts not in sys.path:
        sys.path.insert(0, contracts)
    try:
        import foundation  # type: ignore
    except ImportError as error:  # pragma: no cover - packaging failure
        raise FullControlExecutionError(
            "FULL_READINESS_SCHEMA_VALIDATOR_UNAVAILABLE"
        ) from error
    return foundation


class _TreeView:
    """Repository bytes, with an optional fresh output set laid over them.

    A generator validating the readiness record it is PRODUCING must validate
    it against the artefacts it produced alongside it, not against their
    committed predecessors, which are exactly what it is replacing. ``outputs``
    maps repository-relative paths to those fresh bytes; every other path is
    read from the tree.
    """

    def __init__(self, repo: Path, outputs: Mapping[str, bytes] | None) -> None:
        self.repo = repo
        self.outputs = dict(outputs or {})
        for path, value in self.outputs.items():
            if not isinstance(path, str) or not isinstance(value, bytes):
                raise FullControlExecutionError("FULL_READINESS_OUTPUT_SET_INVALID")
        self._parsed: dict[str, Any] = {}

    def read(self, relative: str) -> bytes:
        if relative in self.outputs:
            return self.outputs[relative]
        return _read(self.repo, relative)

    def parsed(self, relative: str) -> Any:
        if relative not in self._parsed:
            try:
                self._parsed[relative] = json.loads(
                    self.read(relative).decode("utf-8"),
                    object_pairs_hook=_strict_pairs,
                    parse_constant=_reject_constant,
                )
            except (UnicodeError, json.JSONDecodeError) as error:
                raise FullControlExecutionError(
                    f"FULL_READINESS_REFERENCE_NOT_JSON:{relative}"
                ) from error
        return self._parsed[relative]


def _repository_reference(uri: Any, label: str) -> tuple[str, str | None]:
    """Split one ``repo:<path>[#<fragment>]`` reference, refusing any escape."""
    if not isinstance(uri, str) or not uri.startswith("repo:"):
        raise FullControlExecutionError(f"FULL_READINESS_REFERENCE_INVALID:{label}")
    path, separator, fragment = uri.removeprefix("repo:").partition("#")
    pure = PurePosixPath(path)
    if (
        not path
        or pure.is_absolute()
        or ".." in pure.parts
        or pure.as_posix() != path
        or (separator and not fragment)
    ):
        raise FullControlExecutionError(f"FULL_READINESS_REFERENCE_INVALID:{label}")
    return path, (fragment if separator else None)


def _canonical_contract_rows(view: _TreeView) -> dict[str, str]:
    """Contract ID -> row digest, read from the canonical interface register.

    Independent of the generator: the register's anchored table rows are the
    authority for which contracts exist, and each row's digest is the exact
    UTF-8 row without its line terminator.
    """
    try:
        lines = view.read(INTERFACES_PATH).decode("utf-8").splitlines()
    except UnicodeError as error:
        raise FullControlExecutionError(
            "FULL_READINESS_CANONICAL_REGISTER_UNREADABLE"
        ) from error
    rows: dict[str, str] = {}
    for line in lines:
        match = _CANONICAL_CONTRACT_ROW_RE.match(line)
        if not match:
            continue
        contract_id = match.group(2)
        if contract_id != f"CTR-{match.group(1)}" or contract_id in rows:
            raise FullControlExecutionError(
                f"FULL_READINESS_CANONICAL_REGISTER_INVALID:{contract_id}"
            )
        rows[contract_id] = _sha256(line.encode("utf-8"))
    if not rows:
        raise FullControlExecutionError("FULL_READINESS_CANONICAL_REGISTER_UNREADABLE")
    return dict(sorted(rows.items()))


def _one_row_for(document: Any, member: str, contract_id: str, label: str) -> dict[str, Any]:
    rows = document.get(member) if isinstance(document, dict) else None
    matches = [
        row
        for row in (rows if isinstance(rows, list) else ())
        if isinstance(row, dict) and row.get("contract_id") == contract_id
    ]
    if len(matches) != 1:
        raise FullControlExecutionError(
            f"FULL_READINESS_EVIDENCE_ROW_UNRESOLVED:{contract_id}:{label}"
        )
    return matches[0]


def _nested(document: Any, *members: str) -> Any:
    for member in members:
        document = document.get(member) if isinstance(document, dict) else None
    return document


class FrozenFullControlPlan:
    """The frozen accepted FULL control plan, bound to its exact bytes."""

    def __init__(self, repo: Path, raw: bytes | None = None) -> None:
        # ``raw`` lets the generator bind the plan bytes it is PRODUCING rather
        # than the stale committed ones. Without it the regression corpus this
        # kit feeds would validate the previous plan and pass while the new
        # plan was wrong, which is the one failure mode a corpus must not have.
        self.repo = repo
        raw = _read(repo, CONTROL_PLAN_PATH) if raw is None else raw
        plan = _load_exact_jcs(raw, CONTROL_PLAN_PATH)
        if not isinstance(plan, dict):
            raise FullControlExecutionError("FULL_CONTROL_PLAN_NOT_AN_OBJECT")
        if plan.get("profile_id") != FULL_PROFILE_ID:
            raise FullControlExecutionError("FULL_CONTROL_PLAN_PROFILE_MISMATCH")
        if plan.get("execution_overlay") != FULL_OVERLAY:
            raise FullControlExecutionError("FULL_CONTROL_PLAN_OVERLAY_MISMATCH")
        controls = plan.get("controls")
        if not isinstance(controls, list) or not controls:
            raise FullControlExecutionError("FULL_CONTROL_PLAN_CONTROLS_INVALID")
        rows: dict[str, dict[str, Any]] = {}
        for row in controls:
            control_id = row.get("control_id")
            if not isinstance(control_id, str) or not _CONTROL_RE.fullmatch(control_id):
                raise FullControlExecutionError("FULL_CONTROL_PLAN_ROW_ID_INVALID")
            if control_id in rows:
                raise FullControlExecutionError(
                    f"FULL_CONTROL_PLAN_DUPLICATE_ROW:{control_id}"
                )
            rows[control_id] = row
        source_base_commit = plan.get("source_base_commit")
        if not isinstance(source_base_commit, str) or not _COMMIT_RE.fullmatch(
            source_base_commit
        ):
            raise FullControlExecutionError("FULL_CONTROL_PLAN_SOURCE_BASE_INVALID")
        self.plan = plan
        self.rows = rows
        self.plan_sha256 = _sha256(raw)
        self.canonical_input_set_digest = plan["canonical_input_set_digest"]
        self.profile_sha256 = plan["profile_sha256"]
        self.source_base_commit = source_base_commit

    def row(self, control_id: str) -> dict[str, Any]:
        try:
            return self.rows[control_id]
        except KeyError as error:
            raise FullControlExecutionError(
                f"FULL_CONTROL_NOT_IN_FROZEN_PLAN:{control_id}"
            ) from error


class FullReadinessRecord:
    """The applicable validated FULL readiness record for this plan.

    Construction IS validation, through the default file-reading path and the
    ``raw`` path alike: a record that is not the complete, coherent readiness
    ledger for this plan's source base never becomes execution authority, even
    when it is exact JCS and every digest over its own bytes was recomputed.
    ``outputs`` is the generator's fresh output set; see ``_TreeView``.
    """

    def __init__(
        self,
        repo: Path,
        plan: FrozenFullControlPlan,
        raw: bytes | None = None,
        outputs: Mapping[str, bytes] | None = None,
    ) -> None:
        view = _TreeView(repo, outputs)
        raw = view.read(READINESS_PATH) if raw is None else raw
        record = _load_exact_jcs(raw, READINESS_PATH)
        if not isinstance(record, dict):
            raise FullControlExecutionError("FULL_READINESS_NOT_AN_OBJECT")
        if record.get("profile_id") != FULL_PROFILE_ID:
            raise FullControlExecutionError("FULL_READINESS_PROFILE_MISMATCH")
        if record.get("execution_overlay") != FULL_OVERLAY:
            raise FullControlExecutionError("FULL_READINESS_OVERLAY_MISMATCH")
        if record.get("canonical_input_set_digest") != plan.canonical_input_set_digest:
            raise FullControlExecutionError("FULL_READINESS_CANONICAL_INPUT_DRIFT")
        if record.get("profile_sha256") != plan.profile_sha256:
            raise FullControlExecutionError("FULL_READINESS_PROFILE_DIGEST_DRIFT")
        _validate_readiness(view, plan, record)
        self.record = record
        self.readiness_sha256 = _sha256(raw)


def _validate_readiness(
    view: _TreeView, plan: FrozenFullControlPlan, record: dict[str, Any]
) -> None:
    """Re-join one FULL readiness record to its independent authorities.

    Nothing is compared with the record itself, and no reference is accepted
    merely because the bytes it names hash to the digest beside it: a
    reference that resolves is still wrong if it names another contract's
    bytes, and a digest is still wrong if the evidence it summarises says
    something else. So each member is joined to the authority that states it:

    * the source base to the frozen plan;
    * the shape and the standard dispositions to the generator's own
      derivations from docs/ and baseline/;
    * the inventory, row digests, dispositions, invocation, owner and contract
      class to the canonical interface register;
    * each artefact to the canonical contract it profiles and to the domain
      vector that executed against it -- CTR-020's to the frozen plan itself;
    * each compatibility report to the contract it names and the artefact
      that binds it;
    * the admission schema and admission evidence to the admission vector;
    * the domain vector, selector, fixture and case count to the executed
      domain vector, its result row and the fixture bytes it names.
    """
    if record.get("source_base_commit") != plan.source_base_commit:
        raise FullControlExecutionError("FULL_READINESS_SOURCE_BASE_DRIFT")
    canonical = _canonical_contract_rows(view)
    contracts = record.get("contracts")
    if not isinstance(contracts, list) or not all(
        isinstance(row, dict) for row in contracts
    ):
        raise FullControlExecutionError("FULL_READINESS_CONTRACT_INVENTORY_INVALID")
    if [row.get("contract_id") for row in contracts] != list(canonical):
        raise FullControlExecutionError("FULL_READINESS_CONTRACT_INVENTORY_MISMATCH")

    foundation = _foundation(view.repo)
    # The canonical derivations below read canon at the generator's source
    # base; they describe the record's canon only if that is the same commit.
    if plan.source_base_commit != foundation.SOURCE_BASE_COMMIT:
        raise FullControlExecutionError("FULL_READINESS_CANONICAL_BASE_DRIFT")
    try:
        sources = {
            source.contract_id: source
            for source in foundation._contract_sources(view.repo)
        }
        standards = foundation._standard_dispositions(
            view.repo, plan.profile_sha256, FULL_OVERLAY
        )
        schema = foundation._full_readiness_schema(len(standards))
    except (foundation.FoundationError, OSError, subprocess.SubprocessError) as error:
        raise FullControlExecutionError(
            f"FULL_READINESS_CANONICAL_INPUT_INVALID:{type(error).__name__}"
        ) from error
    # The record is held to the schema derived from canon, not to whatever
    # schema file sits beside it; a committed schema that differs from that
    # derivation is itself stale.
    if view.read(READINESS_SCHEMA_PATH) != foundation._pretty(schema):
        raise FullControlExecutionError("FULL_READINESS_SCHEMA_DRIFT")
    try:
        foundation._validate_schema_instance(record, schema)
    except foundation.FoundationError as error:
        raise FullControlExecutionError(
            f"FULL_READINESS_SCHEMA_INVALID:{error}"
        ) from error
    if record["external_standard_dispositions"] != standards:
        raise FullControlExecutionError("FULL_READINESS_STANDARD_DISPOSITIONS_DRIFT")

    def require_digest(uri: Any, digest: Any, label: str) -> tuple[str, str | None]:
        path, fragment = _repository_reference(uri, label)
        if _sha256(view.read(path)) != digest:
            raise FullControlExecutionError(
                f"FULL_READINESS_REFERENCE_DIGEST_MISMATCH:{label}"
            )
        return path, fragment

    evidence_paths: dict[str, str] = {}
    for uri_key, digest_key in _READINESS_REFERENCES:
        evidence_paths[uri_key], _ = require_digest(
            record[uri_key], record[digest_key], uri_key
        )
    parent_path, _ = _repository_reference(
        record["parent_readiness_uri"], "parent_readiness_uri"
    )
    view.read(parent_path)
    if _sha256(view.read(record["profile_path"])) != record["profile_sha256"]:
        raise FullControlExecutionError("FULL_READINESS_PROFILE_BYTES_DRIFT")

    for row in contracts:
        contract_id = row["contract_id"]
        source = sources[contract_id]
        if row["canonical_contract_row_sha256"] != canonical[contract_id]:
            raise FullControlExecutionError(
                f"FULL_READINESS_CANONICAL_ROW_DRIFT:{contract_id}"
            )
        # The contract's class follows from the register, never from the row:
        # CTR-020, a parent-disabled boundary FULL admits, or an inherited one.
        materialised = (
            source.disposition == "DISABLED_GATE" and source.full_disposition == "READY"
        )
        case_source = _MATERIALISED if materialised else _INHERITED
        contract_class = case_source
        if contract_id == CONTROL_PLAN_CONTRACT:
            contract_class = CONTROL_PLAN_CONTRACT
        evidence = row["portable_test_evidence"]
        paths: dict[str, str] = {}
        for uri_key, digest_key in _CONTRACT_REFERENCES:
            paths[uri_key], _ = require_digest(
                row[uri_key], row[digest_key], f"{contract_id}:{uri_key}"
            )

        admission_path, fragment = require_digest(
            evidence["admission_uri"],
            evidence["admission_report_sha256"],
            f"{contract_id}:admission_uri",
        )
        if (
            fragment != contract_id
            or admission_path != evidence_paths["contract_admission_evidence_uri"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_EVIDENCE_SELECTOR_MISMATCH:{contract_id}:admission_uri"
            )
        report = view.parsed(admission_path)
        result_row = _one_row_for(report, "results", contract_id, "admission result")
        vector_row = _one_row_for(report, "vectors", contract_id, "admission vector")
        if (
            _sha256(_jcs(result_row)) != evidence["admission_result_row_sha256"]
            or result_row.get("selector") != evidence["admission_selector"]
            or result_row.get("outcome") != evidence["candidate_outcome"]
            or _sha256(_jcs(vector_row)) != evidence["admission_vector_sha256"]
            or vector_row.get("base_fixture_sha256")
            != evidence["admission_fixture_sha256"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_EVIDENCE_ROW_DRIFT:{contract_id}:admission"
            )
        # The admission cases ran under one disposition, against one schema and
        # one contract profile; the row may only claim the ones they ran under.
        if any(
            admission.get("execution_disposition") != row["execution_disposition"]
            or admission.get("parent_execution_disposition")
            != row["parent_execution_disposition"]
            for admission in (result_row, vector_row)
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_ADMISSION_DISPOSITION_DRIFT:{contract_id}"
            )
        if (
            f"repo:{vector_row.get('schema_path')}" != row["admission_schema_uri"]
            or vector_row.get("schema_sha256") != row["admission_schema_sha256"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_ADMISSION_SCHEMA_BINDING_DRIFT:{contract_id}"
            )
        # An inherited row's artefact IS the profile its admission cases bound.
        # A materialised row's artefact is its FULL profile, which the admission
        # cases did not bind, and CTR-020's is the plan; both are joined below.
        if (
            contract_class == _INHERITED
            and vector_row.get("profile_binding_sha256") != row["artifact_sha256"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_ARTIFACT_BINDING_DRIFT:{contract_id}:admission_vector"
            )

        # What the row may claim is ultimately the register's to say, so
        # evidence re-written together with the record cannot move it either.
        if row["execution_disposition"] != source.full_disposition:
            raise FullControlExecutionError(
                f"FULL_READINESS_DISPOSITION_DRIFT:{contract_id}"
            )
        if row["parent_execution_disposition"] != source.disposition:
            raise FullControlExecutionError(
                f"FULL_READINESS_PARENT_DISPOSITION_DRIFT:{contract_id}"
            )
        if row["active_profile_invoked"] is not (source.full_disposition == "READY"):
            raise FullControlExecutionError(
                f"FULL_READINESS_INVOCATION_DRIFT:{contract_id}"
            )
        if row["owning_component"] != source.accountable_component:
            raise FullControlExecutionError(f"FULL_READINESS_OWNER_DRIFT:{contract_id}")
        if evidence["domain_case_source"] != case_source:
            raise FullControlExecutionError(
                f"FULL_READINESS_DOMAIN_CASE_SOURCE_DRIFT:{contract_id}"
            )
        for member, expected in _CONTRACT_CLASS_MEMBERS[contract_class].items():
            declared = evidence[member] if member.startswith("domain_") else row[member]
            if declared != expected:
                raise FullControlExecutionError(
                    f"FULL_READINESS_CONTRACT_CLASS_DRIFT:{contract_id}:{member}"
                )

        # The artefact must be this contract's: its profile names the contract
        # and the canonical row it was generated from. CTR-020's artefact is
        # the control plan, so it must be the frozen plan being executed.
        artifact: Any = None
        if contract_class == CONTROL_PLAN_CONTRACT:
            if row["artifact_sha256"] != plan.plan_sha256:
                raise FullControlExecutionError(
                    f"FULL_READINESS_ARTIFACT_BINDING_DRIFT:{contract_id}:control_plan"
                )
        else:
            artifact = view.parsed(paths["artifact_uri"])
            if (
                _nested(artifact, "contract_id") != contract_id
                or _nested(artifact, "canonical_contract_row_sha256")
                != canonical[contract_id]
            ):
                raise FullControlExecutionError(
                    "FULL_READINESS_ARTIFACT_BINDING_DRIFT:"
                    f"{contract_id}:canonical_contract"
                )
        compatibility = view.parsed(paths["compatibility_evidence_uri"])
        if _nested(compatibility, "contract_id") != contract_id or (
            artifact is not None
            and _nested(artifact, "compatibility", "evidence_sha256")
            != row["compatibility_evidence_sha256"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_COMPATIBILITY_BINDING_DRIFT:{contract_id}"
            )

        domain_path, fragment = require_digest(
            evidence["domain_uri"],
            evidence["domain_report_sha256"],
            f"{contract_id}:domain_uri",
        )
        expected_domain = evidence_paths[
            "contract_case_evidence_uri"
            if materialised
            else "parent_contract_case_evidence_uri"
        ]
        if fragment != contract_id or domain_path != expected_domain:
            raise FullControlExecutionError(
                f"FULL_READINESS_EVIDENCE_SELECTOR_MISMATCH:{contract_id}:domain_uri"
            )
        domain_report = view.parsed(domain_path)
        domain_row = _one_row_for(
            domain_report, "results", contract_id, "domain result"
        )
        if _sha256(_jcs(domain_row)) != evidence["domain_result_row_sha256"]:
            raise FullControlExecutionError(
                f"FULL_READINESS_EVIDENCE_ROW_DRIFT:{contract_id}:domain"
            )
        vectors = (
            domain_report if materialised else view.parsed(PARENT_CONTRACT_VECTORS_PATH)
        )
        domain_vector = _one_row_for(vectors, "vectors", contract_id, "domain vector")
        _validate_domain_evidence(
            view,
            contract_id,
            evidence,
            domain_row,
            domain_vector,
            materialised,
            _nested(artifact, "artifacts", "fixture_bundle", "path"),
        )
        # The domain cases executed against one profile; the artefact the row
        # names must be that profile, not another valid one for this contract.
        if (
            artifact is not None
            and domain_vector.get("profile_binding_sha256") != row["artifact_sha256"]
        ):
            raise FullControlExecutionError(
                f"FULL_READINESS_ARTIFACT_BINDING_DRIFT:{contract_id}:domain_vector"
            )


def _validate_domain_evidence(
    view: _TreeView,
    contract_id: str,
    evidence: Mapping[str, Any],
    result_row: Mapping[str, Any],
    vector: Mapping[str, Any],
    materialised: bool,
    artifact_fixture_path: Any,
) -> None:
    """Join the declared domain evidence to the vector that was executed.

    The readiness row summarises the domain evidence as a vector digest, a
    selector, a fixture digest and a case count. Each is compared with the
    executed vector, with its result row, and -- for the fixture -- with the
    bytes the vector names; a summary the evidence does not bear out is
    refused however consistently the record itself was re-addressed.
    """

    def drift(relation: str) -> FullControlExecutionError:
        return FullControlExecutionError(
            f"FULL_READINESS_DOMAIN_EVIDENCE_DRIFT:{contract_id}:{relation}"
        )

    if _sha256(_jcs(vector)) != evidence["domain_vector_sha256"]:
        raise drift("vector_digest")
    if (
        vector.get("selector") != evidence["domain_selector"]
        or result_row.get("selector") != evidence["domain_selector"]
    ):
        raise drift("selector")
    if vector.get("fixture_bundle_sha256") != evidence["domain_fixture_sha256"]:
        raise drift("declared_fixture")
    # A materialised FULL vector does not repeat its fixture path; the
    # artefact that profiles it does, and was bound to its contract above.
    fixture_path = (
        artifact_fixture_path if materialised else vector.get("fixture_bundle_path")
    )
    if not isinstance(fixture_path, str):
        raise drift("fixture_content")
    fixture_path, _ = _repository_reference(
        f"repo:{fixture_path}", f"{contract_id}:domain_fixture"
    )
    if _sha256(view.read(fixture_path)) != evidence["domain_fixture_sha256"]:
        raise drift("fixture_content")
    # An inherited result row names the vector and fixture it executed.
    if not materialised and (
        result_row.get("vector_sha256") != evidence["domain_vector_sha256"]
        or result_row.get("fixture_bundle_sha256") != evidence["domain_fixture_sha256"]
    ):
        raise drift("result_vector")
    count_member = (
        "validated_plan_row_count"
        if contract_id == CONTROL_PLAN_CONTRACT
        else "executed_case_count"
    )
    if result_row.get(count_member) != evidence["domain_executed_case_count"]:
        raise drift("case_count")


def _require_digest(name: str, value: Any) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise FullControlExecutionError(f"FULL_CONTROL_BINDING_MALFORMED:{name}")
    return value


@dataclass(frozen=True)
class ExecutionContext:
    """The four bindings only the producing execution can supply.

    Everything else in a result is derived from the frozen plan, the readiness
    record and the pinned sources. These four are not, so a consumer resolving
    a handoff states the run, candidate and manifests it expects and a record
    naming any other one is refused, however well-formed and well-addressed.
    """

    run_id: str
    candidate_build_sha256: str
    executor_manifest_sha256: str
    producer_manifest_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not _RUN_ID_RE.fullmatch(self.run_id):
            raise FullControlExecutionError("FULL_CONTROL_BINDING_MALFORMED:RUN_ID")
        _require_digest("CANDIDATE_BUILD_SHA256", self.candidate_build_sha256)
        _require_digest("EXECUTOR_MANIFEST_SHA256", self.executor_manifest_sha256)
        _require_digest("PRODUCER_MANIFEST_SHA256", self.producer_manifest_sha256)

    def bindings(self) -> dict[str, str]:
        return {
            "CANDIDATE_BUILD_SHA256": self.candidate_build_sha256,
            "EXECUTOR_MANIFEST_SHA256": self.executor_manifest_sha256,
            "PRODUCER_MANIFEST_SHA256": self.producer_manifest_sha256,
            "RUN_ID": self.run_id,
        }


def source_set_sha256(sources: Iterable[Mapping[str, Any]]) -> str:
    """The pinned evaluator's source-set digest, re-derived from a result."""
    return _sha256(
        _jcs(
            [
                {"sha256": source["sha256"], "slot": source["slot"]}
                for source in sorted(sources, key=lambda value: value["slot"])
            ]
        )
    )


def capture_source_slots(
    spec: Mapping[str, Any],
    capture_root: Path,
    slot_paths: Mapping[str, str],
) -> dict[str, bytes]:
    """Capture exactly the slots the frozen row declares, and no others.

    ``capture_root`` is the producing task's real candidate execution output.
    The declared slot set is the authority: a slot the plan declares but the
    caller did not supply is a refusal, and so is a slot the caller supplied
    that the plan does not declare. Neither is silently dropped, because a
    dropped slot is exactly how an unexecuted predicate reads as a pass.
    """
    required = spec.get("required_sources")
    if not isinstance(required, list) or not required:
        raise FullControlExecutionError("FULL_CONTROL_REQUIRED_SOURCES_INVALID")
    declared: list[str] = []
    for source in required:
        slot = source.get("slot")
        if not isinstance(slot, str) or not _SLOT_RE.fullmatch(slot):
            raise FullControlExecutionError("FULL_CONTROL_SLOT_NAME_INVALID")
        declared.append(slot)
    if len(declared) != len(set(declared)):
        raise FullControlExecutionError("FULL_CONTROL_SLOT_DECLARATION_DUPLICATED")
    supplied = set(slot_paths)
    missing = sorted(set(declared) - supplied)
    invented = sorted(supplied - set(declared))
    if missing:
        raise FullControlExecutionError(
            "FULL_CONTROL_SOURCE_SLOT_MISSING:" + ",".join(missing)
        )
    if invented:
        raise FullControlExecutionError(
            "FULL_CONTROL_SOURCE_SLOT_INVENTED:" + ",".join(invented)
        )
    root = capture_root.resolve()
    captured: dict[str, bytes] = {}
    for slot in declared:
        relative = slot_paths[slot]
        if not isinstance(relative, str) or not relative:
            raise FullControlExecutionError(
                f"FULL_CONTROL_SOURCE_PATH_INVALID:{slot}"
            )
        resolved = (root / relative).resolve()
        if not resolved.is_relative_to(root):
            raise FullControlExecutionError(
                f"FULL_CONTROL_SOURCE_PATH_ESCAPES_CAPTURE:{slot}"
            )
        if not resolved.is_file():
            raise FullControlExecutionError(
                f"FULL_CONTROL_SOURCE_SLOT_NOT_CAPTURED:{slot}"
            )
        captured[slot] = resolved.read_bytes()
    return captured


def _mutation_slots(spec: Mapping[str, Any]) -> tuple[dict[str, Any], str, str]:
    mutation = spec.get("mutation")
    if not isinstance(mutation, dict):
        raise FullControlExecutionError("FULL_CONTROL_MUTATION_ABSENT")
    target = mutation.get("target_source")
    patch = mutation.get("canonical_patch")
    if (
        not isinstance(target, str)
        or not target.startswith("MUTATED_")
        or not isinstance(patch, list)
        or not patch
    ):
        raise FullControlExecutionError("FULL_CONTROL_MUTATION_MALFORMED")
    return mutation, target, "BASE_" + target.removeprefix("MUTATED_")


def exercise_canonical_mutation(
    evaluator: Any, spec: Mapping[str, Any], captured: Mapping[str, bytes]
) -> dict[str, bytes]:
    """Prove the captured sources really carry the row's canonical mutation.

    Every FULL row states its refusal as a pair: a clean ``BASE_`` artefact and
    the ``MUTATED_`` one the canonical patch produces from it. Re-deriving the
    mutated slot here is what makes the claim checkable -- a capture whose
    mutated slot is not exactly ``patch(base)`` has not exercised the mutation
    the plan declares, whatever else it may have done, and is refused.

    The returned source set is the SAME capture with the mutation withdrawn
    (mutated slot replaced by its base bytes). Feeding that back to the
    evaluator is the can-fail proof: if the predicate still passes once its own
    declared mutation is gone, the predicate was never testing for it.
    """
    mutation, target, base = _mutation_slots(spec)
    for slot in (target, base):
        if slot not in captured:
            raise FullControlExecutionError(
                f"FULL_CONTROL_MUTATION_SLOT_NOT_CAPTURED:{slot}"
            )
    parsed_base = _load_exact_jcs(captured[base], f"mutation base {base}")
    rederived = _jcs(
        evaluator._apply_patch(
            deepcopy(parsed_base), deepcopy(mutation["canonical_patch"])
        )
    )
    if rederived == captured[base]:
        raise FullControlExecutionError("FULL_CONTROL_MUTATION_CHANGED_NOTHING")
    if rederived != captured[target]:
        raise FullControlExecutionError(
            f"FULL_CONTROL_MUTATION_NOT_EXERCISED:{target}"
        )
    return {**dict(captured), target: captured[base]}


def execute_control(
    *,
    repo: Path,
    control_id: str,
    run_id: str,
    candidate_build_sha256: str,
    executor_manifest_sha256: str,
    producer_manifest_sha256: str,
    capture_root: Path,
    slot_paths: Mapping[str, str],
    plan: FrozenFullControlPlan | None = None,
    readiness: FullReadinessRecord | None = None,
) -> dict[str, Any]:
    """Execute one frozen FULL control row and return its immutable result."""
    if not _CONTROL_RE.fullmatch(control_id):
        raise FullControlExecutionError(f"FULL_CONTROL_ID_MALFORMED:{control_id}")
    context = ExecutionContext(
        run_id=run_id,
        candidate_build_sha256=candidate_build_sha256,
        executor_manifest_sha256=executor_manifest_sha256,
        producer_manifest_sha256=producer_manifest_sha256,
    )

    plan = plan or FrozenFullControlPlan(repo)
    readiness = readiness or FullReadinessRecord(repo, plan)
    row = plan.row(control_id)
    oracle = row["executable_oracle"]
    spec = oracle["predicate_spec"]
    owning_task = row["owning_task"]
    if not _TASK_RE.fullmatch(owning_task):
        raise FullControlExecutionError(
            f"FULL_CONTROL_OWNER_MALFORMED:{owning_task}"
        )
    if list(spec.get("execution_bindings", ())) != sorted(EXECUTION_BINDINGS):
        raise FullControlExecutionError("FULL_CONTROL_BINDING_SET_DISAGREES")
    expected_selector = (
        f"task/{owning_task}/control/{control_id.lower()}/oracle-v1"
    )
    if oracle.get("selector") != expected_selector:
        raise FullControlExecutionError("FULL_CONTROL_SELECTOR_MISMATCH")
    if _sha256(_jcs(spec)) != oracle.get("predicate_spec_sha256"):
        raise FullControlExecutionError("FULL_CONTROL_PREDICATE_SPEC_DIGEST_DRIFT")

    evaluator = _pinned_evaluator(repo)
    evaluator_anchor = evaluator_anchor_sha256(repo)
    pinned = oracle["evaluator"]
    if pinned.get("source_path") != EVALUATOR_PATH:
        raise FullControlExecutionError("FULL_CONTROL_EVALUATOR_PATH_MISMATCH")
    if pinned.get("source_sha256") != evaluator_anchor:
        raise FullControlExecutionError("FULL_CONTROL_EVALUATOR_SOURCE_DRIFT")
    if pinned.get("domain_specs_path") != DOMAIN_SPECS_PATH or pinned.get(
        "domain_specs_sha256"
    ) != _sha256(_read(repo, DOMAIN_SPECS_PATH)):
        raise FullControlExecutionError("FULL_CONTROL_DOMAIN_SPECS_DRIFT")
    captured = capture_source_slots(spec, capture_root, slot_paths)

    # Mutation first. A capture whose mutated slot is not exactly patch(base)
    # also fails the predicate, because the predicate asserts the patch was
    # applied -- but it fails as a generic "predicate not satisfied", which
    # names the symptom rather than the defect. Checking the derivation here
    # means the caller is told the mutation was never exercised.
    withdrawn = exercise_canonical_mutation(evaluator, spec, captured)

    base_result = evaluator.evaluate_control_sources(spec, captured)
    if base_result.get("derived_outcome") != "PASS":
        raise FullControlExecutionError(
            "FULL_CONTROL_PREDICATE_NOT_SATISFIED:"
            + str(base_result.get("stable_error_code"))
        )

    try:
        withdrawn_result = evaluator.evaluate_control_sources(spec, withdrawn)
    except evaluator.ControlEvaluationError as error:
        # Withdrawing the mutation can break the row's own precondition. That
        # still demonstrates the predicate is bound to the mutated bytes, which
        # is the property being proved.
        withdrawn_outcome = "FAIL"
        withdrawn_error = str(error)
    else:
        withdrawn_outcome = withdrawn_result.get("derived_outcome")
        withdrawn_error = withdrawn_result.get("stable_error_code")
    if withdrawn_outcome != "FAIL":
        raise FullControlExecutionError(
            f"FULL_CONTROL_MUTATION_INSENSITIVE:{control_id}"
        )

    uri_template = row["expected_evidence"]["uri_template"]
    if not uri_template.startswith(f"urn:bgow:evidence:{FULL_OVERLAY.lower()}:"):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_URI_NOT_FULL_PROFILE")
    result_uri = uri_template.replace("{candidate_sha256}", candidate_build_sha256)

    sources = []
    for source in spec["required_sources"]:
        slot = source["slot"]
        sources.append(
            {
                "artifact_type": source["artifact_type"],
                "capture_path": slot_paths[slot],
                "media_type": source["media_type"],
                "sha256": _sha256(captured[slot]),
                "slot": slot,
            }
        )

    result = {
        "bindings": {
            "CANDIDATE_BUILD_SHA256": candidate_build_sha256,
            "CANONICAL_INPUT_SET_DIGEST": plan.canonical_input_set_digest,
            "CONTROL_ID": control_id,
            "CONTROL_PLAN_SHA256": plan.plan_sha256,
            "EVALUATOR_ANCHOR_SHA256": evaluator_anchor,
            "EXECUTION_ANCHOR_SHA256": execution_anchor_sha256(),
            "EXECUTOR_MANIFEST_SHA256": executor_manifest_sha256,
            "PREDICATE_SPEC_SHA256": oracle["predicate_spec_sha256"],
            "PRODUCER_MANIFEST_SHA256": producer_manifest_sha256,
            "PROFILE_SHA256": plan.profile_sha256,
            "RUN_ID": run_id,
        },
        "canonical_mutation": {
            "mutation_id": spec["mutation"]["mutation_id"],
            "observed_outcome_without_mutation": "FAIL",
            "patch_sha256": spec["mutation"]["patch_sha256"],
            "stable_error_code": withdrawn_error,
            "target_source": spec["mutation"]["target_source"],
        },
        "derived_candidate_decision": base_result["derived_candidate_decision"],
        "derived_outcome": "PASS",
        "disposition": row["disposition"],
        "execution_overlay": FULL_OVERLAY,
        "media_type": RESULT_MEDIA_TYPE,
        "owning_task": owning_task,
        "profile_id": FULL_PROFILE_ID,
        "readiness_sha256": readiness.readiness_sha256,
        "result_uri": result_uri,
        "schema_version": RESULT_SCHEMA_VERSION,
        "selector": expected_selector,
        "source_set_sha256": base_result["source_set_sha256"],
        "sources": sources,
    }
    validate_result(result, plan=plan, readiness=readiness, context=context)
    return result


def validate_result(
    result: Mapping[str, Any],
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
    context: ExecutionContext,
) -> None:
    """Refuse any result that is not exactly the closed type bound to this run.

    Every member is checked, not only the bindings: the member set is closed,
    the sources are exactly the row's declared slots in declared order, the
    source-set digest is re-derived from them, and owner, disposition,
    decision and mutation are the row's own.
    """
    if not isinstance(result, Mapping):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_NOT_AN_OBJECT")
    members = set(result)
    if members != _RESULT_MEMBERS:
        raise FullControlExecutionError(
            "FULL_CONTROL_RESULT_MEMBER_SET_INVALID:missing="
            + ",".join(sorted(_RESULT_MEMBERS - members))
            + ";unknown="
            + ",".join(sorted(str(name) for name in members - _RESULT_MEMBERS))
        )
    if result["schema_version"] != RESULT_SCHEMA_VERSION:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SCHEMA_VERSION_INVALID")
    if result.get("media_type") != RESULT_MEDIA_TYPE:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MEDIA_TYPE_INVALID")
    if result.get("profile_id") != FULL_PROFILE_ID:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_PROFILE_MISMATCH")
    if result.get("execution_overlay") != FULL_OVERLAY:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_OVERLAY_MISMATCH")
    if result.get("profile_id") == PARENT_PROFILE_ID or result.get(
        "execution_overlay"
    ) == PARENT_OVERLAY:
        raise FullControlExecutionError("FULL_CONTROL_PARENT_RESULT_SUBSTITUTED")
    bindings = result.get("bindings")
    if not isinstance(bindings, dict) or tuple(sorted(bindings)) != tuple(
        sorted(EXECUTION_BINDINGS)
    ):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_BINDING_SET_INVALID")
    for name, value in bindings.items():
        if not isinstance(value, str):
            raise FullControlExecutionError(f"FULL_CONTROL_BINDING_MALFORMED:{name}")
    control_id = bindings["CONTROL_ID"]
    if not _CONTROL_RE.fullmatch(control_id):
        raise FullControlExecutionError("FULL_CONTROL_BINDING_MALFORMED:CONTROL_ID")
    row = plan.row(control_id)
    spec = row["executable_oracle"]["predicate_spec"]
    if bindings["CONTROL_PLAN_SHA256"] != plan.plan_sha256:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_PLAN_BINDING_INVALID")
    if bindings["CANONICAL_INPUT_SET_DIGEST"] != plan.canonical_input_set_digest:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_CANONICAL_BINDING_INVALID")
    if bindings["PROFILE_SHA256"] != plan.profile_sha256:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_PROFILE_BINDING_INVALID")
    if bindings["PREDICATE_SPEC_SHA256"] != row["executable_oracle"][
        "predicate_spec_sha256"
    ]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_PREDICATE_BINDING_INVALID")
    if bindings["EVALUATOR_ANCHOR_SHA256"] != evaluator_anchor_sha256(plan.repo):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_EVALUATOR_BINDING_INVALID")
    if bindings["EXECUTION_ANCHOR_SHA256"] != execution_anchor_sha256():
        raise FullControlExecutionError("FULL_CONTROL_RESULT_EXECUTION_BINDING_INVALID")
    if not _RUN_ID_RE.fullmatch(bindings["RUN_ID"]):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_RUN_BINDING_INVALID")
    for name in (
        "CANDIDATE_BUILD_SHA256",
        "EXECUTOR_MANIFEST_SHA256",
        "PRODUCER_MANIFEST_SHA256",
    ):
        _require_digest(name, bindings[name])
    for name, expected in context.bindings().items():
        if bindings[name] != expected:
            raise FullControlExecutionError(
                f"FULL_CONTROL_RESULT_RUN_CONTEXT_MISMATCH:{name}"
            )
    if result.get("readiness_sha256") != readiness.readiness_sha256:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_READINESS_BINDING_INVALID")
    if result.get("selector") != row["executable_oracle"]["selector"]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SELECTOR_INVALID")
    if result["owning_task"] != row["owning_task"]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_OWNER_INVALID")
    if result["disposition"] != row["disposition"]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_DISPOSITION_INVALID")
    expected_uri = row["expected_evidence"]["uri_template"].replace(
        "{candidate_sha256}", bindings["CANDIDATE_BUILD_SHA256"]
    )
    if result.get("result_uri") != expected_uri:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_URI_INVALID")
    if result.get("derived_outcome") != "PASS":
        raise FullControlExecutionError("FULL_CONTROL_RESULT_OUTCOME_INVALID")
    if result["derived_candidate_decision"] != PASS_DECISION:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_DECISION_INVALID")
    _validate_result_sources(result, spec)
    mutation = result.get("canonical_mutation")
    if not isinstance(mutation, dict) or mutation.get(
        "observed_outcome_without_mutation"
    ) != "FAIL":
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_PROOF_MISSING")
    if set(mutation) != _RESULT_MUTATION_MEMBERS:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_MEMBER_SET_INVALID")
    declared = spec["mutation"]
    if (
        mutation["patch_sha256"] != declared["patch_sha256"]
        or mutation["mutation_id"] != declared["mutation_id"]
        or mutation["target_source"] != declared["target_source"]
    ):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_BINDING_INVALID")
    code = mutation["stable_error_code"]
    if code != spec["failure_semantics"]["stable_error_code"] and not (
        isinstance(code, str) and _EVALUATOR_REFUSAL_RE.fullmatch(code)
    ):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_OUTCOME_INVALID")


def _validate_result_sources(
    result: Mapping[str, Any], spec: Mapping[str, Any]
) -> None:
    """The result's sources are exactly the row's declared slots, in order."""
    sources = result["sources"]
    if not isinstance(sources, list) or not all(
        isinstance(source, dict)
        and set(source) == _RESULT_SOURCE_MEMBERS
        and all(isinstance(value, str) for value in source.values())
        for source in sources
    ):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SOURCES_INVALID")
    declared = [
        (source["slot"], source["artifact_type"], source["media_type"])
        for source in spec["required_sources"]
    ]
    observed = [
        (source["slot"], source["artifact_type"], source["media_type"])
        for source in sources
    ]
    declared_slots = {slot for slot, _type, _media in declared}
    observed_slots = [slot for slot, _type, _media in observed]
    missing = sorted(declared_slots - set(observed_slots))
    invented = sorted(set(observed_slots) - declared_slots)
    if missing:
        raise FullControlExecutionError(
            "FULL_CONTROL_RESULT_SOURCE_SLOT_MISSING:" + ",".join(missing)
        )
    if invented:
        raise FullControlExecutionError(
            "FULL_CONTROL_RESULT_SOURCE_SLOT_INVENTED:" + ",".join(invented)
        )
    if observed != declared:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SOURCE_DECLARATION_MISMATCH")
    for source in sources:
        _require_digest(f"SOURCE:{source['slot']}", source["sha256"])
        path = source["capture_path"]
        pure = PurePosixPath(path)
        if (
            not path
            or "\n" in path
            or "\r" in path
            or pure.is_absolute()
            or ".." in pure.parts
        ):
            raise FullControlExecutionError(
                f"FULL_CONTROL_RESULT_SOURCE_PATH_INVALID:{source['slot']}"
            )
    if result["source_set_sha256"] != source_set_sha256(sources):
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SOURCE_SET_DIGEST_INVALID")
    _mutation, target, base = _mutation_slots(spec)
    digests = {source["slot"]: source["sha256"] for source in sources}
    if target not in digests or base not in digests or digests[target] == digests[base]:
        raise FullControlExecutionError(
            f"FULL_CONTROL_RESULT_MUTATION_NOT_EXERCISED:{target}"
        )


def result_bytes(result: Mapping[str, Any]) -> bytes:
    """The exact single-line JCS bytes a handoff record carries."""
    raw = _jcs(result)
    if b"\n" in raw or b"\r" in raw:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_NOT_SINGLE_LINE")
    return raw


def result_urn(result: Mapping[str, Any]) -> str:
    return "urn:sha256:" + _sha256(result_bytes(result))


def render_handoff(result: Mapping[str, Any]) -> str:
    """Render one append-only ``Final Summary`` record for this result."""
    raw = result_bytes(result)
    candidate = result["bindings"]["CANDIDATE_BUILD_SHA256"]
    lines = [
        f"```{HANDOFF_FENCE}",
        f"selector={result['selector']}",
        f"digest={result_urn(result)}",
        f"candidate={candidate}",
        "result=" + raw.decode("utf-8"),
        "```",
    ]
    return "\n".join(lines)


def render_handoff_block(results: Iterable[Mapping[str, Any]]) -> str:
    """Render one task's whole append-only carrier, at most 30 records."""
    rendered = [render_handoff(result) for result in results]
    if len(rendered) > HANDOFF_MAXIMUM_RECORDS:
        raise FullControlExecutionError(
            f"FULL_CONTROL_HANDOFF_RECORD_LIMIT:{len(rendered)}"
        )
    return "\n".join(rendered)


def _parse_one_record(block: str) -> dict[str, str]:
    lines = block.split("\n")
    if len(lines) != len(_HANDOFF_FIELD_ORDER) + 2:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_RECORD_SHAPE_INVALID")
    if lines[0] != f"```{HANDOFF_FENCE}" or lines[-1] != "```":
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_FENCE_INVALID")
    fields: dict[str, str] = {}
    for name, line in zip(_HANDOFF_FIELD_ORDER, lines[1:-1], strict=True):
        prefix = f"{name}="
        if not line.startswith(prefix):
            raise FullControlExecutionError(
                f"FULL_CONTROL_HANDOFF_FIELD_ORDER_INVALID:{name}"
            )
        fields[name] = line[len(prefix):]
    return fields


def resolve_handoff(
    block: str,
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
    context: ExecutionContext,
) -> dict[str, Any]:
    """Verify one record's digest BEFORE parsing its bytes, then validate it.

    The digest check only proves the bytes are the ones that were addressed.
    The result is then held to the complete closed type and to the run
    ``context`` the consumer expects, so a malformed or substituted result
    that was re-addressed under its own digest is refused all the same.
    """
    fields = _parse_one_record(block)
    raw = fields["result"].encode("utf-8")
    urn = fields["digest"]
    if not urn.startswith("urn:sha256:") or not _DIGEST_RE.fullmatch(
        urn.removeprefix("urn:sha256:")
    ):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_DIGEST_MALFORMED")
    # Digest first. A record whose bytes were altered never reaches the parser.
    if "urn:sha256:" + _sha256(raw) != urn:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_DIGEST_MISMATCH")
    result = _load_exact_jcs(raw, "handoff result")
    if not isinstance(result, dict):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_RESULT_NOT_AN_OBJECT")
    if result.get("selector") != fields["selector"]:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_SELECTOR_MISMATCH")
    if not _COMMIT_RE.fullmatch(fields["candidate"]) and not _DIGEST_RE.fullmatch(
        fields["candidate"]
    ):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CANDIDATE_MALFORMED")
    bindings = result.get("bindings")
    if not isinstance(bindings, dict) or bindings.get(
        "CANDIDATE_BUILD_SHA256"
    ) != fields["candidate"]:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CANDIDATE_MISMATCH")
    validate_result(result, plan=plan, readiness=readiness, context=context)
    return result


def _handoff_blocks(text: str) -> list[str]:
    """The exact fenced record blocks a carrier holds, in order.

    Other code blocks are tracked as CommonMark (and the ledger) reads them, so
    a record inside one, or a near-miss opener, is an ambiguous boundary and
    refused rather than read or skipped.
    """
    opener = f"```{HANDOFF_FENCE}"
    blocks: list[str] = []
    current: list[str] | None = None
    other_closer: re.Pattern[str] | None = None
    for line in text.split("\n"):
        if current is not None:
            if line == opener:
                raise FullControlExecutionError("FULL_CONTROL_HANDOFF_NESTED_FENCE")
            current.append(line)
            if line == "```":
                blocks.append("\n".join(current))
                current = None
        elif _HANDOFF_OPENER_LIKE_RE.match(line) and (
            other_closer is not None or line != opener
        ):
            raise FullControlExecutionError("FULL_CONTROL_HANDOFF_FENCE_AMBIGUOUS")
        elif other_closer is not None:
            if other_closer.fullmatch(line):
                other_closer = None
        elif line == opener:
            current = [line]
        elif fence := _FENCE_OPENER_RE.match(line):
            other_closer = _fence_closer(fence.group(1))
    if current is not None:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_UNTERMINATED_FENCE")
    return blocks


def resolve_handoff_block(
    text: str,
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
    context: ExecutionContext,
) -> list[dict[str, Any]]:
    """Resolve every record one task's carrier holds, append-only and bounded."""
    blocks = _handoff_blocks(text)
    if not blocks:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_NO_RECORDS")
    if len(blocks) > HANDOFF_MAXIMUM_RECORDS:
        raise FullControlExecutionError(
            f"FULL_CONTROL_HANDOFF_RECORD_LIMIT:{len(blocks)}"
        )
    resolved = [
        resolve_handoff(block, plan=plan, readiness=readiness, context=context)
        for block in blocks
    ]
    selectors = [row["selector"] for row in resolved]
    if len(selectors) != len(set(selectors)):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_DUPLICATE_SELECTOR")
    return resolved


class _LedgerYamlLoader(yaml.SafeLoader):
    """The ledger's front-matter loader: a duplicate key is invalid, not last-wins."""


def _unique_mapping(loader: _LedgerYamlLoader, node: yaml.MappingNode, deep: bool = False):
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_LedgerYamlLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping
)


def _task_carrier(task_text: str) -> tuple[str, str, str]:
    """A task file's id, status and Final Summary records, read as the ledger does.

    Front matter is strict YAML, split at the ledger's delimiters. Sections are
    the H2 headings outside code blocks; content before the first one or a
    repeated section is malformed. The carrier is ONLY the ``Final Summary``
    section, so a record moved to Comments is no longer carried. Its Backlog.md
    BEGIN/END boundaries are either absent or exactly one matching pair
    enclosing it; a summary boundary anywhere else is ambiguous.
    """
    if not task_text.startswith("---\n") or "\n---\n" not in task_text[4:]:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_FRONTMATTER_INVALID")
    front, body = task_text[4:].split("\n---\n", 1)
    try:
        metadata = yaml.load(front, Loader=_LedgerYamlLoader)
    except (yaml.YAMLError, TypeError) as error:
        raise FullControlExecutionError(
            "FULL_CONTROL_HANDOFF_CARRIER_FRONTMATTER_INVALID"
        ) from error
    if not isinstance(metadata, dict):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_FRONTMATTER_INVALID")
    task_id, status = metadata.get("id"), metadata.get("status")
    if not isinstance(task_id, str) or not _TASK_RE.fullmatch(task_id):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_ID_INVALID")
    if status not in (STAGED_CARRIER_STATUS, DONE_CARRIER_STATUS):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_STATUS_INVALID")
    headings = list(_H2_RE.finditer(_mask_code_blocks(body)))
    if not headings or body[: headings[0].start()].strip():
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_SECTIONS_INVALID")
    sections: dict[str, str] = {}
    for index, heading in enumerate(headings):
        name = heading.group(1).strip().casefold()
        if name in sections:
            raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_SECTIONS_INVALID")
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        sections[name] = body[heading.end() : end].strip()
    summary = sections.get("final summary")
    markers = len(_SUMMARY_MARKER_RE.findall(body))
    if summary is None or markers not in (0, 2):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_FINAL_SUMMARY_INVALID")
    if markers:
        bounded = _SUMMARY_BOUNDED_RE.fullmatch(summary)
        if bounded is None:
            raise FullControlExecutionError("FULL_CONTROL_HANDOFF_FINAL_SUMMARY_INVALID")
        summary = bounded.group(2)
    return task_id, status, summary


def _fence_closer(mark: str) -> re.Pattern[str]:
    """The CommonMark closing fence for an opening ``mark``."""
    return re.compile(rf" {{0,3}}{re.escape(mark[0])}{{{len(mark)},}}[ \t]*")


def _mask_code_blocks(text: str) -> str:
    """Blank every code-block line, keeping offsets, as the ledger does."""
    masked: list[str] = []
    closer: re.Pattern[str] | None = None
    for line in text.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        if closer is None:
            fence = _FENCE_OPENER_RE.match(content)
            if fence is None:
                masked.append(line)
                continue
            closer = _fence_closer(fence.group(1))
        elif closer.fullmatch(content):
            closer = None
        masked.append(" " * len(content) + line[len(content) :])
    return "".join(masked)


def resolve_task_carrier(
    task_text: str,
    *,
    use: str,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
    context: ExecutionContext,
) -> list[dict[str, Any]]:
    """Resolve the records a Demo Pending or Done task's Final Summary carries.

    The task's own status decides what the records may be used for, not the
    caller: a Demo Pending carrier resolves for ``ENGINEERING_USE`` only and is
    refused as ``FINAL_EVIDENCE_USE`` however valid its records are. Every
    record must be one of the carrier task's own controls.
    """
    if use not in (ENGINEERING_USE, FINAL_EVIDENCE_USE):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_USE_INVALID")
    task_id, status, summary = _task_carrier(task_text)
    if status == STAGED_CARRIER_STATUS and use != ENGINEERING_USE:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_STAGED_NOT_FINAL_EVIDENCE")
    resolved = resolve_handoff_block(
        summary, plan=plan, readiness=readiness, context=context
    )
    for result in resolved:
        if result["owning_task"] != task_id:
            raise FullControlExecutionError(
                f"FULL_CONTROL_HANDOFF_CARRIER_OWNER_MISMATCH:{result['owning_task']}"
            )
    return resolved


def verify_staged_carrier_preserved(
    staged_task_text: str,
    done_task_text: str,
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
    context: ExecutionContext,
) -> list[dict[str, Any]]:
    """The Done checkpoint is the same task carrying the staged record bytes.

    Closing the final walkthrough appends demo evidence only; a record that is
    altered, dropped, reordered or added there, or a Done task other than the
    one that staged it, was never the reviewed handoff. Returns the Done
    carrier's records resolved as final evidence.
    """
    staged_id, staged_status, staged = _task_carrier(staged_task_text)
    done_id, done_status, done = _task_carrier(done_task_text)
    if staged_status != STAGED_CARRIER_STATUS or done_status != DONE_CARRIER_STATUS:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_TRANSITION_INVALID")
    if done_id != staged_id:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CARRIER_TASK_CHANGED")
    if _handoff_blocks(done) != _handoff_blocks(staged):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_STAGED_BYTES_NOT_PRESERVED")
    return resolve_task_carrier(
        done_task_text,
        use=FINAL_EVIDENCE_USE,
        plan=plan,
        readiness=readiness,
        context=context,
    )


__all__ = [
    "DONE_CARRIER_STATUS",
    "ENGINEERING_USE",
    "EXECUTION_BINDINGS",
    "ExecutionContext",
    "FINAL_EVIDENCE_USE",
    "FrozenFullControlPlan",
    "FullControlExecutionError",
    "FullReadinessRecord",
    "HANDOFF_MAXIMUM_RECORDS",
    "STAGED_CARRIER_STATUS",
    "capture_source_slots",
    "execute_control",
    "exercise_canonical_mutation",
    "execution_anchor_sha256",
    "evaluator_anchor_sha256",
    "render_handoff",
    "render_handoff_block",
    "repository_root",
    "resolve_handoff",
    "resolve_handoff_block",
    "resolve_task_carrier",
    "result_bytes",
    "result_urn",
    "source_set_sha256",
    "validate_result",
    "verify_staged_carrier_preserved",
]
