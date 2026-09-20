#!/usr/bin/env python3
"""Shared SYNTHETIC_FULL_V1 control-execution kit.

This is the single execution path every later FULL implementation task uses to
turn one frozen control-plan row into one immutable, content-addressed result.

It does four things and refuses to do any of them partially:

* reads the FROZEN accepted FULL control plan and the applicable validated FULL
  readiness record, and binds their exact committed bytes;
* resolves and captures every declared source slot from the producing task's
  real candidate execution -- a slot that is missing, or one the caller invented
  that the plan does not declare, fails closed rather than being skipped;
* runs the pinned predicate evaluator over those captured bytes and then
  exercises the row's canonical mutation as a can-fail proof: a predicate that
  still passes under its own declared mutation is not evidence, so it is
  refused;
* emits exactly one RFC 8785 JCS result carrying all eleven declared bindings to
  the exact candidate, plus an append-only Backlog ``Final Summary`` carrier for
  it whose digest is verified before the bytes are ever parsed.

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
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable, Mapping

_REPO_MARKER = "scripts/contracts/control_evaluator.py"

CONTROL_PLAN_PATH = "packages/testkit/control-plans/synthetic-full-v1.json"
PARENT_CONTROL_PLAN_PATH = "packages/testkit/control-plans/synthetic-e2e-v1.json"
READINESS_PATH = "packages/contracts/readiness/synthetic-full-v1.json"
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
HANDOFF_FENCE = "bgow-full-control-result"
HANDOFF_MAXIMUM_RECORDS = 30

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
_HANDOFF_FIELD_ORDER = ("selector", "digest", "candidate", "result")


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
        self.plan = plan
        self.rows = rows
        self.plan_sha256 = _sha256(raw)
        self.canonical_input_set_digest = plan["canonical_input_set_digest"]
        self.profile_sha256 = plan["profile_sha256"]

    def row(self, control_id: str) -> dict[str, Any]:
        try:
            return self.rows[control_id]
        except KeyError as error:
            raise FullControlExecutionError(
                f"FULL_CONTROL_NOT_IN_FROZEN_PLAN:{control_id}"
            ) from error


class FullReadinessRecord:
    """The applicable validated FULL readiness record for this plan."""

    def __init__(
        self, repo: Path, plan: FrozenFullControlPlan, raw: bytes | None = None
    ) -> None:
        raw = _read(repo, READINESS_PATH) if raw is None else raw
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
        self.record = record
        self.readiness_sha256 = _sha256(raw)


def _require_digest(name: str, value: Any) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise FullControlExecutionError(f"FULL_CONTROL_BINDING_MALFORMED:{name}")
    return value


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
    if not _RUN_ID_RE.fullmatch(run_id):
        raise FullControlExecutionError("FULL_CONTROL_BINDING_MALFORMED:RUN_ID")
    _require_digest("CANDIDATE_BUILD_SHA256", candidate_build_sha256)
    _require_digest("EXECUTOR_MANIFEST_SHA256", executor_manifest_sha256)
    _require_digest("PRODUCER_MANIFEST_SHA256", producer_manifest_sha256)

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
    validate_result(result, plan=plan, readiness=readiness)
    return result


def validate_result(
    result: Mapping[str, Any],
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
) -> None:
    """Refuse any result that is not bound to exactly this plan and profile."""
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
    control_id = bindings["CONTROL_ID"]
    row = plan.row(control_id)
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
    if result.get("readiness_sha256") != readiness.readiness_sha256:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_READINESS_BINDING_INVALID")
    if result.get("selector") != row["executable_oracle"]["selector"]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_SELECTOR_INVALID")
    expected_uri = row["expected_evidence"]["uri_template"].replace(
        "{candidate_sha256}", bindings["CANDIDATE_BUILD_SHA256"]
    )
    if result.get("result_uri") != expected_uri:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_URI_INVALID")
    if result.get("derived_outcome") != "PASS":
        raise FullControlExecutionError("FULL_CONTROL_RESULT_OUTCOME_INVALID")
    mutation = result.get("canonical_mutation")
    if not isinstance(mutation, dict) or mutation.get(
        "observed_outcome_without_mutation"
    ) != "FAIL":
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_PROOF_MISSING")
    if mutation.get("patch_sha256") != row["executable_oracle"]["predicate_spec"][
        "mutation"
    ]["patch_sha256"]:
        raise FullControlExecutionError("FULL_CONTROL_RESULT_MUTATION_BINDING_INVALID")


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
) -> dict[str, Any]:
    """Verify one record's digest BEFORE parsing its bytes, then validate it."""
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
    if result["bindings"]["CANDIDATE_BUILD_SHA256"] != fields["candidate"]:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_CANDIDATE_MISMATCH")
    validate_result(result, plan=plan, readiness=readiness)
    return result


def resolve_handoff_block(
    text: str,
    *,
    plan: FrozenFullControlPlan,
    readiness: FullReadinessRecord,
) -> list[dict[str, Any]]:
    """Resolve every record one task's carrier holds, append-only and bounded."""
    lines = text.split("\n")
    blocks: list[str] = []
    current: list[str] | None = None
    for line in lines:
        if line == f"```{HANDOFF_FENCE}":
            if current is not None:
                raise FullControlExecutionError("FULL_CONTROL_HANDOFF_NESTED_FENCE")
            current = [line]
        elif current is not None:
            current.append(line)
            if line == "```":
                blocks.append("\n".join(current))
                current = None
    if current is not None:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_UNTERMINATED_FENCE")
    if not blocks:
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_NO_RECORDS")
    if len(blocks) > HANDOFF_MAXIMUM_RECORDS:
        raise FullControlExecutionError(
            f"FULL_CONTROL_HANDOFF_RECORD_LIMIT:{len(blocks)}"
        )
    resolved = [
        resolve_handoff(block, plan=plan, readiness=readiness) for block in blocks
    ]
    selectors = [row["selector"] for row in resolved]
    if len(selectors) != len(set(selectors)):
        raise FullControlExecutionError("FULL_CONTROL_HANDOFF_DUPLICATE_SELECTOR")
    return resolved


__all__ = [
    "EXECUTION_BINDINGS",
    "FrozenFullControlPlan",
    "FullControlExecutionError",
    "FullReadinessRecord",
    "HANDOFF_MAXIMUM_RECORDS",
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
    "result_bytes",
    "result_urn",
    "validate_result",
]
