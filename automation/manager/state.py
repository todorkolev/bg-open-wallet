"""Fail-closed lifecycle proposal and R0 state-mutation boundary.

The pure lifecycle oracle accepts diagnostic caller facts.  This module does
not.  It binds a proposal to one committed fact composition and recomputes
that composition while holding the single-manager lock before evaluating a
write attempt.  The checked-in R0 construction has no mutation authority, so
``attempt_locked_write`` always returns a blocked report and performs no
filesystem or Git write.

Atomic file primitives and checkpointed dispatch are implemented separately;
they cannot be reached through this locked production boundary until a
reviewed activation implementation and qualified runtime exist.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from automation.manager.facts import FactCompositionError, compose_committed_facts
from automation.manager.repository import RepositoryError, acquire_manager_lock
from automation.validators import lifecycle_oracle


DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class StateTransitionError(ValueError):
    """A proposal is malformed, stale, or detached from canonical state."""


def _strict_json_loads(content: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise StateTransitionError(f"{label}: duplicate JSON key {key!r}")
            value[key] = item
        return value

    def reject_constant(token: str) -> object:
        raise StateTransitionError(f"{label}: non-finite number {token!r} is forbidden")

    try:
        parsed = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateTransitionError(f"{label}: invalid canonical JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise StateTransitionError(f"{label}: top-level value must be an object")
    return parsed


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise StateTransitionError(f"value is not finite canonical JSON: {exc}") from exc


def canonical_digest(value: object) -> str:
    """Return the deterministic digest used for proposal compare-and-swap."""

    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class TransitionProposal:
    """Immutable proposal bound to one exact committed previous state."""

    run_id: str
    source_commit: str
    previous_state_digest: str
    proposed_state_digest: str
    proposal_digest: str
    proposed_state_json: bytes

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        source_commit: str,
        previous_state: Mapping[str, Any],
        proposed_state: Mapping[str, Any],
    ) -> "TransitionProposal":
        proposed_bytes = _canonical_json(proposed_state)
        detached = _strict_json_loads(proposed_bytes, "proposed state")
        previous_digest = canonical_digest(previous_state)
        proposed_digest = canonical_digest(detached)
        material = {
            "run_id": run_id,
            "source_commit": source_commit,
            "previous_state_digest": previous_digest,
            "proposed_state_digest": proposed_digest,
        }
        if not isinstance(run_id, str) or not run_id:
            raise StateTransitionError("run_id is required")
        if not isinstance(source_commit, str) or COMMIT_RE.fullmatch(source_commit) is None:
            raise StateTransitionError("source_commit must be an exact commit SHA")
        return cls(
            run_id=run_id,
            source_commit=source_commit,
            previous_state_digest=previous_digest,
            proposed_state_digest=proposed_digest,
            proposal_digest=canonical_digest(material),
            proposed_state_json=proposed_bytes,
        )

    def proposed_state(self) -> dict[str, Any]:
        """Return a detached copy of the proposed state."""

        return _strict_json_loads(self.proposed_state_json, "proposed state")


def build_proposal(
    composition: Mapping[str, Any],
    proposed_state: Mapping[str, Any],
) -> TransitionProposal:
    """Bind a proposed state to one exact committed fact composition."""

    _require_composition(composition)
    state = composition.get("state")
    if not isinstance(state, Mapping):
        raise StateTransitionError("composition.state must be an object")
    return TransitionProposal.create(
        run_id=str(composition["run_id"]),
        source_commit=str(composition["source_commit"]),
        previous_state=state,
        proposed_state=proposed_state,
    )


def evaluate_proposal(
    composition: Mapping[str, Any],
    proposal: TransitionProposal,
) -> dict[str, Any]:
    """Evaluate a proposal using only facts composed from committed records."""

    _require_composition(composition)
    if not isinstance(proposal, TransitionProposal):
        raise StateTransitionError("proposal must be a TransitionProposal")
    state = composition.get("state")
    facts = composition.get("facts")
    if not isinstance(state, Mapping) or not isinstance(facts, Mapping):
        raise StateTransitionError("composition must contain state and facts objects")
    mismatches: list[str] = []
    if proposal.run_id != composition.get("run_id"):
        mismatches.append("run_id")
    if proposal.source_commit != composition.get("source_commit"):
        mismatches.append("source_commit")
    if proposal.previous_state_digest != canonical_digest(state):
        mismatches.append("previous_state_digest")
    if proposal.proposed_state_digest != canonical_digest(proposal.proposed_state()):
        mismatches.append("proposed_state_digest")
    expected_proposal_digest = canonical_digest(
        {
            "run_id": proposal.run_id,
            "source_commit": proposal.source_commit,
            "previous_state_digest": proposal.previous_state_digest,
            "proposed_state_digest": proposal.proposed_state_digest,
        }
    )
    if proposal.proposal_digest != expected_proposal_digest:
        mismatches.append("proposal_digest")
    if mismatches:
        raise StateTransitionError(
            "proposal does not bind canonical committed state: " + ", ".join(mismatches)
        )

    oracle = lifecycle_oracle.validate_transition(
        state,
        proposal.proposed_state(),
        facts,
    )
    return {
        "schema_version": 1,
        "kind": "manager-transition-validation",
        "status": oracle.get("status"),
        "transition_allowed": oracle.get("transition_allowed") is True,
        "proposal_digest": proposal.proposal_digest,
        "composition_digest": composition.get("composition_digest"),
        "source_commit": proposal.source_commit,
        "run_id": proposal.run_id,
        "findings": oracle.get("findings", []),
        "recovery_actions": oracle.get("recovery_actions", []),
        # A standalone evaluation validates the composition's deterministic
        # binding only.  The locked write path is the boundary that recomposes
        # those inputs from Git; callers cannot turn this diagnostic result
        # into provenance or mutation authority.
        "composition_digest_validated": True,
        "canonical_record_provenance_verified": False,
        "caller_fact_bundle_accepted": False,
        "caller_validation_report_accepted": False,
        "producer_identity_authenticated": False,
        "command_execution_authenticated": False,
        "state_mutation_authorized": False,
        "writes_performed": False,
    }


def attempt_locked_write(
    *,
    repo: Path | str,
    proposal: TransitionProposal,
) -> dict[str, Any]:
    """Recompose under the manager lock and refuse the R0 write.

    No validation report or caller fact object is accepted.  The function
    recomputes exact committed facts internally, evaluates the proposal, then
    applies the checked-in environment/runtime/activation boundary.  R0 has no
    authenticated mutation implementation, so the only possible result is a
    deterministic blocked report with zero writes.
    """

    root = Path(repo)
    try:
        with acquire_manager_lock(root):
            composition = compose_committed_facts(root, proposal.run_id, commit="HEAD")
            validation = evaluate_proposal(composition, proposal)
            environment = composition.get("environment")
            if not isinstance(environment, Mapping):
                raise StateTransitionError("composition.environment must be an object")
            lock = environment.get("activation_lock")
            runtime = environment.get("runtime_selection")
            qualification = environment.get("qualification")
            reasons = _mutation_blockers(lock, runtime, qualification, validation)
            return {
                "schema_version": 1,
                "kind": "manager-state-write-report",
                "status": "BLOCKED",
                "run_id": proposal.run_id,
                "source_commit": composition.get("source_commit"),
                "proposal_digest": proposal.proposal_digest,
                "composition_digest": composition.get("composition_digest"),
                "transition_allowed": validation["transition_allowed"],
                "blockers": reasons,
                "state_mutation_authorized": False,
                "caller_fact_bundle_accepted": False,
                "caller_validation_report_accepted": False,
                "checkpoint_created": False,
                "external_effect_performed": False,
                "writes_performed": False,
            }
    except (FactCompositionError, RepositoryError) as exc:
        raise StateTransitionError(str(exc)) from exc


def _mutation_blockers(
    lock: object,
    runtime: object,
    qualification: object,
    validation: Mapping[str, Any],
) -> list[dict[str, str]]:
    blockers: list[dict[str, str]] = []
    if not isinstance(lock, Mapping) or lock.get("status") != "UNLOCKED":
        blockers.append(
            {"code": "ACTIVATION_LOCKED", "detail": "activation lock is not UNLOCKED"}
        )
    if not isinstance(lock, Mapping) or lock.get("unlock_implementation") != "IMPLEMENTED":
        blockers.append(
            {
                "code": "MUTATION_IMPLEMENTATION_UNAVAILABLE",
                "detail": "reviewed unlock/state-mutation implementation is absent",
            }
        )
    if not isinstance(runtime, Mapping) or runtime.get("status") != "SELECTED":
        blockers.append(
            {"code": "RUNTIME_UNSELECTED", "detail": "manager runtime is not selected"}
        )
    if not isinstance(qualification, Mapping) or qualification.get("status") != "QUALIFIED":
        blockers.append(
            {
                "code": "ENVIRONMENT_UNQUALIFIED",
                "detail": "implementation environment is not qualified",
            }
        )
    if validation.get("transition_allowed") is not True:
        blockers.append(
            {
                "code": "TRANSITION_NOT_ALLOWED",
                "detail": "deterministic lifecycle validation did not pass",
            }
        )
    # Even hypothetical labels cannot activate this R0 code path.  A future
    # implementation must replace this boundary through a separately reviewed
    # change and bind authenticated human/runtime authority.
    blockers.append(
        {
            "code": "AUTHENTICATED_MUTATION_PATH_NOT_IMPLEMENTED",
            "detail": "R0 deliberately has no authenticated state writer",
        }
    )
    return sorted(blockers, key=lambda item: item["code"])


def _require_composition(composition: Mapping[str, Any]) -> None:
    if not isinstance(composition, Mapping):
        raise StateTransitionError("composition must be an object")
    if composition.get("kind") != "committed-fact-composition":
        raise StateTransitionError("composition has an unexpected kind")
    if composition.get("status") != "COMPOSED":
        raise StateTransitionError("composition is not complete")
    if composition.get("canonical_state_permitted") is not True:
        raise StateTransitionError(
            "committed state is forbidden by the exact R0 lock/environment policy"
        )
    if composition.get("operational_reconciliation_permitted") is not True:
        raise StateTransitionError(
            "committed state exceeds the manager's implemented semantic replay boundary"
        )
    if not isinstance(composition.get("source_commit"), str) or COMMIT_RE.fullmatch(
        str(composition.get("source_commit"))
    ) is None:
        raise StateTransitionError("composition source_commit is invalid")
    digest = composition.get("composition_digest")
    if not isinstance(digest, str) or DIGEST_RE.fullmatch(digest) is None:
        raise StateTransitionError("composition_digest is invalid")
    material = dict(composition)
    material.pop("composition_digest", None)
    if digest != canonical_digest(material):
        raise StateTransitionError("composition_digest does not match canonical content")


__all__ = [
    "StateTransitionError",
    "TransitionProposal",
    "attempt_locked_write",
    "build_proposal",
    "canonical_digest",
    "evaluate_proposal",
]
