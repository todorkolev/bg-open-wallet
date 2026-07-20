"""Provider-neutral checkpoint-before-invocation dispatch boundary.

This module deliberately does not contain a Codex, Claude, or simulation
adapter.  A caller supplies two trusted boundaries: one that creates and
verifies a durable Git checkpoint and one adapter for each invocable role.
The coordinator checks their receipts against the exact immutable request
before allowing the next external effect.

The receipts are structural bindings, not identity attestations.  In
particular, this module does not claim to authenticate a human, provider, or
agent identity and does not grant lifecycle mutation authority.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping, Protocol


RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class DispatchError(ValueError):
    """A fail-closed dispatch invariant was not satisfied."""


class DispatchRole(str, Enum):
    """The only provider-neutral roles this boundary may invoke."""

    WORKER = "worker"
    REVIEWER = "reviewer"


@dataclass(frozen=True, slots=True)
class DispatchRequest:
    """Exact durable-state proposal to checkpoint before one invocation."""

    run_id: str
    task_id: str
    attempt: int
    attempt_id: str
    role: DispatchRole
    state_digest: str
    proposal_digest: str
    source_commit: str
    checkpoint_commit: str
    candidate_commit: str | None = None


@dataclass(frozen=True, slots=True)
class CheckpointReceipt:
    """Exact receipt returned by the trusted durable-checkpoint boundary."""

    run_id: str
    task_id: str
    attempt: int
    attempt_id: str
    role: DispatchRole
    state_digest: str
    proposal_digest: str
    source_commit: str
    checkpoint_commit: str
    candidate_commit: str | None
    durable: bool
    verified: bool

    @classmethod
    def for_request(
        cls,
        request: DispatchRequest,
        *,
        durable: bool,
        verified: bool,
    ) -> "CheckpointReceipt":
        """Bind explicit checkpoint outcomes to an exact request.

        This convenience constructor performs no verification itself.  It is
        intended to make the exact binding explicit in checkpoint
        implementations; only the coordinator decides whether to accept the
        resulting receipt.
        """

        return cls(
            run_id=request.run_id,
            task_id=request.task_id,
            attempt=request.attempt,
            attempt_id=request.attempt_id,
            role=request.role,
            state_digest=request.state_digest,
            proposal_digest=request.proposal_digest,
            source_commit=request.source_commit,
            checkpoint_commit=request.checkpoint_commit,
            candidate_commit=request.candidate_commit,
            durable=durable,
            verified=verified,
        )


@dataclass(frozen=True, slots=True)
class InvocationReceipt:
    """Exact receipt returned after a provider accepted one invocation."""

    run_id: str
    task_id: str
    attempt: int
    attempt_id: str
    role: DispatchRole
    state_digest: str
    proposal_digest: str
    source_commit: str
    checkpoint_commit: str
    candidate_commit: str | None
    invocation_id: str

    @classmethod
    def for_request(
        cls,
        request: DispatchRequest,
        *,
        invocation_id: str,
    ) -> "InvocationReceipt":
        """Build an exact adapter receipt without adding provider semantics."""

        return cls(
            run_id=request.run_id,
            task_id=request.task_id,
            attempt=request.attempt,
            attempt_id=request.attempt_id,
            role=request.role,
            state_digest=request.state_digest,
            proposal_digest=request.proposal_digest,
            source_commit=request.source_commit,
            checkpoint_commit=request.checkpoint_commit,
            candidate_commit=request.candidate_commit,
            invocation_id=invocation_id,
        )


class CheckpointWriter(Protocol):
    """Trusted boundary that commits, pushes, and verifies proposed state."""

    def checkpoint(self, request: DispatchRequest) -> CheckpointReceipt:
        """Return a receipt only after the request is durably checkpointed."""


class InvocationAdapter(Protocol):
    """Minimal provider-neutral worker or reviewer invocation boundary."""

    role: DispatchRole

    def invoke(
        self,
        request: DispatchRequest,
        checkpoint: CheckpointReceipt,
    ) -> InvocationReceipt:
        """Invoke exactly the request bound by the verified checkpoint."""


class DispatchCoordinator:
    """Checkpoint and verify durable state before any provider invocation."""

    # Honest boundary metadata: this coordinator only orders and binds the two
    # effects.  Selection, qualification, identity authentication, lifecycle
    # authorization, and campaign activation must be established elsewhere.
    performs_runtime_selection = False
    performs_environment_qualification = False
    authenticates_identity = False
    grants_state_mutation_authority = False
    grants_activation_authority = False

    def __init__(
        self,
        *,
        checkpoint_writer: CheckpointWriter,
        adapters: Mapping[DispatchRole, InvocationAdapter],
    ) -> None:
        self._checkpoint_writer = checkpoint_writer
        self._adapters = MappingProxyType(dict(adapters))

    def dispatch(self, request: DispatchRequest) -> InvocationReceipt:
        """Checkpoint one exact request and then invoke its declared role.

        Any invalid request, missing/mismatched adapter, unverified checkpoint,
        or mismatched receipt raises :class:`DispatchError`.  The invocation
        adapter is never called before a positive checkpoint receipt has been
        checked in full.
        """

        _validate_request(request)
        adapter = self._adapter_for(request.role)

        checkpoint = self._checkpoint_writer.checkpoint(request)
        _validate_checkpoint_receipt(request, checkpoint)

        invocation = adapter.invoke(request, checkpoint)
        _validate_invocation_receipt(request, invocation)
        return invocation

    def _adapter_for(self, role: DispatchRole) -> InvocationAdapter:
        adapter = self._adapters.get(role)
        if adapter is None:
            raise DispatchError(f"no invocation adapter configured for role {role.value!r}")
        if getattr(adapter, "role", None) is not role:
            raise DispatchError(
                f"invocation adapter role mismatch for requested role {role.value!r}"
            )
        return adapter


def _validate_request(request: DispatchRequest) -> None:
    if not isinstance(request, DispatchRequest):
        raise DispatchError("dispatch request must be a DispatchRequest")
    _validate_binding(request, label="dispatch request")
    if request.role is DispatchRole.WORKER:
        if request.candidate_commit is not None:
            raise DispatchError("worker dispatch must not bind a candidate commit")
    elif request.role is DispatchRole.REVIEWER:
        if request.candidate_commit is None:
            raise DispatchError("reviewer dispatch requires an exact candidate commit")
    else:
        raise DispatchError("dispatch role must be worker or reviewer")


def _validate_checkpoint_receipt(
    request: DispatchRequest,
    receipt: CheckpointReceipt,
) -> None:
    if not isinstance(receipt, CheckpointReceipt):
        raise DispatchError("checkpoint writer returned no CheckpointReceipt")
    _validate_binding(receipt, label="checkpoint receipt")
    _require_exact_binding(request, receipt, label="checkpoint receipt")
    if receipt.durable is not True:
        raise DispatchError("checkpoint receipt is not durable")
    if receipt.verified is not True:
        raise DispatchError("checkpoint receipt is not verified")


def _validate_invocation_receipt(
    request: DispatchRequest,
    receipt: InvocationReceipt,
) -> None:
    if not isinstance(receipt, InvocationReceipt):
        raise DispatchError("invocation adapter returned no InvocationReceipt")
    _validate_binding(receipt, label="invocation receipt")
    _require_exact_binding(request, receipt, label="invocation receipt")
    if not _canonical_text(receipt.invocation_id):
        raise DispatchError("invocation receipt has an invalid invocation_id")


def _validate_binding(value: object, *, label: str) -> None:
    run_id = getattr(value, "run_id", None)
    task_id = getattr(value, "task_id", None)
    attempt = getattr(value, "attempt", None)
    attempt_id = getattr(value, "attempt_id", None)
    role = getattr(value, "role", None)
    state_digest = getattr(value, "state_digest", None)
    proposal_digest = getattr(value, "proposal_digest", None)
    source_commit = getattr(value, "source_commit", None)
    checkpoint_commit = getattr(value, "checkpoint_commit", None)
    candidate_commit = getattr(value, "candidate_commit", None)

    if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
        raise DispatchError(f"{label} has an invalid run_id")
    if not isinstance(task_id, str) or TASK_ID_RE.fullmatch(task_id) is None:
        raise DispatchError(f"{label} has an invalid task_id")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise DispatchError(f"{label} has an invalid attempt")
    expected_attempt_id = f"{run_id}/{task_id}/{attempt}"
    if attempt_id != expected_attempt_id:
        raise DispatchError(
            f"{label} attempt_id does not match the exact run/task/attempt tuple"
        )
    if not isinstance(role, DispatchRole):
        raise DispatchError(f"{label} has an invalid role")
    if not isinstance(state_digest, str) or DIGEST_RE.fullmatch(state_digest) is None:
        raise DispatchError(f"{label} has an invalid state_digest")
    if not isinstance(proposal_digest, str) or DIGEST_RE.fullmatch(proposal_digest) is None:
        raise DispatchError(f"{label} has an invalid proposal_digest")
    if not isinstance(source_commit, str) or COMMIT_RE.fullmatch(source_commit) is None:
        raise DispatchError(f"{label} has an invalid source_commit")
    if (
        not isinstance(checkpoint_commit, str)
        or COMMIT_RE.fullmatch(checkpoint_commit) is None
    ):
        raise DispatchError(f"{label} has an invalid checkpoint_commit")
    if candidate_commit is not None and (
        not isinstance(candidate_commit, str)
        or COMMIT_RE.fullmatch(candidate_commit) is None
    ):
        raise DispatchError(f"{label} has an invalid candidate_commit")


def _require_exact_binding(
    request: DispatchRequest,
    receipt: CheckpointReceipt | InvocationReceipt,
    *,
    label: str,
) -> None:
    fields = (
        "run_id",
        "task_id",
        "attempt",
        "attempt_id",
        "role",
        "state_digest",
        "proposal_digest",
        "source_commit",
        "checkpoint_commit",
        "candidate_commit",
    )
    mismatches = [
        field
        for field in fields
        if getattr(receipt, field) != getattr(request, field)
    ]
    if mismatches:
        raise DispatchError(
            f"{label} does not match request fields: {', '.join(mismatches)}"
        )


def _canonical_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and not any(ord(character) < 32 or ord(character) == 127 for character in value)
    )
