#!/usr/bin/env python3
"""Simulation-only tests for provider-neutral checkpointed dispatch."""

from __future__ import annotations

import dataclasses
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from automation.manager.dispatch import (  # noqa: E402
    CheckpointReceipt,
    DispatchCoordinator,
    DispatchError,
    DispatchRequest,
    DispatchRole,
    InvocationReceipt,
)


RUN_ID = "BGOW-RUN-001"
TASK_ID = "BGOW-001"
ATTEMPT_ID = f"{RUN_ID}/{TASK_ID}/1"
STATE_DIGEST = "sha256:" + "1" * 64
PROPOSAL_DIGEST = "sha256:" + "2" * 64
SOURCE_COMMIT = "3" * 40
CHECKPOINT_COMMIT = "4" * 40
CANDIDATE_COMMIT = "5" * 40


class InjectedCrash(RuntimeError):
    """Simulation-only failure injected after a durable checkpoint."""


class SimulationCheckpointWriter:
    """Deterministic simulation; this is not environment qualification."""

    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.receipt_transform = lambda receipt: receipt
        self.crash_after_checkpoint = False

    def checkpoint(self, request: DispatchRequest) -> CheckpointReceipt:
        self.events.append("CHECKPOINT")
        receipt = self.receipt_transform(
            CheckpointReceipt.for_request(
                request,
                durable=True,
                verified=True,
            )
        )
        if self.crash_after_checkpoint:
            raise InjectedCrash("simulated crash after durable checkpoint")
        return receipt


class SimulationInvocationAdapter:
    """Deterministic simulation; no Codex or Claude process is invoked."""

    def __init__(self, role: DispatchRole, events: list[str]) -> None:
        self.role = role
        self.events = events
        self.calls = 0
        self.receipt_transform = lambda receipt: receipt

    def invoke(
        self,
        request: DispatchRequest,
        checkpoint: CheckpointReceipt,
    ) -> InvocationReceipt:
        self.calls += 1
        self.events.append("INVOKE")
        self.last_checkpoint = checkpoint
        return self.receipt_transform(
            InvocationReceipt.for_request(
                request,
                invocation_id=f"simulation-{self.calls}",
            )
        )


class DispatchCoordinatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.events: list[str] = []
        self.checkpoints = SimulationCheckpointWriter(self.events)
        self.worker = SimulationInvocationAdapter(DispatchRole.WORKER, self.events)
        self.reviewer = SimulationInvocationAdapter(DispatchRole.REVIEWER, self.events)
        self.coordinator = DispatchCoordinator(
            checkpoint_writer=self.checkpoints,
            adapters={
                DispatchRole.WORKER: self.worker,
                DispatchRole.REVIEWER: self.reviewer,
            },
        )

    def request(
        self,
        *,
        role: DispatchRole = DispatchRole.WORKER,
    ) -> DispatchRequest:
        return DispatchRequest(
            run_id=RUN_ID,
            task_id=TASK_ID,
            attempt=1,
            attempt_id=ATTEMPT_ID,
            role=role,
            state_digest=STATE_DIGEST,
            proposal_digest=PROPOSAL_DIGEST,
            source_commit=SOURCE_COMMIT,
            checkpoint_commit=CHECKPOINT_COMMIT,
            candidate_commit=(
                CANDIDATE_COMMIT if role is DispatchRole.REVIEWER else None
            ),
        )

    def test_worker_checkpoint_precedes_invocation(self) -> None:
        receipt = self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT", "INVOKE"])
        self.assertEqual(receipt.role, DispatchRole.WORKER)
        self.assertEqual(receipt.attempt_id, ATTEMPT_ID)
        self.assertEqual(self.worker.calls, 1)
        self.assertEqual(self.reviewer.calls, 0)
        self.assertTrue(self.worker.last_checkpoint.durable)
        self.assertTrue(self.worker.last_checkpoint.verified)

    def test_reviewer_dispatch_binds_exact_candidate(self) -> None:
        receipt = self.coordinator.dispatch(self.request(role=DispatchRole.REVIEWER))

        self.assertEqual(self.events, ["CHECKPOINT", "INVOKE"])
        self.assertEqual(receipt.role, DispatchRole.REVIEWER)
        self.assertEqual(receipt.candidate_commit, CANDIDATE_COMMIT)
        self.assertEqual(self.worker.calls, 0)
        self.assertEqual(self.reviewer.calls, 1)

    def test_reviewer_without_candidate_fails_before_checkpoint(self) -> None:
        request = dataclasses.replace(
            self.request(role=DispatchRole.REVIEWER),
            candidate_commit=None,
        )

        with self.assertRaisesRegex(DispatchError, "requires an exact candidate"):
            self.coordinator.dispatch(request)

        self.assertEqual(self.events, [])
        self.assertEqual(self.reviewer.calls, 0)

    def test_worker_with_candidate_fails_before_checkpoint(self) -> None:
        request = dataclasses.replace(
            self.request(),
            candidate_commit=CANDIDATE_COMMIT,
        )

        with self.assertRaisesRegex(DispatchError, "must not bind a candidate"):
            self.coordinator.dispatch(request)

        self.assertEqual(self.events, [])
        self.assertEqual(self.worker.calls, 0)

    def test_attempt_id_must_bind_exact_tuple(self) -> None:
        request = dataclasses.replace(self.request(), attempt_id=f"{RUN_ID}/{TASK_ID}/2")

        with self.assertRaisesRegex(DispatchError, "exact run/task/attempt tuple"):
            self.coordinator.dispatch(request)

        self.assertEqual(self.events, [])
        self.assertEqual(self.worker.calls, 0)

    def test_role_mismatch_fails_before_checkpoint_or_invocation(self) -> None:
        mismatched = DispatchCoordinator(
            checkpoint_writer=self.checkpoints,
            adapters={DispatchRole.WORKER: self.reviewer},
        )

        with self.assertRaisesRegex(DispatchError, "adapter role mismatch"):
            mismatched.dispatch(self.request())

        self.assertEqual(self.events, [])
        self.assertEqual(self.worker.calls, 0)
        self.assertEqual(self.reviewer.calls, 0)

    def test_missing_role_adapter_fails_before_checkpoint(self) -> None:
        coordinator = DispatchCoordinator(
            checkpoint_writer=self.checkpoints,
            adapters={DispatchRole.WORKER: self.worker},
        )

        with self.assertRaisesRegex(DispatchError, "no invocation adapter"):
            coordinator.dispatch(self.request(role=DispatchRole.REVIEWER))

        self.assertEqual(self.events, [])
        self.assertEqual(self.reviewer.calls, 0)

    def test_unverified_checkpoint_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            verified=False,
        )

        with self.assertRaisesRegex(DispatchError, "not verified"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_non_durable_checkpoint_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            durable=False,
        )

        with self.assertRaisesRegex(DispatchError, "not durable"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_checkpoint_tuple_mismatch_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            task_id="BGOW-999",
            attempt_id=f"{RUN_ID}/BGOW-999/1",
        )

        with self.assertRaisesRegex(DispatchError, "does not match request fields"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_checkpoint_digest_mismatch_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            proposal_digest="sha256:" + "9" * 64,
        )

        with self.assertRaisesRegex(DispatchError, "proposal_digest"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_checkpoint_commit_mismatch_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            checkpoint_commit="9" * 40,
        )

        with self.assertRaisesRegex(DispatchError, "checkpoint_commit"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_source_commit_mismatch_fails_without_invocation(self) -> None:
        self.checkpoints.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            source_commit="8" * 40,
        )

        with self.assertRaisesRegex(DispatchError, "source_commit"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)

    def test_injected_crash_after_checkpoint_makes_zero_adapter_calls(self) -> None:
        self.checkpoints.crash_after_checkpoint = True

        with self.assertRaisesRegex(InjectedCrash, "after durable checkpoint"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT"])
        self.assertEqual(self.worker.calls, 0)
        self.assertEqual(self.reviewer.calls, 0)

    def test_invocation_receipt_mismatch_is_rejected(self) -> None:
        self.worker.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            state_digest="sha256:" + "7" * 64,
        )

        with self.assertRaisesRegex(DispatchError, "state_digest"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT", "INVOKE"])
        self.assertEqual(self.worker.calls, 1)

    def test_empty_invocation_id_is_rejected(self) -> None:
        self.worker.receipt_transform = lambda receipt: dataclasses.replace(
            receipt,
            invocation_id="",
        )

        with self.assertRaisesRegex(DispatchError, "invalid invocation_id"):
            self.coordinator.dispatch(self.request())

        self.assertEqual(self.events, ["CHECKPOINT", "INVOKE"])

    def test_records_are_frozen(self) -> None:
        with self.assertRaises(dataclasses.FrozenInstanceError):
            self.request().attempt = 2  # type: ignore[misc]

    def test_coordinator_does_not_claim_selection_qualification_or_authority(self) -> None:
        self.assertFalse(self.coordinator.performs_runtime_selection)
        self.assertFalse(self.coordinator.performs_environment_qualification)
        self.assertFalse(self.coordinator.authenticates_identity)
        self.assertFalse(self.coordinator.grants_state_mutation_authority)
        self.assertFalse(self.coordinator.grants_activation_authority)


if __name__ == "__main__":
    unittest.main()
