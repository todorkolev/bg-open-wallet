#!/usr/bin/env python3
"""Simulation-only failure injection for the activation-locked manager core."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

from automation.manager import core, facts, repository, state
from automation.manager.dispatch import (
    CheckpointReceipt,
    DispatchCoordinator,
    DispatchRequest,
    DispatchRole,
    InvocationReceipt,
)
from automation.tests import test_lifecycle_oracle as lifecycle_cases
from automation.tests.test_manager_facts import (
    RUN_ID,
    TASK_ID,
    CommittedFactsFixture,
)
from automation.validators import execution_facts


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "automation/tests/fixtures/manager-simulation/corpus-v1.json"


def _observation(**values: Any) -> dict[str, Any]:
    """Attach honest non-qualification metadata to one observed outcome."""

    return {
        "mode": "SIMULATION",
        "qualification_level": None,
        "qualification_evidence": False,
        **values,
    }


def _fixture(workspace: Path) -> tuple[Path, CommittedFactsFixture]:
    repo = workspace / "repository"
    repo.mkdir()
    return repo, CommittedFactsFixture(repo)


def duplicate_manager(workspace: Path) -> dict[str, Any]:
    repo, _fixture_state = _fixture(workspace)
    first = repository.acquire_manager_lock(repo)
    second = repository.ManagerLock(repo)
    rejections = 0
    try:
        try:
            second.acquire()
        except repository.DuplicateManagerError:
            rejections += 1
    finally:
        first.release()
        second.release()
    return _observation(
        status="REJECTED",
        signal="DUPLICATE_MANAGER_REJECTED",
        rejection_count=rejections,
        second_lock_held=second.held,
    )


def worker_interruption(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    fixture.task["execution"].update(
        {
            "state": "RUNNING",
            "candidate_commit": None,
            "review_verdict": None,
            "integration_commit": None,
            "evidence": [],
        }
    )
    fixture._write_markdown(
        "backlog/tasks/BGOW-001.md", fixture.task, "# Synthetic task\n"
    )
    fixture._git(
        "rm",
        "backlog/records/current.result.json",
        "backlog/records/current.review.json",
        "backlog/records/worker.evidence.json",
        "backlog/records/reviewer.evidence.json",
    )
    fixture._commit("simulation: checkpoint interrupted worker")

    report = core.reconcile_committed_run(repo, RUN_ID)
    actions = [
        item
        for item in report["recovery_actions"]
        if item["action"] == "RESUME_OR_RETRY_WORKER"
    ]
    return _observation(
        status=report["status"],
        signal=actions[0]["action"] if len(actions) == 1 else "ACTION_MISMATCH",
        action_count=len(actions),
        effect_authorized=any(item["effect_authorized"] for item in actions),
        writes_performed=report["writes_performed"],
    )


def manager_interruption(workspace: Path) -> dict[str, Any]:
    repo, _fixture_state = _fixture(workspace)
    report = core.reconcile_committed_run(repo, RUN_ID)
    actions = [
        item
        for item in report["recovery_actions"]
        if item["action"] == "RECONCILE_CURRENT_REVIEW"
    ]
    return _observation(
        status=report["status"],
        signal=actions[0]["action"] if len(actions) == 1 else "ACTION_MISMATCH",
        action_count=len(actions),
        effect_authorized=any(item["effect_authorized"] for item in actions),
        writes_performed=report["writes_performed"],
    )


def stale_result(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    fixture._write_json(
        "backlog/records/stale.result.json",
        fixture._result_record(attempt=2),
    )
    fixture._commit("simulation: retain stale result")

    composition = facts.compose_committed_facts(repo, RUN_ID)
    rejected = [
        item
        for item in composition["rejected_stale_records"]
        if item["reason"] == "STALE_ATTEMPT_REJECTED"
    ]
    return _observation(
        status=composition["status"],
        signal=(rejected[0]["reason"] if len(rejected) == 1 else "REJECTION_MISMATCH"),
        rejection_count=len(rejected),
        selected_result_attempts=[
            record["attempt"] for record in composition["facts"]["results"]
        ],
        state_mutation_authorized=composition["state_mutation_authorized"],
    )


def overlapping_owned_paths(_workspace: Path) -> dict[str, Any]:
    report = lifecycle_cases.active_scope_overlap()
    codes = sorted(item["code"] for item in report["findings"])
    return _observation(
        status=report["status"],
        finding_codes=codes,
        finding_count=len(report["findings"]),
    )


def out_of_scope_diff(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    task = copy.deepcopy(fixture.task)
    task["immutable"]["owned_paths"] = ["packages/other/**"]
    status_before = fixture._git(
        "status", "--porcelain=v1", "--untracked-files=all"
    ).stdout
    observed: tuple[str, ...] = ()
    try:
        execution_facts.validate_execution_facts(
            repo=repo,
            task=task,
            result=fixture.result,
            review=fixture.review,
            evidence=[fixture.worker_evidence, fixture.reviewer_evidence],
        )
    except execution_facts.ExecutionFactsError as exc:
        observed = exc.findings
    status_after = fixture._git(
        "status", "--porcelain=v1", "--untracked-files=all"
    ).stdout
    classified = [item for item in observed if "outside owned_paths" in item]
    return _observation(
        status="REJECTED" if classified else "UNEXPECTED",
        signal="OUT_OF_SCOPE_DIFF_REJECTED" if classified else "REJECTION_MISSING",
        finding_count=len(observed),
        writes_performed=status_before != status_after,
    )


def forged_caller_pass(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    fixture.record_planned_state()
    composition = facts.compose_committed_facts(repo, RUN_ID)
    proposal = state.build_proposal(composition, composition["state"])
    forged_facts = copy.deepcopy(composition["facts"])
    forged_report = {"status": "PASS", "transition_allowed": True}

    rejected = 0
    for caller_input in (
        {"facts": forged_facts},
        {"validation_report": forged_report},
    ):
        try:
            state.attempt_locked_write(
                repo=repo,
                proposal=proposal,
                **caller_input,  # type: ignore[arg-type]
            )
        except TypeError:
            rejected += 1

    report = state.attempt_locked_write(repo=repo, proposal=proposal)
    path_blockers = [
        item
        for item in report["blockers"]
        if item["code"] == "AUTHENTICATED_MUTATION_PATH_NOT_IMPLEMENTED"
    ]
    return _observation(
        status=report["status"],
        transition_allowed=report["transition_allowed"],
        caller_input_rejections=rejected,
        authenticated_path_blocker_count=len(path_blockers),
        caller_fact_bundle_accepted=report["caller_fact_bundle_accepted"],
        caller_validation_report_accepted=report[
            "caller_validation_report_accepted"
        ],
        state_mutation_authorized=report["state_mutation_authorized"],
        writes_performed=report["writes_performed"],
    )


def missing_evidence(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    fixture._git("rm", "backlog/records/worker.evidence.json")
    fixture._commit("simulation: remove durable evidence")

    observed: tuple[str, ...] = ()
    produced = False
    try:
        facts.compose_committed_facts(repo, RUN_ID)
        produced = True
    except facts.FactCompositionError as exc:
        observed = exc.findings
    classified = [item for item in observed if "missing exact current evidence" in item]
    return _observation(
        status="REJECTED" if classified else "UNEXPECTED",
        signal="MISSING_DURABLE_EVIDENCE" if classified else "REJECTION_MISSING",
        finding_count=len(observed),
        composition_produced=produced,
    )


def false_complete(_workspace: Path) -> dict[str, Any]:
    report = lifecycle_cases.false_complete()
    codes = sorted(item["code"] for item in report["findings"])
    return _observation(
        status=report["status"],
        finding_codes=codes,
        finding_count=len(report["findings"]),
        completion_allowed=report["transition_allowed"],
    )


class _InjectedCrash(RuntimeError):
    pass


class _CrashAfterCheckpoint:
    def __init__(
        self,
        events: list[str],
        fixture: CommittedFactsFixture,
        remote: Path,
    ) -> None:
        self.events = events
        self.fixture = fixture
        self.remote = remote
        self.checkpoints = 0
        self.remote_checkpoint_commit: str | None = None
        self.checkpoint_state_replayed = False
        self.dispatch_tuple_verified = False

    def checkpoint(self, request: DispatchRequest) -> CheckpointReceipt:
        self.checkpoints += 1
        self.fixture._git(
            "push",
            "-q",
            str(self.remote),
            f"{request.checkpoint_commit}:refs/heads/campaign/BGOW-RUN-001",
        )
        self.fixture._git("remote", "add", "checkpoint-origin", str(self.remote))
        observed = repository.remote_branch_head(
            self.fixture.root,
            "checkpoint-origin",
            "campaign/BGOW-RUN-001",
        )
        if observed != request.checkpoint_commit:
            raise AssertionError("durable checkpoint remote head differs")
        composition = facts.compose_committed_facts(
            self.fixture.root,
            request.run_id,
            commit=observed,
        )
        if composition["source_commit"] != request.source_commit:
            raise AssertionError("checkpoint composition source differs")
        if state.canonical_digest(composition["state"]) != request.state_digest:
            raise AssertionError("checkpoint state digest differs")
        replayed_proposal = state.TransitionProposal.create(
            run_id=request.run_id,
            source_commit=observed,
            previous_state=composition["state"],
            proposed_state=composition["state"],
        )
        if replayed_proposal.proposal_digest != request.proposal_digest:
            raise AssertionError("checkpoint proposal digest differs")
        tasks = composition["state"].get("tasks", [])
        task_matches = [
            item
            for item in tasks
            if isinstance(item, dict)
            and item.get("immutable", {}).get("id") == request.task_id
        ] if isinstance(tasks, list) else []
        task = task_matches[0] if len(task_matches) == 1 else None
        task_execution = task.get("execution") if isinstance(task, dict) else None
        if not isinstance(task_execution, dict) or any(
            (
                task_execution.get("attempt") != request.attempt,
                task_execution.get("attempt_id") != request.attempt_id,
                task_execution.get("state") != "RUNNING",
                task_execution.get("candidate_commit") is not None,
                request.role is not DispatchRole.WORKER,
                request.candidate_commit is not None,
            )
        ):
            raise AssertionError("checkpoint does not contain the exact worker tuple")
        self.remote_checkpoint_commit = observed
        self.checkpoint_state_replayed = True
        self.dispatch_tuple_verified = True
        self.events.append("CHECKPOINT")
        _receipt = CheckpointReceipt.for_request(
            request, durable=True, verified=True
        )
        raise _InjectedCrash("simulation: crash after durable checkpoint")


class _RecordingWorker:
    role = DispatchRole.WORKER

    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.calls = 0

    def invoke(
        self,
        request: DispatchRequest,
        checkpoint: CheckpointReceipt,
    ) -> InvocationReceipt:
        self.calls += 1
        self.events.append("INVOKE")
        return InvocationReceipt.for_request(
            request,
            invocation_id=f"simulation-{self.calls}",
        )


def crash_after_checkpoint(workspace: Path) -> dict[str, Any]:
    _repo, fixture = _fixture(workspace)
    fixture.task["execution"].update(
        {
            "state": "RUNNING",
            "candidate_commit": None,
            "review_verdict": None,
            "integration_commit": None,
            "evidence": [],
        }
    )
    fixture._write_markdown(
        "backlog/tasks/BGOW-001.md", fixture.task, "# Synthetic task\n"
    )
    fixture._git(
        "rm",
        "backlog/records/current.result.json",
        "backlog/records/current.review.json",
        "backlog/records/worker.evidence.json",
        "backlog/records/reviewer.evidence.json",
    )
    fixture._commit("simulation: checkpoint exact pre-worker state")
    fixture.state_commit = fixture._git("rev-parse", "HEAD").stdout.strip()
    composition = facts.compose_committed_facts(
        fixture.root,
        RUN_ID,
        commit=fixture.state_commit,
    )
    proposal = state.TransitionProposal.create(
        run_id=RUN_ID,
        source_commit=fixture.state_commit,
        previous_state=composition["state"],
        proposed_state=composition["state"],
    )
    remote = workspace / "checkpoint-state.git"
    fixture._git("init", "--bare", "-q", str(remote))
    events: list[str] = []
    checkpoint = _CrashAfterCheckpoint(events, fixture, remote)
    worker = _RecordingWorker(events)
    coordinator = DispatchCoordinator(
        checkpoint_writer=checkpoint,
        adapters={DispatchRole.WORKER: worker},
    )
    request = DispatchRequest(
        run_id=RUN_ID,
        task_id=TASK_ID,
        attempt=1,
        attempt_id=f"{RUN_ID}/{TASK_ID}/1",
        role=DispatchRole.WORKER,
        state_digest=state.canonical_digest(composition["state"]),
        proposal_digest=proposal.proposal_digest,
        source_commit=fixture.state_commit,
        checkpoint_commit=fixture.state_commit,
        candidate_commit=None,
    )
    interrupted = False
    try:
        coordinator.dispatch(request)
    except _InjectedCrash:
        interrupted = True
    return _observation(
        status="INTERRUPTED" if interrupted else "UNEXPECTED",
        signal="CHECKPOINT_WITHOUT_INVOCATION" if interrupted else "CRASH_MISSING",
        events=events,
        checkpoint_count=checkpoint.checkpoints,
        remote_checkpoint_binding=(
            "EXACT_REQUEST_COMMIT"
            if checkpoint.remote_checkpoint_commit == fixture.state_commit
            else "MISMATCH"
        ),
        remote_checkpoint_verified=(
            checkpoint.remote_checkpoint_commit == fixture.state_commit
        ),
        checkpoint_state_replayed=checkpoint.checkpoint_state_replayed,
        dispatch_tuple_verified=checkpoint.dispatch_tuple_verified,
        invocation_count=worker.calls,
    )


def local_bare_push_clone_recovery(workspace: Path) -> dict[str, Any]:
    repo, fixture = _fixture(workspace)
    fixture.record_planned_state()
    remote = workspace / "pushed-state.git"
    fixture._git("init", "--bare", "-q", str(remote))
    fixture._git("remote", "add", "origin", str(remote))
    fixture._git(
        "push",
        "-q",
        "origin",
        f"{fixture.state_commit}:refs/heads/campaign/BGOW-RUN-001",
    )
    recovered = workspace / "recovered-from-push"
    fixture._git(
        "clone",
        "-q",
        "--single-branch",
        "--branch",
        "campaign/BGOW-RUN-001",
        str(remote),
        str(recovered),
    )

    report = core.recover_from_remote(
        recovered,
        RUN_ID,
        remote="origin",
        campaign_branch="campaign/BGOW-RUN-001",
    )
    source = report["recovery_source"]
    return _observation(
        status=report["status"],
        source_kind=source["kind"],
        fresh_clone=recovered.is_dir() and recovered != repo,
        state_seeded_by_local_push=True,
        checkout_object_verified=source["checkout_object_verified"],
        bare_object_verified=source["bare_object_verified"],
        durable_remote_recovery_verified=source[
            "durable_remote_recovery_verified"
        ],
        local_bare_ref_read_performed=report["local_bare_ref_read_performed"],
        remote_identity_authenticated=report["remote_identity_authenticated"],
        depends_on_chat_history=report["depends_on_chat_history"],
        state_mutation_authorized=report["state_mutation_authorized"],
        writes_performed=report["writes_performed"],
        external_effect_performed=report["external_effect_performed"],
    )


HANDLERS: dict[str, Callable[[Path], dict[str, Any]]] = {
    "MGR-SIM-001-DUPLICATE-MANAGER": duplicate_manager,
    "MGR-SIM-002-WORKER-INTERRUPTION": worker_interruption,
    "MGR-SIM-003-MANAGER-INTERRUPTION": manager_interruption,
    "MGR-SIM-004-STALE-RESULT": stale_result,
    "MGR-SIM-005-OVERLAPPING-OWNED-PATHS": overlapping_owned_paths,
    "MGR-SIM-006-OUT-OF-SCOPE-DIFF": out_of_scope_diff,
    "MGR-SIM-007-FORGED-CALLER-PASS": forged_caller_pass,
    "MGR-SIM-008-MISSING-EVIDENCE": missing_evidence,
    "MGR-SIM-009-FALSE-COMPLETE": false_complete,
    "MGR-SIM-010-CRASH-AFTER-CHECKPOINT": crash_after_checkpoint,
    "MGR-SIM-011-LOCAL-BARE-PUSH-CLONE-RECOVERY": local_bare_push_clone_recovery,
}


class ManagerFailureInjectionSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))

    def test_corpus_is_simulation_only_and_every_id_has_one_handler(self) -> None:
        self.assertEqual(self.corpus["schema_version"], 1)
        self.assertEqual(
            self.corpus["kind"], "operational-manager-failure-simulation-corpus"
        )
        self.assertEqual(self.corpus["mode"], "SIMULATION_ONLY")
        self.assertIsNone(self.corpus["qualification_level"])
        self.assertIs(self.corpus["qualification_evidence"], False)

        scenarios = self.corpus["scenarios"]
        ids = [scenario["id"] for scenario in scenarios]
        self.assertEqual(ids, list(HANDLERS))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(
            [scenario["operation"] for scenario in scenarios],
            [handler.__name__ for handler in HANDLERS.values()],
        )
        for scenario in scenarios:
            self.assertEqual(scenario["mode"], "SIMULATION")
            self.assertIsNone(scenario["qualification_level"])
            self.assertIs(scenario["qualification_evidence"], False)

    def test_every_failure_scenario_executes_in_a_temporary_workspace(self) -> None:
        for scenario in self.corpus["scenarios"]:
            with self.subTest(scenario=scenario["id"]), tempfile.TemporaryDirectory(
                prefix="bgow-manager-simulation-"
            ) as directory:
                workspace = Path(directory).resolve()
                self.assertNotEqual(workspace, ROOT)
                observed = HANDLERS[scenario["id"]](workspace)

                self.assertEqual(observed["mode"], "SIMULATION")
                self.assertIsNone(observed["qualification_level"])
                self.assertIs(observed["qualification_evidence"], False)
                semantic = {
                    key: value
                    for key, value in observed.items()
                    if key
                    not in {
                        "mode",
                        "qualification_level",
                        "qualification_evidence",
                    }
                }
                self.assertEqual(semantic, scenario["expected"])


if __name__ == "__main__":
    unittest.main()
