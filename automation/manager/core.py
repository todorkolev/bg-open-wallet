"""Read-only reconciliation and Git-only recovery planning.

The operational manager can reconstruct an exact campaign view from one Git
commit without chat history, process identifiers, session handles, branches,
or worktree paths.  This module deliberately stops at a deterministic plan:
it does not mutate Markdown, fetch objects, create commits, dispatch an agent,
or integrate a candidate.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from automation.manager.facts import compose_committed_facts
from automation.manager.repository import (
    RepositoryError,
    remote_branch_head,
    resolve_commit,
)
from automation.validators import lifecycle_oracle


class ReconciliationError(ValueError):
    """Committed state cannot be reconciled without inventing a fact."""


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReconciliationError(f"report is not finite canonical JSON: {exc}") from exc


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def _manifest(composition: Mapping[str, Any]) -> Mapping[str, Any]:
    state = composition.get("state")
    run = state.get("run") if isinstance(state, Mapping) else None
    manifest = run.get("manifest") if isinstance(run, Mapping) else None
    if not isinstance(manifest, Mapping):
        raise ReconciliationError("committed composition has no exact run manifest")
    return manifest


def _reconciliation_report(
    composition: Mapping[str, Any],
    *,
    recovery_source: Mapping[str, Any],
) -> dict[str, Any]:
    state = composition.get("state")
    facts = composition.get("facts")
    if not isinstance(state, Mapping) or not isinstance(facts, Mapping):
        raise ReconciliationError("committed composition has no state/facts objects")

    # A same-state validation is a read-only consistency/recovery replay.  It
    # does not grant permission to write the same bytes or perform an effect.
    oracle = lifecycle_oracle.validate_transition(state, state, facts)
    policy_findings = composition.get("policy_findings")
    if not isinstance(policy_findings, list):
        policy_findings = [
            {
                "code": "COMMITTED_POLICY_REPLAY_MISSING",
                "detail": "composition omitted exact R0 policy replay",
            }
        ]
    operational_findings = composition.get("operational_findings")
    if not isinstance(operational_findings, list):
        operational_findings = [
            {
                "code": "OPERATIONAL_REPLAY_STATUS_MISSING",
                "detail": "composition omitted operational limitation replay",
            }
        ]
    oracle_findings = oracle.get("findings")
    if not isinstance(oracle_findings, list):
        oracle_findings = []
    findings = [
        item
        for item in [*policy_findings, *operational_findings, *oracle_findings]
        if isinstance(item, Mapping)
    ]
    consistent = oracle.get("status") == "PASS" and not findings
    raw_actions = oracle.get("recovery_actions")
    if not isinstance(raw_actions, list):
        raw_actions = []
    actions = [
        {
            "task_id": item.get("task_id"),
            "action": item.get("action"),
            "effect_authorized": False,
        }
        for item in raw_actions
        if isinstance(item, Mapping)
    ]
    actions.sort(key=lambda item: (str(item["task_id"]), str(item["action"])))

    report: dict[str, Any] = {
        "schema_version": 1,
        "kind": "manager-reconciliation-report",
        "status": "RECONCILED" if consistent else "BLOCKED",
        "run_id": composition.get("run_id"),
        "source_commit": composition.get("source_commit"),
        "composition_digest": composition.get("composition_digest"),
        "recovery_source": dict(recovery_source),
        "committed_state_consistent": consistent,
        "findings": findings,
        "recovery_actions": actions,
        "rejected_stale_records": composition.get("rejected_stale_records", []),
        "durable_inputs": [
            {
                "path": item.get("path"),
                "blob_id": item.get("blob_id"),
                "content_digest": item.get("content_digest"),
            }
            for item in composition.get("provenance", [])
            if isinstance(item, Mapping)
        ],
        "depends_on_chat_history": False,
        "depends_on_process_identity": False,
        "depends_on_session_handle": False,
        "depends_on_worktree_path": False,
        "remote_identity_authenticated": False,
        "producer_identity_authenticated": False,
        "command_execution_authenticated": False,
        "state_mutation_authorized": False,
        "dispatch_authorized": False,
        "integration_authorized": False,
        "writes_performed": False,
        "remote_read_performed": False,
        "local_bare_ref_read_performed": recovery_source.get("kind")
        == "LOCAL_BARE_REF_SIMULATION",
        "provider_invocation_performed": False,
        "external_mutating_effect_performed": False,
        "external_effect_performed": recovery_source.get("kind")
        == "LOCAL_BARE_REF_SIMULATION",
    }
    report["reconciliation_digest"] = _digest(report)
    return report


def reconcile_committed_run(
    repo: Path | str,
    run_id: str,
    *,
    commit: str = "HEAD",
) -> dict[str, Any]:
    """Reconstruct and validate one exact local Git commit, read-only."""

    composition = compose_committed_facts(repo, run_id, commit=commit)
    return _reconciliation_report(
        composition,
        recovery_source={
            "kind": "LOCAL_GIT_COMMIT",
            "commit": composition["source_commit"],
        },
    )


def recover_from_remote(
    repo: Path | str,
    run_id: str,
    *,
    remote: str,
    campaign_branch: str,
) -> dict[str, Any]:
    """Reconstruct from one configured canonical local-bare branch ref.

    The ref target must already exist in the checkout object database. This is
    a local simulation/read boundary, not proof that the object exists in
    durable remote storage. Network/helper transports remain unavailable until
    credentials, network and remote-trust policy are selected.
    """

    try:
        local_bare_ref_commit = remote_branch_head(repo, remote, campaign_branch)
        resolve_commit(repo, local_bare_ref_commit)
    except RepositoryError as exc:
        raise ReconciliationError(f"remote recovery source is unavailable: {exc}") from exc
    composition = compose_committed_facts(repo, run_id, commit=local_bare_ref_commit)
    manifest = _manifest(composition)
    if manifest.get("campaign_branch") != campaign_branch:
        raise ReconciliationError(
            "local bare branch does not match the immutable campaign_branch"
        )
    return _reconciliation_report(
        composition,
        recovery_source={
            "kind": "LOCAL_BARE_REF_SIMULATION",
            "remote": remote,
            "campaign_branch": campaign_branch,
            "local_bare_ref_commit": local_bare_ref_commit,
            "checkout_object_verified": True,
            "bare_object_verified": False,
            "durable_remote_recovery_verified": False,
        },
    )


__all__ = [
    "ReconciliationError",
    "reconcile_committed_run",
    "recover_from_remote",
]
