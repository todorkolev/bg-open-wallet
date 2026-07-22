#!/usr/bin/env python3
"""Check mechanical closure after an independent current-document review."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from backlog_state import (
    EVIDENCE_PATTERNS,
    FINAL_PATTERNS,
    BacklogError,
    load_backlog,
    validate_task_contract_transition,
)
from current_spec import coverage
from decisions import load_decisions, task_blocking_decisions, unresolved_p0
from git_safe import git_env, git_text, run_git
from verify_candidate import validate_task_file_modes, verify as verify_candidate


def _repository_gate(root: Path) -> dict[str, object]:
    """Run the repository's real verification entry point once."""

    env = git_env()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        ["make", "verify"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )
    return {
        "command": ["make", "verify"],
        "exit_code": result.returncode,
        "passed": result.returncode == 0,
        "stdout_tail": result.stdout[-4000:],
        "stderr_tail": result.stderr[-4000:],
    }


def check(repo: Path | str) -> dict[str, object]:
    root = Path(repo).resolve()
    top = Path(git_text(root, "rev-parse", "--show-toplevel")).resolve()
    if top != root:
        raise BacklogError("completion requires the exact Git worktree root")
    head = git_text(root, "rev-parse", "--verify", "HEAD^{commit}")
    if git_text(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise BacklogError("completion requires a clean worktree")
    backlog = load_backlog(root, ref=head)
    campaign = backlog.campaign
    if campaign is None:
        raise BacklogError("completion requires exactly one campaign task")
    unfinished = sorted(task.id for task in backlog.tasks.values() if task.status != "Done")
    report = coverage(root, backlog)
    decisions = load_decisions(root)
    open_p0 = unresolved_p0(decisions)
    task_decision_blockers: dict[str, list[str]] = {}
    for task in backlog.tasks.values():
        unresolved = list(task_blocking_decisions(task, decisions))
        if unresolved:
            task_decision_blockers[task.id] = unresolved
    summary = campaign.section("Final Summary")
    reviewed = FINAL_PATTERNS["reviewed_commit"].search(summary)
    blockers: list[str] = []
    repository_gate = _repository_gate(root)
    if not repository_gate["passed"]:
        blockers.append("REPOSITORY_VERIFICATION_FAILED")
    head_after_gate = git_text(root, "rev-parse", "--verify", "HEAD^{commit}")
    dirty_after_gate = bool(
        git_text(root, "status", "--porcelain=v1", "--untracked-files=all")
    )
    if head_after_gate != head or dirty_after_gate:
        blockers.append("REPOSITORY_CHANGED_DURING_VERIFICATION")
    if unfinished:
        blockers.append("UNFINISHED_TASKS")
    if task_decision_blockers:
        blockers.append("UNRESOLVED_TASK_DECISIONS")
    if not report["complete"]:
        blockers.append("CURRENT_DOC_COVERAGE_INCOMPLETE")
    reviewed_commit = reviewed.group(1) if reviewed else None
    if reviewed_commit:
        resolved = run_git(
            root, "rev-parse", "--verify", f"{reviewed_commit}^{{commit}}", check=False
        )
        ancestor = run_git(
            root, "merge-base", "--is-ancestor", reviewed_commit, head, check=False
        )
        state_diff = run_git(
            root,
            "diff",
            "--no-ext-diff",
            "--name-only",
            "-z",
            reviewed_commit,
            head,
            check=False,
        )
        state_commit = run_git(
            root,
            "rev-list",
            "--parents",
            "-n",
            "1",
            head,
            check=False,
        )
        changed_after_review: set[str] = set()
        state_commit_is_direct_child = False
        if state_commit.returncode == 0:
            try:
                state_commit_is_direct_child = state_commit.stdout.decode("ascii").split() == [
                    head,
                    reviewed_commit,
                ]
            except UnicodeError:
                pass
        if state_diff.returncode == 0:
            try:
                changed_after_review = {
                    item.decode("utf-8")
                    for item in state_diff.stdout.split(b"\0")
                    if item
                }
            except UnicodeError:
                blockers.append("FINAL_REVIEW_NOT_BOUND_TO_IMPLEMENTATION_COMMIT")
        if (
            resolved.returncode
            or resolved.stdout.decode("ascii", errors="replace").strip() != reviewed_commit
            or ancestor.returncode
            or state_diff.returncode
            or not state_commit_is_direct_child
            or not changed_after_review
            or changed_after_review - {campaign.path}
        ):
            blockers.append("FINAL_REVIEW_NOT_BOUND_TO_IMPLEMENTATION_COMMIT")
        elif changed_after_review == {campaign.path}:
            try:
                validate_task_file_modes(
                    root,
                    campaign.path,
                    reviewed_commit,
                    head,
                )
                reviewed_campaign = load_backlog(root, ref=reviewed_commit).campaign
                if reviewed_campaign is None:
                    raise BacklogError(
                        "reviewed commit does not contain the campaign task"
                    )
                validate_task_contract_transition(
                    reviewed_campaign,
                    campaign,
                    phase="campaign_done",
                )
            except (BacklogError, OSError, ValueError):
                blockers.append("FINAL_STATE_REWRITES_PLANNING_CONTRACT")
    else:
        blockers.append("FINAL_REVIEW_NOT_BOUND_TO_IMPLEMENTATION_COMMIT")
    for name, pattern in FINAL_PATTERNS.items():
        if pattern.search(summary) is None:
            blockers.append(f"FINAL_{name.upper()}_MISSING")
    if reviewed_commit:
        for task in backlog.tasks.values():
            if task.is_campaign or task.status != "Done":
                continue
            task_summary = task.section("Final Summary")
            base_match = EVIDENCE_PATTERNS["assigned_base"].search(task_summary)
            candidate_match = EVIDENCE_PATTERNS["candidate"].search(task_summary)
            attempt_match = EVIDENCE_PATTERNS["attempt"].search(task_summary)
            base = base_match.group(1) if base_match else None
            candidate = candidate_match.group(1) if candidate_match else None
            final_attempt = int(attempt_match.group(1)) if attempt_match else None
            if base is None or candidate is None or final_attempt is None:
                blockers.append(f"{task.id}_CANDIDATE_REPLAY_EVIDENCE_MISSING")
                continue
            try:
                replay = verify_candidate(
                    root,
                    task.id,
                    base,
                    candidate,
                    require_current_head=False,
                )
            except (BacklogError, OSError, ValueError):
                blockers.append(f"{task.id}_CANDIDATE_REPLAY_FAILED")
                continue
            if replay["attempt"] != final_attempt:
                blockers.append(f"{task.id}_ATTEMPT_BINDING_MISMATCH")
            integrated = run_git(
                root,
                "merge-base",
                "--is-ancestor",
                candidate,
                reviewed_commit,
                check=False,
            )
            if integrated.returncode:
                blockers.append(f"{task.id}_CANDIDATE_NOT_IN_FINAL_HISTORY")
    return {
        "complete": not blockers,
        "commit": head,
        "campaign_task": campaign.id,
        "unfinished_tasks": unfinished,
        "unresolved_p0_questions": open_p0,
        "task_decision_blockers": task_decision_blockers,
        "coverage": report,
        "repository_verification": repository_gate,
        "repository_unchanged_during_verification": (
            head_after_gate == head and not dirty_after_gate
        ),
        "blockers": sorted(set(blockers)),
        "semantic_review_required": True,
        "review_evidence_procedural_only": True,
        "reviewer_identity_authenticated": False,
        "certification_or_production_approval": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        report = check(args.repo)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return 0 if report["complete"] else 1
    except (BacklogError, OSError, ValueError) as exc:
        print(f"check-completion: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
