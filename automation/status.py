#!/usr/bin/env python3
"""Summarize the committed implementation ledger without changing it."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from backlog_state import BacklogError, load_backlog
from current_spec import coverage
from decisions import load_decisions, runnable_task_ids, task_blocking_decisions, unresolved_p0
from git_safe import git_text


def _git(repo: Path, *args: str) -> str:
    return git_text(repo, *args)


def summarize(repo: Path | str) -> dict[str, object]:
    root = Path(repo).resolve()
    top = Path(_git(root, "rev-parse", "--show-toplevel")).resolve()
    if top != root:
        raise BacklogError(f"{root}: expected the exact Git worktree root")
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
    branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    dirty = bool(_git(root, "status", "--porcelain=v1", "--untracked-files=all"))
    backlog = load_backlog(root, ref=head)
    counts = Counter(task.status for task in backlog.tasks.values())
    campaign = backlog.campaign
    report = coverage(root, backlog) if backlog.tasks else None
    decisions = load_decisions(root)
    global_blockers = unresolved_p0(decisions)
    task_decision_blockers: dict[str, list[str]] = {}
    for task in backlog.tasks.values():
        unresolved = list(task_blocking_decisions(task, decisions))
        if unresolved:
            task_decision_blockers[task.id] = unresolved
    runnable = runnable_task_ids(backlog, decisions)

    if dirty:
        state, next_action = "DIRTY", "Commit or discard repository changes before campaign work."
    elif not backlog.tasks:
        state, next_action = "IDLE", "Wait for an explicit full-implementation request."
    elif report and not report["complete"]:
        state, next_action = "REPLAN_REQUIRED", "Add tasks for every missing current-doc obligation."
    elif campaign and campaign.id in task_decision_blockers:
        state, next_action = "BLOCKED", "Resolve the campaign-scoped governance decisions."
    elif campaign and campaign.status == "Done" and all(
        task.status == "Done" for task in backlog.tasks.values()
    ):
        if task_decision_blockers:
            state, next_action = "BLOCKED", "Resolve the remaining governance decisions."
        else:
            state, next_action = "FINAL_REVIEW", "Run the fail-closed completion check before reporting COMPLETE."
    elif all(task.status == "Done" for task in backlog.tasks.values() if not task.is_campaign):
        if task_decision_blockers:
            state, next_action = "BLOCKED", "Resolve the remaining governance decisions."
        else:
            state, next_action = "FINAL_REVIEW", "Re-read current docs and perform independent completion review."
    elif counts["In Progress"] or counts["Rework"]:
        active_ids = {
            task.id
            for task in backlog.tasks.values()
            if not task.is_campaign and task.status in {"In Progress", "Rework"}
        }
        if active_ids & set(task_decision_blockers):
            state, next_action = "BLOCKED", "The active task has an unresolved governance decision."
        else:
            state, next_action = "RUNNING", "Reconcile the current attempt from Backlog.md and Git."
    elif runnable:
        state, next_action = "READY", "Select one of the repository-runnable tasks."
    elif task_decision_blockers:
        state, next_action = "BLOCKED", "Resolve task-specific governance decisions."
    elif counts["Blocked"] and not counts["To Do"]:
        state, next_action = "BLOCKED", "Record the exact residual blocker; do not claim completion."
    elif counts["Demo Pending"]:
        state, next_action = (
            "DEMO_PENDING",
            "Continue eligible work; close recorded human-demo criteria in the final campaign walkthrough.",
        )
    else:
        state, next_action = "WAITING", "No To Do task currently has all prerequisites closed."

    return {
        "state": state,
        "branch": branch,
        "commit": head,
        "working_tree_dirty": dirty,
        "campaign_task": campaign.id if campaign else None,
        "task_counts": dict(sorted(counts.items())),
        "coverage": report,
        "runnable_task_ids": runnable,
        "unresolved_p0_questions": global_blockers,
        "task_decision_blockers": task_decision_blockers,
        "next_action": next_action,
        "diagnostic_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(summarize(args.repo), ensure_ascii=False, sort_keys=True, indent=2))
    except (BacklogError, OSError, ValueError) as exc:
        print(f"status: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
