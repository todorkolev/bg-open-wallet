#!/usr/bin/env python3
"""Check repository-only prerequisites for planning or dispatching work.

This command deliberately does not assess provider access, credentials, product
toolchains, resource limits, network policy, or execution-environment fitness.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from backlog_state import BacklogError, load_backlog
from current_spec import coverage
from decisions import (
    DecisionError,
    load_decisions,
    runnable_task_ids,
    task_blocking_decisions,
    unresolved_p0,
)
from git_safe import git_env, run_git


EXPECTED_BACKLOG_VERSION = "1.48.0"


def _run(repo: Path, command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=git_env(),
    )


def _open_p0_questions(repo: Path) -> list[str]:
    """Compatibility helper retained for focused tests and callers."""

    return unresolved_p0(load_decisions(repo))


def check(repo: Path | str, phase: str) -> dict[str, object]:
    root = Path(repo).resolve()
    blockers: list[str] = []
    git_top = run_git(root, "rev-parse", "--show-toplevel", check=False)
    try:
        observed_top = Path(git_top.stdout.decode("utf-8").strip()).resolve()
    except UnicodeError:
        observed_top = Path()
    if git_top.returncode or observed_top != root:
        blockers.append("NOT_GIT_ROOT")
        branch = None
        head = None
        dirty = None
    else:
        branch_result = run_git(root, "symbolic-ref", "--quiet", "--short", "HEAD", check=False)
        branch = branch_result.stdout.decode("utf-8").strip() if branch_result.returncode == 0 else None
        head_result = run_git(root, "rev-parse", "--verify", "HEAD^{commit}", check=False)
        head = head_result.stdout.decode("ascii").strip() if head_result.returncode == 0 else None
        dirty_result = run_git(
            root, "status", "--porcelain=v1", "--untracked-files=all", check=False
        )
        dirty = bool(dirty_result.stdout) if dirty_result.returncode == 0 else None
        if branch is None:
            blockers.append("DETACHED_HEAD")
        if head is None:
            blockers.append("HEAD_NOT_COMMITTED")
        if dirty is None:
            blockers.append("WORKTREE_STATUS_UNAVAILABLE")
        if dirty:
            blockers.append("DIRTY_WORKTREE")

    docs = _run(root, [str(root / "scripts/check-docs")])
    if docs.returncode:
        blockers.append("DOCUMENTATION_INVALID")
    backlog_cli = _run(root, [str(root / "automation/bin/backlog"), "--version"])
    observed_version = backlog_cli.stdout.strip() if backlog_cli.returncode == 0 else None
    if observed_version != EXPECTED_BACKLOG_VERSION:
        blockers.append("BACKLOG_CLI_MISSING_OR_WRONG_VERSION")

    decisions = load_decisions(root)
    unresolved = unresolved_p0(decisions)
    if unresolved:
        blockers.append("UNRESOLVED_P0_DECISIONS")
    backlog = load_backlog(root, ref=head) if head else load_backlog(root)
    coverage_report = coverage(root, backlog) if backlog.tasks else None
    task_decision_blockers: dict[str, list[str]] = {}
    for task in backlog.tasks.values():
        if task.is_campaign:
            continue
        blocked = list(task_blocking_decisions(task, decisions))
        if blocked:
            task_decision_blockers[task.id] = blocked
    runnable = (
        runnable_task_ids(backlog, decisions)
        if backlog.tasks and not unresolved
        else []
    )
    if phase == "dispatch":
        if branch in {"main", "master"}:
            blockers.append("CAMPAIGN_BRANCH_REQUIRED")
        if not backlog.tasks:
            blockers.append("IMPLEMENTATION_PLAN_MISSING")
        elif coverage_report and not coverage_report["complete"]:
            blockers.append("IMPLEMENTATION_PLAN_INCOMPLETE")
        pending = [
            task
            for task in backlog.tasks.values()
            if not task.is_campaign and task.status == "To Do"
        ]
        if pending and not runnable:
            blockers.append("NO_REPOSITORY_RUNNABLE_TASKS")

    return {
        "phase": phase,
        "ready": not blockers,
        "branch": branch,
        "commit": head,
        "working_tree_dirty": dirty,
        "backlog_version": observed_version,
        "unresolved_p0_questions": unresolved,
        "coverage": coverage_report,
        "runnable_task_ids": runnable,
        "task_decision_blockers": task_decision_blockers,
        "blockers": sorted(set(blockers)),
        "repository_checks_only": True,
        "provider_toolchain_credentials_environment_checked": False,
        "does_not_start_or_dispatch": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("plan", "dispatch"), default="plan")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        report = check(args.repo, args.phase)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return 0 if report["ready"] else 1
    except (BacklogError, DecisionError, OSError, UnicodeError, ValueError) as exc:
        print(f"preflight: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
