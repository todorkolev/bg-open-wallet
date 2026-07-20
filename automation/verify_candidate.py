#!/usr/bin/env python3
"""Verify an exact implementation candidate against its committed task."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backlog_state import ACTIVE_PATTERNS, BacklogError, SHA_RE, TASK_ID_RE, load_backlog
from git_safe import GitError, git_bytes, run_git


STATE_FORBIDDEN = (
    ".git",
    "backlog/tasks",
    "backlog/milestones",
    "backlog/drafts",
    "backlog/archive",
    "backlog/completed",
)
WORKER_FORBIDDEN = (
    ".agents",
    ".codex",
    ".claude",
    "AGENTS.md",
    "CLAUDE.md",
    "backlog.config.yml",
    "automation",
    "backlog",
    "baseline",
    "docs",
)
CONTROLLED_CHANGE_ALLOWED = (
    ".agents",
    ".codex",
    ".claude",
    "AGENTS.md",
    "CLAUDE.md",
    "automation",
    "backlog.config.yml",
    "backlog/README.md",
    "docs/evidence/artifacts",
    "docs/threat-models",
    "docs/data-inventories",
)


def _git(repo: Path, *args: str) -> bytes:
    try:
        return git_bytes(repo, *args)
    except GitError as exc:
        raise BacklogError(str(exc)) from exc


def _contains(root: str, path: str) -> bool:
    normalized = root.rstrip("/")
    return path == normalized or path.startswith(normalized + "/")


def _changed_paths(repo: Path, base: str, candidate: str) -> list[str]:
    raw = _git(
        repo,
        "diff",
        "--no-ext-diff",
        "--name-status",
        "-z",
        "--find-renames",
        base,
        candidate,
    )
    fields = [item for item in raw.split(b"\0") if item]
    paths: list[str] = []
    index = 0
    try:
        while index < len(fields):
            status = fields[index].decode("ascii")
            index += 1
            if not status or status[0] not in "ACDMRT":
                raise BacklogError(f"candidate has unsupported diff status {status!r}")
            count = 2 if status[0] in "CR" else 1
            if index + count > len(fields):
                raise BacklogError("candidate diff has malformed name-status output")
            paths.extend(fields[index + offset].decode("utf-8") for offset in range(count))
            index += count
    except UnicodeError as exc:
        raise BacklogError("candidate contains a non-UTF-8 path") from exc
    return sorted(set(paths))


def _unsafe_candidate_modes(
    repo: Path, base: str, candidate: str, paths: list[str]
) -> list[tuple[str, str]]:
    """Return changed paths that are or become symlinks, gitlinks, or special entries."""

    literal_paths = [f":(top,literal){path}" for path in paths]
    unsafe: set[tuple[str, str]] = set()
    for tree in (base, candidate):
        raw = _git(repo, "ls-tree", "-z", tree, "--", *literal_paths)
        for entry in (item for item in raw.split(b"\0") if item):
            try:
                metadata, encoded_path = entry.split(b"\t", 1)
                mode = metadata.split(b" ", 1)[0].decode("ascii")
                path = encoded_path.decode("utf-8")
            except (ValueError, UnicodeError) as exc:
                raise BacklogError("candidate tree has malformed or non-UTF-8 entries") from exc
            if mode not in {"100644", "100755"}:
                unsafe.add((path, mode))
    return sorted(unsafe)


def verify(
    repo: Path | str,
    task_id: str,
    base: str,
    candidate: str,
    *,
    require_current_head: bool = True,
) -> dict[str, object]:
    root = Path(repo).resolve()
    if SHA_RE.fullmatch(base) is None or SHA_RE.fullmatch(candidate) is None:
        raise BacklogError("base and candidate must be full lowercase commit SHAs")
    if TASK_ID_RE.fullmatch(task_id) is None:
        raise BacklogError("task id must match BGOW-NNN[.NN...]")
    for commit, label in ((base, "base"), (candidate, "candidate")):
        resolved = _git(root, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
        if resolved != commit:
            raise BacklogError(f"{label} did not resolve to the exact supplied commit")
    current_head = _git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    if require_current_head and current_head != base:
        raise BacklogError("campaign HEAD changed after the task checkpoint; candidate is stale")
    if _git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise BacklogError("candidate verification requires a clean campaign worktree")
    if candidate == base:
        raise BacklogError("candidate has no changes")
    ancestor = run_git(root, "merge-base", "--is-ancestor", base, candidate, check=False)
    if ancestor.returncode != 0:
        raise BacklogError("candidate is not a descendant of the assigned base")
    parents = _git(root, "rev-list", "--parents", "-n", "1", candidate).decode().split()
    if len(parents) != 2:
        raise BacklogError(
            "candidate must contain exactly one non-merge commit after the assigned base"
        )
    if parents != [candidate, base]:
        raise BacklogError(
            "candidate must contain exactly one non-merge commit directly after the assigned base"
        )
    backlog = load_backlog(root, ref=base)
    task = backlog.tasks.get(task_id)
    if task is None:
        raise BacklogError(f"task {task_id} does not exist at the assigned base")
    if task.status not in {"In Progress", "Rework"}:
        raise BacklogError(f"task {task_id} is not active at the assigned base")
    attempts = ACTIVE_PATTERNS["attempt"].findall(task.section("Implementation Notes"))
    if len(attempts) != 1:
        raise BacklogError(f"task {task_id} has no unique active attempt at the assigned base")
    attempt = int(attempts[0])
    if not task.modified_files:
        raise BacklogError(f"task {task_id} has no modified_files scope")
    paths = _changed_paths(root, base, candidate)
    if not paths:
        raise BacklogError("candidate has no changes")
    unsafe_modes = _unsafe_candidate_modes(root, base, candidate, paths)
    if unsafe_modes:
        rendered = ", ".join(f"{path} ({mode})" for path, mode in unsafe_modes)
        raise BacklogError(
            "candidate changes unsupported Git object modes; "
            f"symlinks and gitlinks require a separate controlled workflow: {rendered}"
        )
    forbidden = sorted(
        path
        for path in paths
        if any(_contains(scope, path) for scope in STATE_FORBIDDEN)
        or (
            any(_contains(scope, path) for scope in WORKER_FORBIDDEN)
            and (
                not task.is_controlled_change
                or not any(_contains(scope, path) for scope in CONTROLLED_CHANGE_ALLOWED)
            )
        )
    )
    outside = sorted(
        path for path in paths if not any(_contains(scope, path) for scope in task.modified_files)
    )
    if forbidden:
        raise BacklogError(f"candidate changes protected paths: {', '.join(forbidden)}")
    if outside:
        raise BacklogError(f"candidate changes paths outside task scope: {', '.join(outside)}")
    return {
        "valid": True,
        "task_id": task_id,
        "task_file": task.path,
        "base": base,
        "candidate": candidate,
        "candidate_commit_count": 1,
        "attempt": attempt,
        "changed_paths": paths,
        "allowed_paths": list(task.modified_files),
        "execution_mode": "manager-controlled" if task.is_controlled_change else "worker",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task_id")
    parser.add_argument("--base", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(verify(args.repo, args.task_id, args.base, args.candidate), sort_keys=True, indent=2))
    except (BacklogError, OSError, ValueError) as exc:
        print(f"verify-candidate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
