#!/usr/bin/env python3
"""Verify an exact implementation candidate against its committed task."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backlog_state import (
    ACTIVE_PATTERNS,
    EVIDENCE_GATE_RE,
    EVIDENCE_PATTERNS,
    _without_checkbox_marks,
    FINAL_REVIEW_ARTIFACT_PATHS,
    IMPLEMENTATION_EVIDENCE_INDEX_PATHS,
    RELEASE_GATE_RE,
    CONTROLLED_CHANGE_ALLOWED_SCOPES,
    STATE_FORBIDDEN_SCOPES,
    WORKER_FORBIDDEN_SCOPES,
    BacklogError,
    SHA_RE,
    TASK_ID_RE,
    Task,
    load_backlog,
    load_task_snapshot,
    validate_task_contract_transition,
)
from decisions import load_decisions, task_blocking_decisions
from backlog_state import at_ref, record_or_raise
from git_safe import GitError, git_bytes, run_git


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


def _checkpoint_changed_paths(repo: Path, checkpoint: str) -> set[str]:
    raw = _git(
        repo,
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--name-only",
        "--no-renames",
        "-r",
        "-z",
        checkpoint,
    )
    try:
        return {item.decode("utf-8") for item in raw.split(b"\0") if item}
    except UnicodeError as exc:
        raise BacklogError("active-task checkpoint contains a non-UTF-8 path") from exc


def validate_task_file_modes(
    repo: Path | str,
    path: str,
    *commits: str,
) -> None:
    """Require state-only task files to remain non-executable regular blobs."""

    root = Path(repo).resolve()
    for commit in commits:
        raw = _git(root, "ls-tree", "-z", commit, "--", f":(top,literal){path}")
        entries = [entry for entry in raw.split(b"\0") if entry]
        if len(entries) != 1:
            raise BacklogError(f"{path}: task file is missing or ambiguous at {commit}")
        try:
            metadata, encoded_path = entries[0].split(b"\t", 1)
            mode, object_type, _object_id = metadata.split(b" ", 2)
            observed_path = encoded_path.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise BacklogError(f"{path}: cannot parse task file mode at {commit}") from exc
        if observed_path != path or mode != b"100644" or object_type != b"blob":
            rendered_mode = mode.decode("ascii", errors="replace")
            raise BacklogError(
                f"{path}: state-only task file must have Git mode 100644; "
                f"found {rendered_mode} at {commit}"
            )


def _previous_attempt(repo: Path, parent: str, task_id: str, task_path: str) -> int | None:
    """Find the most recent durable attempt for this task before a checkpoint."""

    history = _git(
        repo,
        "rev-list",
        # The whole history: a task state hidden on a merged branch is still a
        # state this task was in, and the attempt it declared still counts.
        "--full-history",
        "--topo-order",
        parent,
        "--",
        f":(top,literal){task_path}",
    )
    try:
        commits = history.decode("ascii").split()
    except UnicodeError as exc:
        raise BacklogError("cannot read active-task checkpoint history") from exc
    for commit in commits:
        with at_ref(commit):
            prior = load_task_snapshot(repo, task_path, ref=commit)
        if prior.id != task_id:
            continue
        attempts = {
            int(value)
            for section in (
                prior.section("Implementation Notes"),
                prior.section("Final Summary"),
            )
            for value in ACTIVE_PATTERNS["attempt"].findall(section)
        }
        if len(attempts) > 1:
            raise BacklogError(
                f"{task_path}: previous task state has ambiguous attempt history"
            )
        if attempts:
            return attempts.pop()
    return None



def _revalidation_origin(repo: Path, base: str, task: Task) -> dict[str, str]:
    """Historical acceptance permits rechecking the same ordinary contract only."""

    if task.is_campaign or task.is_controlled_change:
        raise BacklogError("revalidation requires an ordinary task")
    commits = _git(
        repo, "rev-list", "--full-history", "--topo-order", base,
        "--", f":(top,literal){task.path}",
    ).decode("ascii").split()
    for commit in commits:
        with at_ref(commit):
            prior = load_task_snapshot(repo, task.path, ref=commit)
        if prior.id != task.id or prior.status != "Done":
            continue
        if prior.is_campaign or prior.is_controlled_change:
            raise BacklogError("revalidation requires a previously accepted ordinary task")
        for name in ("description", "acceptance criteria", "definition of done"):
            before = prior.sections.get(name, "").strip()
            after = task.sections.get(name, "").strip()
            if name != "description":
                before = _without_checkbox_marks(before)
                after = _without_checkbox_marks(after)
            if before != after:
                raise BacklogError(f"revalidation changes historical {name}")
        if prior.modified_files != task.modified_files:
            raise BacklogError("revalidation changes historical source scope")
        # load_task_snapshot validates the unique, complete Done evidence fields.
        candidate = EVIDENCE_PATTERNS["candidate"].search(
            prior.section("Final Summary")
        ).group(1)
        return {"prior_done_checkpoint": commit, "prior_candidate": candidate}
    raise BacklogError("revalidation requires a prior Done state for the same task")


def validate_active_checkpoint(
    repo: Path | str,
    checkpoint: str,
    task_id: str,
    task_path: str,
    attempt: int,
) -> None:
    """Require checkpoint A to be one task-only commit with the next attempt."""

    root = Path(repo).resolve()
    parent_line = _git(root, "rev-list", "--parents", "-n", "1", checkpoint)
    try:
        history = parent_line.decode("ascii").split()
    except UnicodeError as exc:
        raise BacklogError("cannot read active-task checkpoint ancestry") from exc
    if len(history) != 2 or history[0] != checkpoint:
        raise BacklogError(
            "active-task checkpoint must be one non-merge commit with exactly one parent"
        )
    changed_paths = _checkpoint_changed_paths(root, checkpoint)
    if changed_paths != {task_path}:
        rendered = ", ".join(sorted(changed_paths)) or "none"
        raise BacklogError(
            f"active-task checkpoint must change only {task_path}; changed: {rendered}"
        )
    validate_task_file_modes(root, task_path, history[1], checkpoint)
    previous_task = load_backlog(root, ref=history[1]).tasks.get(task_id)
    checkpoint_task = load_backlog(root, ref=checkpoint).tasks.get(task_id)
    if previous_task is None or checkpoint_task is None:
        raise BacklogError(
            f"{task_path}: active-task checkpoint cannot resolve both task states"
        )
    with at_ref(checkpoint):
        validate_task_contract_transition(
            previous_task,
            checkpoint_task,
            phase="active",
        )
    previous_attempt = _previous_attempt(root, history[1], task_id, task_path)
    expected_attempt = 1 if previous_attempt is None else previous_attempt + 1
    if attempt != expected_attempt:
        record_or_raise(
            BacklogError(
                f"{task_path}: attempt must be exactly {expected_attempt}; found {attempt}",
                code="CHECKPOINT_ATTEMPT_UNDERCOUNT",
                task=task_id,
                commit=checkpoint,
                context={"expected": expected_attempt, "found": attempt},
            )
        )


def _validate_post_rc_candidate_paths(task: Task, paths: list[str]) -> None:
    """Keep every committed post-RC byte outside the source-bound release tree."""

    description = task.section("Description")
    evidence_markers = EVIDENCE_GATE_RE.findall(description)
    release_markers = RELEASE_GATE_RE.findall(description)
    expected: tuple[str, ...] | None = None
    label = ""
    if evidence_markers == ["INDEX"]:
        expected = IMPLEMENTATION_EVIDENCE_INDEX_PATHS
        label = "Evidence gate: INDEX"
    elif release_markers == ["FINAL"]:
        expected = FINAL_REVIEW_ARTIFACT_PATHS
        label = "Release gate: FINAL"
    if expected is None:
        return
    if task.modified_files != expected:
        raise BacklogError(
            f"{label} task modified_files must preserve the exact evidence "
            "artifact order; expected: "
            + ", ".join(expected)
        )
    if sorted(paths) != sorted(expected):
        raise BacklogError(
            f"{label} candidate must change exactly its post-RC evidence artifacts; "
            "expected: "
            + ", ".join(expected)
        )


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
    unresolved_decisions = task_blocking_decisions(task, load_decisions(root, ref=base))
    if unresolved_decisions:
        raise BacklogError(
            f"task {task_id} has unresolved declared decisions at the assigned base: "
            + ", ".join(unresolved_decisions)
        )
    attempts = ACTIVE_PATTERNS["attempt"].findall(task.section("Implementation Notes"))
    if len(attempts) != 1:
        raise BacklogError(f"task {task_id} has no unique active attempt at the assigned base")
    attempt = int(attempts[0])
    validate_active_checkpoint(root, base, task.id, task.path, attempt)
    if not task.modified_files:
        raise BacklogError(f"task {task_id} has no modified_files scope")
    paths = _changed_paths(root, base, candidate)
    revalidation = None
    if "revalidation" in task.labels:
        revalidation = _revalidation_origin(root, base, task)
        if paths:
            raise BacklogError("revalidation candidate must have an empty tracked diff")
    elif not paths:
        raise BacklogError("candidate has no changes")
    _validate_post_rc_candidate_paths(task, paths)
    unsafe_modes = _unsafe_candidate_modes(root, base, candidate, paths) if paths else []
    if unsafe_modes:
        rendered = ", ".join(f"{path} ({mode})" for path, mode in unsafe_modes)
        raise BacklogError(
            "candidate changes unsupported Git object modes; "
            f"symlinks and gitlinks require a separate controlled workflow: {rendered}"
        )
    forbidden = sorted(
        path
        for path in paths
        if any(_contains(scope, path) for scope in STATE_FORBIDDEN_SCOPES)
        or (
            any(_contains(scope, path) for scope in WORKER_FORBIDDEN_SCOPES)
            and (
                not task.is_controlled_change
                or not any(
                    _contains(scope, path)
                    for scope in CONTROLLED_CHANGE_ALLOWED_SCOPES
                )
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
        "execution_mode": (
            "worker-revalidation" if revalidation else
            "manager-controlled" if task.is_controlled_change else "worker"
        ),
        **({"revalidation": revalidation} if revalidation else {}),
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
