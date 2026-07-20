#!/usr/bin/env python3
"""Summarize one committed campaign without granting execution authority."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


RUN_ID = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
TASK_ID = re.compile(r"^BGOW-[0-9]{3,}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
RUN_STATES = {
    "PLANNED", "VALIDATED", "ACTIVATED", "RUNNING", "FINAL_VERIFYING",
    "COMPLETE", "BLOCKED", "ABORTED",
}
TASK_STATES = {"PLANNED", "READY", "RUNNING", "VERIFYING", "REWORK", "BLOCKED", "DONE"}
R0_RUN_STATES = {"PLANNED"}
R0_TASK_STATES = {"PLANNED", "BLOCKED"}


class StatusError(ValueError):
    """Committed state cannot be interpreted safely."""


def _strict_json(text: str, label: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise StatusError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def no_nonfinite(token: str) -> object:
        raise StatusError(f"{label}: non-finite JSON number {token!r}")

    try:
        value = json.loads(text, object_pairs_hook=no_duplicates, parse_constant=no_nonfinite)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise StatusError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise StatusError(f"{label}: top-level value must be an object")
    return value


@dataclass(frozen=True)
class CommitView:
    root: Path
    commit: str
    dirty: bool

    @classmethod
    def open(cls, repo: Path | str) -> "CommitView":
        candidate = Path(repo).resolve()
        top = _git(candidate, "rev-parse", "--show-toplevel").strip()
        if not top or Path(top).resolve() != candidate:
            raise StatusError(f"{candidate}: expected exact Git worktree root")
        commit = _git(candidate, "rev-parse", "--verify", "HEAD^{commit}").strip()
        if not SHA.fullmatch(commit):
            raise StatusError("Git HEAD did not resolve to one full commit SHA")
        dirty = bool(_git(candidate, "status", "--porcelain=v1", "--untracked-files=all"))
        return cls(root=candidate, commit=commit, dirty=dirty)

    def paths(self, prefix: str) -> list[str]:
        output = _git(self.root, "ls-tree", "-r", "--name-only", self.commit, "--", prefix)
        paths = output.splitlines()
        if any(not path.startswith(prefix + "/") for path in paths):
            raise StatusError(f"Git returned a path outside {prefix}")
        return sorted(path for path in paths if path.endswith(".md"))

    def text(self, path: str) -> str:
        if (
            not path
            or path.startswith(("/", "~"))
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise StatusError(f"invalid repository path {path!r}")
        return _git(self.root, "show", f"{self.commit}:{path}")


def _git(root: Path, *arguments: str) -> str:
    blocked_environment = {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_DIR",
        "GIT_EXEC_PATH",
        "GIT_GRAFT_FILE",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_CONFIG_") and key not in blocked_environment
    }
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *arguments],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=environment,
        )
    except OSError as exc:
        raise StatusError(f"Git is unavailable: {exc}") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise StatusError(f"git {' '.join(arguments)} failed: {detail}")
    return result.stdout


def _frontmatter(view: CommitView, path: str) -> dict[str, Any]:
    text = view.text(path)
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise StatusError(f"{path}: missing JSON front matter")
    raw, _body = text[4:].split("\n---\n", 1)
    return _strict_json(raw, path)


def _result(
    status: str,
    *,
    view: CommitView | None = None,
    run_id: str | None = None,
    run_state: str | None = None,
    task_id: str | None = None,
    task_state: str | None = None,
    next_action: str | None = None,
    blockers: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "status": status,
        "commit": view.commit if view else None,
        "working_tree_dirty": view.dirty if view else None,
        "run_id": run_id,
        "run_state": run_state,
        "task_id": task_id,
        "task_state": task_state,
        "next_action": next_action,
        "blockers": sorted(set(blockers)),
        "diagnostic_only": True,
        "activation_authorized": False,
        "state_mutation_authorized": False,
    }


def _load_runs(view: CommitView) -> dict[str, dict[str, Any]]:
    runs: dict[str, dict[str, Any]] = {}
    for path in view.paths("backlog/runs"):
        value = _frontmatter(view, path)
        manifest, execution = value.get("manifest"), value.get("execution")
        if value.get("kind") != "run" or not isinstance(manifest, dict) or not isinstance(execution, dict):
            raise StatusError(f"{path}: invalid run record structure")
        run_id, state, task_ids = manifest.get("run_id"), execution.get("state"), manifest.get("task_ids")
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id) or path != f"backlog/runs/{run_id}.md":
            raise StatusError(f"{path}: invalid or mismatched run_id")
        if state not in RUN_STATES:
            raise StatusError(f"{path}: invalid run state {state!r}")
        if (
            not isinstance(task_ids, list) or not task_ids
            or any(not isinstance(item, str) or not TASK_ID.fullmatch(item) for item in task_ids)
            or len(task_ids) != len(set(task_ids))
        ):
            raise StatusError(f"{path}: manifest.task_ids must contain unique task IDs")
        if run_id in runs:
            raise StatusError(f"{path}: duplicate run_id {run_id}")
        runs[run_id] = value
    return runs


def _load_tasks(view: CommitView, run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    run_id, task_ids = run["manifest"]["run_id"], run["manifest"]["task_ids"]
    tasks: dict[str, dict[str, Any]] = {}
    for task_id in sorted(task_ids):
        path = f"backlog/tasks/{task_id}.md"
        value = _frontmatter(view, path)
        immutable, execution = value.get("immutable"), value.get("execution")
        if value.get("kind") != "task" or not isinstance(immutable, dict) or not isinstance(execution, dict):
            raise StatusError(f"{path}: invalid task record structure")
        dependencies = immutable.get("depends_on")
        if immutable.get("id") != task_id or immutable.get("run_id") != run_id:
            raise StatusError(f"{path}: task identity does not match manifest")
        if execution.get("state") not in TASK_STATES:
            raise StatusError(f"{path}: invalid task state {execution.get('state')!r}")
        if (
            not isinstance(dependencies, list)
            or any(not isinstance(item, str) or not TASK_ID.fullmatch(item) for item in dependencies)
            or len(dependencies) != len(set(dependencies))
        ):
            raise StatusError(f"{path}: immutable.depends_on must contain unique task IDs")
        tasks[task_id] = value
    known = set(tasks)
    for task_id, task in tasks.items():
        unknown = sorted(set(task["immutable"]["depends_on"]) - known)
        if unknown:
            raise StatusError(f"task {task_id}: dependencies outside manifest: {', '.join(unknown)}")
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise StatusError(f"task dependency cycle includes {task_id}")
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in sorted(tasks[task_id]["immutable"]["depends_on"]):
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(tasks):
        visit(task_id)
    return tasks


def _r0_environment(view: CommitView) -> tuple[list[str], list[str]]:
    """Validate the only environment labels supported by the current R0 code.

    This deliberately does not recognize proposed future labels.  A selected
    runtime, measured qualification or activation must first be implemented in
    and accepted by the canonical validator; changing a JSON status label is
    never sufficient.
    """

    checks: tuple[tuple[str, set[str], dict[str, object]], ...] = (
        (
            "activation-lock.json",
            {"schema_version", "status", "unlock_implementation", "reason"},
            {
                "schema_version": 1,
                "status": "LOCKED",
                "unlock_implementation": "NOT_IMPLEMENTED",
            },
        ),
        (
            "runtime-selection.json",
            {
                "schema_version", "status", "provider", "client_version",
                "model_policy_ref", "invocation_policy_ref", "reason",
            },
            {
                "schema_version": 1,
                "status": "UNSELECTED",
                "provider": None,
                "client_version": None,
                "model_policy_ref": None,
                "invocation_policy_ref": None,
            },
        ),
        (
            "qualification.json",
            {
                "schema_version", "status", "level", "environment_ref",
                "qualified_at", "evidence", "reason",
            },
            {
                "schema_version": 1,
                "status": "UNQUALIFIED",
                "level": None,
                "environment_ref": None,
                "qualified_at": None,
                "evidence": [],
            },
        ),
    )
    errors: list[str] = []
    for filename, keys, expected in checks:
        try:
            value = _strict_json(view.text(f"automation/environment/{filename}"), filename)
        except StatusError as exc:
            errors.append(str(exc))
            continue
        if set(value) != keys:
            missing = sorted(keys - set(value))
            extra = sorted(set(value) - keys)
            detail = []
            if missing:
                detail.append(f"missing keys: {', '.join(missing)}")
            if extra:
                detail.append(f"unexpected keys: {', '.join(extra)}")
            errors.append(f"{filename}: invalid R0 record ({'; '.join(detail)})")
            continue
        mismatches = [
            f"{key}={value.get(key)!r}"
            for key, expected_value in expected.items()
            if value.get(key) != expected_value
        ]
        if mismatches:
            errors.append(
                f"{filename}: unsupported by the current R0 validator "
                f"({', '.join(mismatches)})"
            )
        if not isinstance(value.get("reason"), str) or not value["reason"].strip():
            errors.append(f"{filename}: reason must be a non-empty string")

    prerequisites = [
        "activation remains LOCKED / NOT_IMPLEMENTED; no state mutation is authorized",
        "environment remains UNQUALIFIED; measured trial evidence is absent",
        "runtime remains UNSELECTED; provider/client/model/invocation policy is undecided",
    ]
    return errors, prerequisites


def inspect_status(repo: Path | str, run_id: str | None = None) -> dict[str, Any]:
    """Orient from exact committed records without replaying authority gates."""

    try:
        view = CommitView.open(repo)
        runs = _load_runs(view)
    except StatusError as exc:
        return _result("BLOCKED", run_id=run_id, blockers=[str(exc)])
    environment_errors, prerequisites = _r0_environment(view)
    if environment_errors:
        return _result(
            "BLOCKED",
            view=view,
            run_id=run_id,
            next_action="RUN_REPOSITORY_VALIDATION",
            blockers=environment_errors + prerequisites,
        )
    if not runs:
        if run_id is not None:
            return _result("BLOCKED", view=view, run_id=run_id, blockers=[f"run {run_id} does not exist"])
        return _result(
            "NEEDS_PLAN", view=view, next_action="CREATE_PLAN",
            blockers=prerequisites,
        )
    if run_id is None:
        if len(runs) != 1:
            return _result("BLOCKED", view=view, blockers=["multiple runs exist; select RUN_ID explicitly"])
        run_id = next(iter(sorted(runs)))
    if run_id not in runs:
        return _result("BLOCKED", view=view, run_id=run_id, blockers=[f"run {run_id} does not exist"])

    run, run_state = runs[run_id], runs[run_id]["execution"]["state"]
    try:
        tasks = _load_tasks(view, run)
    except StatusError as exc:
        return _result(
            "BLOCKED",
            view=view,
            run_id=run_id,
            run_state=run_state,
            next_action="RUN_REPOSITORY_VALIDATION",
            blockers=[str(exc)],
        )
    states = {task_id: task["execution"]["state"] for task_id, task in tasks.items()}
    state_errors: list[str] = []
    if run_state not in R0_RUN_STATES:
        state_errors.append(
            f"run state {run_state!r} is not permitted by the current R0 validator; "
            "only PLANNED is supported"
        )
    unsupported_tasks = sorted(
        f"{task_id}={state}"
        for task_id, state in states.items()
        if state not in R0_TASK_STATES
    )
    if unsupported_tasks:
        state_errors.append(
            "task states are not permitted by the current R0 validator; only "
            f"PLANNED/BLOCKED are supported: {', '.join(unsupported_tasks)}"
        )
    if state_errors:
        return _result(
            "BLOCKED",
            view=view,
            run_id=run_id,
            run_state=run_state,
            next_action="RUN_REPOSITORY_VALIDATION",
            blockers=state_errors + prerequisites,
        )

    blocked_tasks = sorted(task_id for task_id, state in states.items() if state == "BLOCKED")
    blockers = list(prerequisites)
    blockers.append(
        "status is diagnostic only; canonical repository validation and exact "
        "PLANNED-run preflight have not been replayed"
    )
    if blocked_tasks:
        blockers.append(f"manifest contains BLOCKED tasks: {', '.join(blocked_tasks)}")
    return _result(
        "BLOCKED",
        view=view,
        run_id=run_id,
        run_state=run_state,
        next_action="RUN_PREFLIGHT",
        blockers=blockers,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize exact committed campaign state")
    parser.add_argument("run_id", nargs="?", help="exact BGOW-RUN-NNN identifier")
    parser.add_argument("--repo", default=Path(__file__).resolve().parents[1], type=Path)
    args = parser.parse_args(argv)
    print(json.dumps(inspect_status(args.repo, args.run_id), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
