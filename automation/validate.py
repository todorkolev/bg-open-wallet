#!/usr/bin/env python3
"""Validate the lean implementation workflow and current task ledger."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from backlog_state import (
    ACTIVE_PATTERNS,
    Backlog,
    BacklogError,
    EVIDENCE_PATTERNS,
    load_backlog,
    validate_task_contract_transition,
)
from current_spec import coverage, inventory
from decisions import Decision, DecisionError, load_decisions, task_blocking_decisions
from git_safe import git_text, run_git
from verify_candidate import (
    validate_active_checkpoint,
    validate_task_file_modes,
    verify as verify_candidate,
)


ROOT = Path(__file__).resolve().parents[1]
AUTOMATION = ROOT / "automation"
EXPECTED_ROLES = {"manager", "worker", "reviewer", "security-reviewer"}
EXPECTED_SKILLS = {
    "manage-campaign",
    "implement-task",
    "review-task",
    "recover-run",
    "verify-completion",
}
REMOVED_PATHS = (
    "backlog/snapshots",
    "backlog/scopes",
    "backlog/bootstrap-plans",
    "backlog/bootstrap-scopes",
    "backlog/runs",
    "backlog/records",
    "backlog/schemas",
    "automation/schemas",
    "automation/templates",
)


def validate_active_history(root: Path, backlog: Backlog, head: str) -> list[str]:
    """Validate the recoverable checkpoint A for each active/Rework task."""

    errors: list[str] = []
    for task in backlog.tasks.values():
        if task.is_campaign or task.status not in {"In Progress", "Rework"}:
            continue
        state_log = run_git(
            root,
            "log",
            "--format=%H",
            "--max-count=1",
            head,
            "--",
            f":(top,literal){task.path}",
            check=False,
        )
        try:
            checkpoint = state_log.stdout.decode("ascii").strip()
        except UnicodeError:
            checkpoint = ""
        if state_log.returncode or not checkpoint:
            errors.append(f"{task.path}: active-task checkpoint is missing from HEAD")
            continue
        attempts = ACTIVE_PATTERNS["attempt"].findall(
            task.section("Implementation Notes")
        )
        if len(attempts) != 1:
            errors.append(f"{task.path}: active-task checkpoint has no unique attempt")
            continue
        try:
            validate_active_checkpoint(
                root,
                checkpoint,
                task.id,
                task.path,
                int(attempts[0]),
            )
        except (BacklogError, OSError, ValueError) as exc:
            errors.append(f"{task.path}: active-task checkpoint is invalid: {exc}")
    return errors


def validate_decision_states(backlog: Backlog, decisions: dict[str, Decision]) -> list[str]:
    """Reject unresolved declared decisions on active, reviewed or final state."""

    errors: list[str] = []
    for task in backlog.tasks.values():
        try:
            unresolved = task_blocking_decisions(task, decisions)
        except DecisionError as exc:
            errors.append(str(exc))
            continue
        if unresolved and task.status in {"In Progress", "Rework", "Done"}:
            errors.append(
                f"{task.path}: {task.status} task has unresolved declared decisions: "
                + ", ".join(unresolved)
            )
    return errors


def validate_done_history(root: Path, backlog: Backlog, head: str) -> list[str]:
    errors: list[str] = []
    for task in backlog.tasks.values():
        if task.is_campaign or task.status != "Done":
            continue
        summary = task.section("Final Summary")
        base_match = EVIDENCE_PATTERNS["assigned_base"].search(summary)
        candidate_match = EVIDENCE_PATTERNS["candidate"].search(summary)
        attempt_match = EVIDENCE_PATTERNS["attempt"].search(summary)
        base = base_match.group(1) if base_match else None
        candidate = candidate_match.group(1) if candidate_match else None
        final_attempt = int(attempt_match.group(1)) if attempt_match else None
        if base is None or candidate is None or final_attempt is None:
            errors.append(f"{task.path}: Done task has no replayable attempt/base/candidate evidence")
            continue
        try:
            replay = verify_candidate(
                root,
                task.id,
                base,
                candidate,
                require_current_head=False,
            )
        except (BacklogError, OSError, ValueError) as exc:
            errors.append(f"{task.path}: candidate replay failed: {exc}")
            continue
        if replay["attempt"] != final_attempt:
            errors.append(f"{task.path}: final attempt does not match assigned-base attempt")
        state_log = run_git(
            root,
            "log",
            "--format=%H",
            "--max-count=1",
            head,
            "--",
            f":(top,literal){task.path}",
            check=False,
        )
        try:
            state_commit = state_log.stdout.decode("ascii").strip()
        except UnicodeError:
            state_commit = ""
        if state_log.returncode or not state_commit:
            errors.append(f"{task.path}: Done state commit is missing from HEAD")
        else:
            parent_line = run_git(
                root,
                "rev-list",
                "--parents",
                "-n",
                "1",
                state_commit,
                check=False,
            )
            try:
                state_history = parent_line.stdout.decode("ascii").split()
            except UnicodeError:
                state_history = []
            if parent_line.returncode or state_history != [state_commit, candidate]:
                errors.append(
                    f"{task.path}: Done state must be one non-merge commit directly on candidate"
                )
            state_diff = run_git(
                root,
                "diff-tree",
                "--root",
                "--no-commit-id",
                "--name-only",
                "-r",
                "-z",
                state_commit,
                check=False,
            )
            changed_paths: set[str] = set()
            if state_diff.returncode == 0:
                try:
                    changed_paths = {
                        item.decode("utf-8")
                        for item in state_diff.stdout.split(b"\0")
                        if item
                    }
                except UnicodeError:
                    pass
            if state_diff.returncode or changed_paths != {task.path}:
                errors.append(
                    f"{task.path}: Done state commit must change only the task file"
                )
            elif state_history == [state_commit, candidate]:
                try:
                    validate_task_file_modes(
                        root,
                        task.path,
                        candidate,
                        state_commit,
                    )
                    candidate_task = load_backlog(root, ref=candidate).tasks.get(task.id)
                    done_task = load_backlog(root, ref=state_commit).tasks.get(task.id)
                    if candidate_task is None or done_task is None:
                        raise BacklogError(
                            f"{task.path}: Done transition cannot resolve both task states"
                        )
                    validate_task_contract_transition(
                        candidate_task,
                        done_task,
                        phase="done",
                    )
                except (BacklogError, OSError, ValueError) as exc:
                    errors.append(
                        f"{task.path}: Done state rewrites the reviewed planning contract: "
                        f"{exc}"
                    )
        ancestor = run_git(
            root, "merge-base", "--is-ancestor", candidate, head, check=False
        )
        if ancestor.returncode:
            errors.append(f"{task.path}: reviewed candidate is not integrated in HEAD")
    return errors


def validate() -> list[str]:
    errors: list[str] = []
    try:
        backlog = load_backlog(ROOT)
    except (BacklogError, OSError, UnicodeError) as exc:
        errors.append(str(exc))
        backlog = None
    try:
        spec = inventory(ROOT)
    except (OSError, UnicodeError, ValueError) as exc:
        errors.append(str(exc))
        spec = None
    try:
        decisions = load_decisions(ROOT)
    except (DecisionError, OSError, UnicodeError, ValueError) as exc:
        errors.append(str(exc))
        decisions = None

    roles = {path.stem for path in (AUTOMATION / "roles").glob("*.md") if path.name != "README.md"}
    if roles != EXPECTED_ROLES:
        errors.append(f"role set differs: expected {sorted(EXPECTED_ROLES)}, found {sorted(roles)}")
    skills = {
        path.parent.name
        for path in (AUTOMATION / "skills").glob("*/SKILL.md")
    }
    if skills != EXPECTED_SKILLS:
        errors.append(f"skill set differs: expected {sorted(EXPECTED_SKILLS)}, found {sorted(skills)}")

    package = json.loads((AUTOMATION / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((AUTOMATION / "package-lock.json").read_text(encoding="utf-8"))
    pinned = package.get("devDependencies", {}).get("backlog.md")
    locked = lock.get("packages", {}).get("node_modules/backlog.md", {}).get("version")
    if pinned != "1.48.0" or locked != pinned:
        errors.append("Backlog.md must be exactly pinned and locked at 1.48.0")
    for path in REMOVED_PATHS:
        target = ROOT / path
        meaningful = target.is_file() or any(
            item.is_file()
            and "__pycache__" not in item.parts
            and item.suffix != ".pyc"
            for item in target.rglob("*")
        ) if target.exists() else False
        if meaningful:
            errors.append(f"obsolete workflow path still contains files: {path}")

    generated = subprocess.run(
        [sys.executable, str(AUTOMATION / "generators/render_agent_definitions.py"), "--check"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if generated.returncode:
        errors.extend(line for line in generated.stderr.splitlines() if line)
    if backlog is not None and backlog.tasks:
        if decisions is not None:
            errors.extend(validate_decision_states(backlog, decisions))
        report = coverage(ROOT, backlog)
        if not report["complete"]:
            errors.append(
                f"implementation plan misses {report['missing_count']} current-doc obligations"
            )
        try:
            head = git_text(ROOT, "rev-parse", "--verify", "HEAD^{commit}")
        except ValueError as exc:
            errors.append(str(exc))
            head = ""
        if head:
            errors.extend(validate_active_history(ROOT, backlog, head))
        errors.extend(validate_done_history(ROOT, backlog, head))
    if spec is not None and not spec.identifiers:
        errors.append("current specification inventory is empty")
    return errors


def main() -> int:
    try:
        errors = validate()
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
        errors = [str(exc)]
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    backlog = load_backlog(ROOT)
    counts = {name: len(values) for name, values in inventory(ROOT).categories.items()}
    print(
        "Validated lean automation: "
        f"{len(EXPECTED_ROLES)} roles, {len(EXPECTED_SKILLS)} skills, "
        f"{len(backlog.tasks)} Backlog.md tasks, current-doc inventory {counts}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
