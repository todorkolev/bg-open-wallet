from __future__ import annotations

import subprocess
from pathlib import Path


CONFIG = '''project_name: "Test"
default_status: "To Do"
statuses: ["To Do", "In Progress", "Rework", "Blocked", "Demo Pending", "Done"]
labels: ["campaign", "controlled-change", "foundation", "feature", "implementation", "integration", "security"]
remote_operations: false
auto_commit: false
filesystem_only: false
zero_padded_ids: 3
bypass_git_hooks: false
check_active_branches: false
task_prefix: "bgow"
backlog_directory: "backlog"
definition_of_done:
  - "Declared verification commands pass"
  - "Independent review passes for the exact candidate commit"
  - "Accepted commit is integrated and recorded"
'''

MILESTONE = '''---
id: m-0
title: "Full implementation"
---

## Description

Implement the complete current specification.
'''


def active_notes(
    attempt: int = 1,
    branch: str = "worker/BGOW-001.01/attempt-1",
    commands: str = "make verify",
) -> str:
    return (
        f"Attempt: {attempt}\n"
        f"Worker branch: {branch}\n"
        f"Verification commands: {commands}"
    )


def done_summary(
    candidate: str,
    *,
    assigned_base: str | None = None,
    reviewed_candidate: str | None = None,
    integration: str | None = None,
    attempt: int = 1,
) -> str:
    base = assigned_base or "0" * 40
    reviewed = reviewed_candidate or candidate
    integrated = integration or candidate
    return (
        f"Attempt: {attempt}\n"
        f"Assigned base: {base}\n"
        f"Candidate commit: {candidate}\n"
        f"Reviewed candidate: {reviewed}\n"
        "Review verdict: PASS\n"
        "Verification result: PASS\n"
        f"Integration commit: {integrated}"
    )


def task_markdown(
    task_id: str,
    *,
    title: str = "Task",
    status: str = "To Do",
    campaign: bool = False,
    controlled_change: bool = False,
    foundation_gate: str | None = None,
    release_gate: str | None = None,
    evidence_gate: str | None = None,
    feature: bool = False,
    work_package: str | None = None,
    dependencies: tuple[str, ...] = (),
    modified_files: tuple[str, ...] | None = None,
    parent: str | None = None,
    checked: bool = False,
    plan: str = "Execute the exact reviewed task contract.",
    notes: str = "",
    summary: str = "",
) -> str:
    task_labels = []
    if campaign:
        task_labels.append("campaign")
    if controlled_change:
        task_labels.append("controlled-change")
    if foundation_gate is not None:
        task_labels.append("foundation")
    if feature:
        task_labels.append("feature")
    labels = "[" + ", ".join(task_labels) + "]"
    deps = "[" + ", ".join(dependencies) + "]"
    selected_modified_files = (
        modified_files
        if modified_files is not None
        else (() if campaign else ("packages/example",))
    )
    modified = "[" + ", ".join(selected_modified_files) + "]"
    if parent is None and "." in task_id:
        parent = task_id.rsplit(".", 1)[0]
    optional_parent = f"parent_task_id: {parent}\n" if parent else ""
    mark = "x" if checked else " "
    optional_plan = (
        "\n## Implementation Plan\n\n<!-- SECTION:PLAN:BEGIN -->\n"
        + plan
        + "\n<!-- SECTION:PLAN:END -->\n"
        if plan
        else ""
    )
    optional_summary = (
        "\n## Final Summary\n\n<!-- SECTION:FINAL_SUMMARY:BEGIN -->\n"
        + summary
        + "\n<!-- SECTION:FINAL_SUMMARY:END -->\n"
        if summary
        else ""
    )
    optional_notes = (
        "\n## Implementation Notes\n\n<!-- SECTION:NOTES:BEGIN -->\n"
        + notes
        + "\n<!-- SECTION:NOTES:END -->\n"
        if notes
        else ""
    )
    optional_foundation_gate = (
        f"\nFoundation gate: {foundation_gate}\n" if foundation_gate is not None else ""
    )
    optional_release_gate = (
        f"\nRelease gate: {release_gate}\n" if release_gate is not None else ""
    )
    optional_evidence_gate = (
        f"\nEvidence gate: {evidence_gate}\n" if evidence_gate is not None else ""
    )
    selected_work_package = work_package
    if selected_work_package is None:
        selected_work_package = {
            "G1": "WP-00",
            "B10": "WP-10",
            "G2": "WP-00",
        }.get(foundation_gate, "WP-20" if feature else "WP-10")
    return f'''---
id: {task_id}
title: {title}
status: {status}
assignee: []
labels: {labels}
milestone: m-0
dependencies: {deps}
references: [docs/requirements/wallet.md]
modified_files: {modified}
{optional_parent}type: task
---

## Description

Implement WAL-001 and ACC-001.

Blocking decisions: none
Work package: {selected_work_package}
{optional_foundation_gate}{optional_release_gate}{optional_evidence_gate}

## Acceptance Criteria

- [{mark}] #1 Observable result

## Definition of Done

- [{mark}] #1 Tests and independent review pass
{optional_plan}{optional_notes}{optional_summary}'''


def write_task(root: Path, task_id: str, **kwargs: object) -> Path:
    directory = root / "backlog/tasks"
    directory.mkdir(parents=True, exist_ok=True)
    milestone_directory = root / "backlog/milestones"
    milestone_directory.mkdir(parents=True, exist_ok=True)
    milestone = milestone_directory / "m-0 - full-implementation.md"
    if not milestone.exists():
        milestone.write_text(MILESTONE, encoding="utf-8")
    path = directory / f"{task_id.lower()} - task.md"
    path.write_text(task_markdown(task_id, **kwargs), encoding="utf-8")
    return path


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return result.stdout.strip()


def init_repo(root: Path) -> None:
    git(root, "init", "-q")
    git(root, "config", "user.name", "Automation Test")
    git(root, "config", "user.email", "automation@example.invalid")
    (root / "backlog.config.yml").write_text(CONFIG, encoding="utf-8")


def commit_all(root: Path, message: str = "test checkpoint") -> str:
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", message)
    return git(root, "rev-parse", "HEAD")
