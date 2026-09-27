#!/usr/bin/env python3
"""Read governance decision state and task-local blocking declarations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from backlog_state import allows_demo_pending_dependencies
from git_safe import GitError, git_bytes


QUESTION_ID_RE = re.compile(r"^Q-[0-9]{2}$")
BLOCKING_LINE_RE = re.compile(r"^Blocking decisions:\s*(.+?)\s*$", re.MULTILINE)


class DecisionError(ValueError):
    """Governance or task blocking-decision metadata is ambiguous."""


class SectionedTask(Protocol):
    id: str
    path: str

    def section(self, name: str) -> str: ...


@dataclass(frozen=True)
class Decision:
    id: str
    priority: str
    status: str
    owner: str
    record: str

    @property
    def resolved(self) -> bool:
        if self.status not in {"DECIDED", "SUPERSEDED"}:
            return False
        if not self.owner or self.owner == "UNASSIGNED":
            return False
        return self.status == "SUPERSEDED" or bool(self.record and self.record != "—")


def load_decisions(
    repo: Path | str, *, ref: str | None = None
) -> dict[str, Decision]:
    root = Path(repo).resolve()
    path = root / "docs/governance/decision-register.md"
    try:
        if ref is None:
            text = path.read_text(encoding="utf-8")
        else:
            text = git_bytes(
                root, "show", f"{ref}:docs/governance/decision-register.md"
            ).decode("utf-8")
    except (GitError, OSError, UnicodeError) as exc:
        raise DecisionError(f"cannot read decision register: {exc}") from exc
    matches = list(re.finditer(r"^##\s+(Q-\d{2})\b", text, re.MULTILINE))
    decisions: dict[str, Decision] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        block = text[match.end() : end]

        def field(label: str, pattern: str) -> str:
            values = re.findall(pattern, block, re.MULTILINE)
            if len(values) != 1:
                raise DecisionError(
                    f"decision register: {match.group(1)} must declare exactly one {label}"
                )
            return values[0].strip()

        identifier = match.group(1)
        if identifier in decisions:
            raise DecisionError(f"decision register: duplicate {identifier}")
        decisions[identifier] = Decision(
            id=identifier,
            priority=field("priority", r"^-[ ]+\*\*Приоритет:\*\*\s*(P[0-2])\s*$"),
            status=field("status", r"^-[ ]+\*\*Статус:\*\*\s*(\w+)\s*$"),
            owner=field("owner", r"^-[ ]+\*\*Отговорник:\*\*\s*(.+?)\s*$"),
            record=field(
                "decision record", r"^-[ ]+\*\*Decision record:\*\*\s*(.+?)\s*$"
            ),
        )
    if not decisions:
        raise DecisionError("decision register contains no decision briefs")
    return decisions


def unresolved_p0(decisions: dict[str, Decision]) -> list[str]:
    return sorted(
        identifier
        for identifier, decision in decisions.items()
        if decision.priority == "P0" and not decision.resolved
    )


def task_blocking_decisions(
    task: SectionedTask,
    decisions: dict[str, Decision],
) -> tuple[str, ...]:
    """Parse one exact Description declaration and return unresolved IDs."""

    values = BLOCKING_LINE_RE.findall(task.section("Description"))
    if len(values) != 1:
        raise DecisionError(
            f"{task.path}: Description must contain exactly one 'Blocking decisions:' line"
        )
    value = values[0].strip()
    if value == "none":
        return ()
    if re.fullmatch(r"Q-[0-9]{2}(?:[ ,]+Q-[0-9]{2})*", value) is None:
        raise DecisionError(
            f"{task.path}: Blocking decisions must be 'none' or a list of Q-## IDs"
        )
    identifiers = re.findall(r"Q-[0-9]{2}", value)
    if len(identifiers) != len(set(identifiers)):
        raise DecisionError(f"{task.path}: duplicate Blocking decisions IDs")
    unknown = sorted(set(identifiers) - set(decisions))
    if unknown:
        raise DecisionError(
            f"{task.path}: unknown Blocking decisions: {', '.join(unknown)}"
        )
    return tuple(identifier for identifier in identifiers if not decisions[identifier].resolved)


def runnable_task_ids(backlog: object, decisions: dict[str, Decision]) -> list[str]:
    """Return To Do tasks whose dependencies and declared decisions are closed."""

    tasks = getattr(backlog, "tasks")
    campaigns = [task for task in tasks.values() if task.is_campaign]
    if len(campaigns) == 1 and task_blocking_decisions(campaigns[0], decisions):
        return []
    runnable: list[str] = []
    for task in tasks.values():
        if task.is_campaign or task.status != "To Do":
            continue
        if any(
            tasks[dependency].status != "Done"
            and not (
                tasks[dependency].status == "Demo Pending"
                and allows_demo_pending_dependencies(task)
            )
            for dependency in task.dependencies
        ):
            continue
        if task_blocking_decisions(task, decisions):
            continue
        runnable.append(task.id)
    return sorted(runnable)
