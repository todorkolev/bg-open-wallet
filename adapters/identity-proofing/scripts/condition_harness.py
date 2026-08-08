"""Three backlog-only deferral checks and their disable/restore proofs."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import re
from typing import Iterator

from condition_catalog import DEFERRALS, ROOT, TASK_ID


_DISABLED: set[int] = set()


@dataclass(frozen=True)
class ProofOutcome:
    identifier: str
    result: str


@contextmanager
def disabled(index: int) -> Iterator[None]:
    _DISABLED.add(index)
    try:
        yield
    finally:
        _DISABLED.remove(index)


def owner_checks(owner: str) -> tuple[bool, bool, bool]:
    """Return exactly: task exists, task is open, and task is not this task."""
    matches = tuple((ROOT / "backlog/tasks").glob(f"{owner.lower()} - *.md"))
    exists = len(matches) == 1
    status_open = False
    if exists:
        match = re.search(r"^status:\s*(.+)$", matches[0].read_text(encoding="utf-8"), re.MULTILINE)
        status_open = match is not None and match.group(1).strip() in {"To Do", "In Progress"}
    nonself = owner != TASK_ID
    return exists, status_open, nonself


def deferral_errors(
    deferrals: tuple[tuple[str, str], ...] = DEFERRALS,
) -> tuple[str, ...]:
    errors: list[str] = []
    for index, (identifier, owner) in enumerate(deferrals):
        checks = owner_checks(owner)
        if not all(checks) and index not in _DISABLED:
            errors.append(identifier)
    return tuple(errors)


def run_deferral_proofs() -> tuple[ProofOutcome, ...]:
    outcomes: list[ProofOutcome] = []
    mutations = (
        ("owner-exists", "BGOW-999.999"),
        ("owner-open", "BGOW-001.01"),
        ("owner-nonself", TASK_ID),
    )
    for index, (identifier, _) in enumerate(DEFERRALS):
        for name, invalid_owner in mutations:
            proof_id = f"{identifier}:{name}"
            if deferral_errors():
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_CONTROL_FAILED"))
                continue
            failing = list(DEFERRALS)
            failing[index] = (identifier, invalid_owner)
            failing_case = tuple(failing)
            if identifier not in deferral_errors(failing_case):
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_CASE_ADMITTED"))
                continue
            with disabled(index):
                mutation_survived = identifier in deferral_errors(failing_case)
            restored = identifier in deferral_errors(failing_case)
            if mutation_survived:
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_MUTATION_SURVIVED"))
            elif not restored:
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_RESTORE_FAILED"))
            else:
                outcomes.append(ProofOutcome(proof_id, "PROVED"))
    return tuple(outcomes)
