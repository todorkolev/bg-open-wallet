"""Pinned condition identifiers and their deferral owners.

The descriptive condition catalogue is deliberately human-only.  Enforcement
receives only these identifier/owner pairs, so it cannot consult a condition's
candidate-authored classification, prose, citations, or expected evidence.
"""

from __future__ import annotations

import os
from pathlib import Path


ROOT = Path(os.environ["BGOW_REPOSITORY_ROOT"]) if "BGOW_REPOSITORY_ROOT" in os.environ else next(
    (parent for parent in Path(__file__).resolve().parents if (parent / "backlog/tasks").is_dir()),
    Path("/workspace"),
)
ADAPTER_ROOT = Path(__file__).resolve().parents[1]
TASK_ID = "BGOW-001.13"


def _rows(prefix: str, owners: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    return tuple((f"{prefix}-{index:02d}", owner) for index, owner in enumerate(owners, 1))


DEFERRALS_BY_BLOCK = (
    _rows(
        "AC1",
        tuple("BGOW-001.14" if index in {17, 18, 19} else "BGOW-001.17" for index in range(1, 25)),
    ),
    _rows("AC2", ("BGOW-001.17",) * 40),
    _rows(
        "AC3",
        tuple("BGOW-001.07" if index == 3 else "BGOW-001.17" for index in range(1, 10)),
    ),
    _rows(
        "AC4",
        tuple(
            "BGOW-001.45"
            if index in {9, 10, 17, 19, 20, 22, 23, 24, 27, 28, 29, 30}
            else "BGOW-001.17"
            for index in range(1, 39)
        ),
    ),
)

DEFERRALS = tuple(row for block in DEFERRALS_BY_BLOCK for row in block)
