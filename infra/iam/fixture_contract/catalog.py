"""The 510 manager-pinned IAM condition names and their exact canon anchors.

This module deliberately contains no fixture values.  Whether a condition is
observable at this gate is decided by the external-format source registry in
``artifacts.py``; conditions without such a source are named deferrals.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path


IAM_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = IAM_ROOT.parents[1]


@dataclass(frozen=True)
class CanonPhrase:
    file: str
    line: int
    end_line: int
    phrase: str


@dataclass(frozen=True)
class Blueprint:
    name: str
    canon: CanonPhrase


@dataclass(frozen=True)
class RangeDefinition:
    range_id: str
    canon: str
    subject: str
    blueprints: tuple[Blueprint, ...]
    ignored_observations: frozenset[str] = frozenset()


_RANGE_METADATA = {
    "1": ("CONF 18–23, 48–60; ONB 24–35", "synthetic and admission boundary"),
    "2": ("ONB 7424–7457", "human and witness roles, superadmin, two-role approval"),
    "3": ("ONB 137–138, 4397–4401, 4517–4523", "SPIFFE workload identity and upstream routing"),
    "4": ("ONB 7459–7517", "typed key custody, broker boundary, maker/checker"),
    "5": ("ONB 5349–5351, 6818–6820, 9420–9427, 9531–9533", "component manifest and contract readiness"),
    "6": ("cross-cutting 19–21; services 34, 51", "cross-cutting controls and service obligations"),
    "7": ("ONB 8357–8361, 8623–8627", "spire-upstream-ca purpose, class, ownership and CA_SIGN binding"),
    "8": ("ONB 8889–8892", "fixture signature state and the fixture-key activation prohibition"),
    "9": ("ONB 8899–8928", "transparency and witness workload identities and domain separation"),
    "10": ("ACC-038; SRV-019", "synthetic test-key admission and the three witness domains"),
    "11": ("ONB 5101, 5111–5116, 5129–5135", "witness domains, signers and the 2-of-3 policy"),
    "12": ("CONF 165, 169, 174, 177, 179", "key binding, witness separation, broker-only SPIRE, fixed-seed limits"),
    "13": ("journeys J-22; ACC-058; SRV-030-C03–C04", "privileged operation, PAM, break-glass and immutable audit"),
}


def locate_unique_phrase(file: str, phrase: str) -> tuple[int, int]:
    """Locate an exact canon phrase without treating its old line as authority."""

    source_lines = (REPOSITORY_ROOT / file).read_text(encoding="utf-8").splitlines()
    phrase_lines = phrase.splitlines()
    if not phrase_lines:
        raise ValueError(f"empty canon phrase: {file}")
    starts = [
        index
        for index in range(len(source_lines) - len(phrase_lines) + 1)
        if source_lines[index : index + len(phrase_lines)] == phrase_lines
    ]
    if len(starts) != 1:
        disposition = "absent" if not starts else f"ambiguous ({len(starts)} matches)"
        raise ValueError(f"canon phrase is {disposition}: {file}: {phrase!r}")
    line = starts[0] + 1
    return line, line + len(phrase_lines) - 1


def _load_ranges() -> tuple[RangeDefinition, ...]:
    document = json.loads((IAM_ROOT / "condition-catalog.json").read_text(encoding="utf-8"))
    grouped: dict[str, list[Blueprint]] = {str(item): [] for item in range(1, 14)}
    seen: set[str] = set()
    for row in document["conditions"]:
        identifier = row["identifier"]
        range_id = row["range_id"]
        expected_identifier = f"IAM-{range_id}-{row['name']}"
        if identifier != expected_identifier or identifier in seen:
            raise ValueError(f"invalid or duplicate condition catalogue row: {identifier}")
        seen.add(identifier)
        anchor = row["canon"]
        try:
            line, end_line = locate_unique_phrase(anchor["file"], anchor["phrase"])
        except ValueError as exc:
            raise ValueError(f"invalid canon anchor: {identifier}: {exc}") from exc
        grouped[range_id].append(
            Blueprint(
                row["name"],
                CanonPhrase(
                    anchor["file"],
                    line,
                    end_line,
                    anchor["phrase"],
                ),
            )
        )
    return tuple(
        RangeDefinition(range_id, *_RANGE_METADATA[range_id], tuple(grouped[range_id]))
        for range_id in grouped
    )


RANGES = _load_ranges()
RANGE_BY_ID = {item.range_id: item for item in RANGES}
DECLARED_COUNTS = {item.range_id: len(item.blueprints) for item in RANGES}

if len(RANGE_BY_ID) != 13 or sum(DECLARED_COUNTS.values()) != 510:
    raise ValueError("condition catalogue does not match the pinned 13-range/510-condition ledger")
