#!/usr/bin/env python3
"""Build a small, ephemeral inventory from the current canonical documents."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path

from backlog_state import Backlog, task_text
from git_safe import git_bytes


REQUIREMENT_FAMILIES = ("WAL", "SRV", "INC", "GOV", "DAT", "SEC", "SUP", "OPS")
COMPONENT_RE = re.compile(r"\b(?:APP|SVC|ADP|PKG|OPS)-[A-Z][A-Z0-9-]*\b")
INTEGRATION_RE = re.compile(r"\bEXT-[A-Z0-9-]+\b")


@dataclass(frozen=True)
class SpecInventory:
    categories: dict[str, frozenset[str]]

    @property
    def identifiers(self) -> frozenset[str]:
        return frozenset().union(*self.categories.values())


def _read(repo: Path, path: str) -> str:
    target = repo / path
    try:
        return target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read canonical document {path}: {exc}") from exc


def _numeric_refs(text: str, prefix: str, width: int = 3) -> set[str]:
    plain = text.replace("`", "")
    escaped = re.escape(prefix)
    result = set(re.findall(rf"\b{escaped}-\d{{{width}}}\b", plain))
    for start, end in re.findall(
        rf"\b{escaped}-(\d{{{width}}})\s*[–-]\s*(?:{escaped}-)?(\d{{{width}}})\b",
        plain,
    ):
        first, last = int(start), int(end)
        if first <= last:
            result.update(f"{prefix}-{number:0{width}d}" for number in range(first, last + 1))
    return result


def _tracked_canonical_files(repo: Path) -> frozenset[str]:
    """Return every stage-0 regular file tracked below docs/ and baseline/."""

    raw = git_bytes(repo, "ls-files", "--stage", "-z", "--", "docs", "baseline")
    files: set[str] = set()
    for record in (item for item in raw.split(b"\0") if item):
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, _object_id, stage = metadata.split(b" ", 2)
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise ValueError("cannot parse tracked canonical file inventory") from exc
        if stage != b"0":
            raise ValueError(f"canonical file has unresolved Git index stages: {path}")
        if mode not in {b"100644", b"100755"}:
            continue
        target = repo / path
        try:
            metadata = target.lstat()
        except OSError as exc:
            raise ValueError(f"tracked canonical file is unavailable: {path}") from exc
        if target.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"tracked canonical path is not a regular file: {path}")
        files.add(path)
    if not files:
        raise ValueError("tracked canonical file inventory is empty")
    return frozenset(files)


def inventory(repo: Path | str) -> SpecInventory:
    root = Path(repo).resolve()
    requirement_text = "\n".join(
        _read(root, path)
        for path in (
            "docs/requirements/wallet.md",
            "docs/requirements/services.md",
            "docs/requirements/cross-cutting.md",
            "docs/requirements/incidents.md",
        )
    )
    acceptance = _read(root, "docs/requirements/acceptance-criteria.md")
    contracts = _read(root, "docs/architecture/interfaces.md")
    capabilities = _read(root, "docs/architecture/capabilities.md")
    components = _read(root, "docs/components/README.md")
    integrations = _read(root, "docs/integrations/README.md")
    work_packages = _read(root, "docs/delivery/work-packages.md")
    journeys = _read(root, "docs/architecture/journeys.md")
    risks = _read(root, "docs/governance/risks.md")
    requirement_ids: set[str] = set()
    for family in REQUIREMENT_FAMILIES:
        requirement_ids.update(_numeric_refs(requirement_text, family))
    categories = {
        "requirements": frozenset(requirement_ids),
        "acceptance": frozenset(_numeric_refs(acceptance, "ACC")),
        "contracts": frozenset(_numeric_refs(contracts, "CTR")),
        "capabilities": frozenset(_numeric_refs(capabilities, "CAP")),
        "components": frozenset(COMPONENT_RE.findall(components)),
        "integrations": frozenset(INTEGRATION_RE.findall(integrations)),
        "journeys": frozenset(_numeric_refs(journeys, "J", 2)),
        "risks": frozenset(_numeric_refs(risks, "R", 2)),
        "work_packages": frozenset(
            re.findall(r'<a id="wp-\d{2}"></a>`(WP-\d{2})`', work_packages)
        ),
        "canonical_files": _tracked_canonical_files(root),
    }
    empty = sorted(name for name, values in categories.items() if not values)
    if empty:
        raise ValueError(f"canonical inventory categories are empty: {', '.join(empty)}")
    return SpecInventory(categories=categories)


def coverage(repo: Path | str, backlog: Backlog) -> dict[str, object]:
    spec = inventory(repo)
    implementation_tasks = [task for task in backlog.tasks.values() if not task.is_campaign]
    searchable = "\n".join(task_text(task) for task in implementation_tasks)
    found: set[str] = set()
    for family in (*REQUIREMENT_FAMILIES, "ACC", "CTR", "CAP"):
        found.update(_numeric_refs(searchable, family))
    found.update(COMPONENT_RE.findall(searchable))
    found.update(INTEGRATION_RE.findall(searchable))
    found.update(_numeric_refs(searchable, "WP", 2))
    found.update(_numeric_refs(searchable, "J", 2))
    found.update(_numeric_refs(searchable, "R", 2))
    for task in implementation_tasks:
        for reference in task.metadata.get("references", []):
            if "://" in reference or reference.startswith("urn:"):
                continue
            found.add(reference.split("#", 1)[0])
    missing_by_category = {
        name: sorted(values - found)
        for name, values in spec.categories.items()
        if values - found
    }
    return {
        "complete": not missing_by_category,
        "mechanical_smoke_only": True,
        "inventory_counts": {
            name: len(values) for name, values in sorted(spec.categories.items())
        },
        "missing_by_category": missing_by_category,
        "missing_count": sum(len(values) for values in missing_by_category.values()),
    }
