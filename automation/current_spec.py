#!/usr/bin/env python3
"""Build a small, ephemeral inventory from the current canonical documents."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass
from pathlib import Path

from backlog_state import Backlog, task_text
from git_safe import git_bytes


REQUIREMENT_FAMILIES = ("WAL", "SRV", "INC", "GOV", "DAT", "SEC", "SUP", "OPS")
COMPONENT_RE = re.compile(r"\b(?:APP|SVC|ADP|PKG|OPS)-[A-Z][A-Z0-9-]*\b")
INTEGRATION_RE = re.compile(r"\bEXT-[A-Z0-9-]+\b")
CONTROL_RE = re.compile(
    r"\b(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2}\b"
)
CONTROL_RANGE_RE = re.compile(
    r"\b(?P<parent>(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3})"
    r"-C(?P<start>[0-9]{2})\s*[–-]\s*"
    r"(?:(?P<right_parent>(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3})-)?"
    r"C(?P<end>[0-9]{2})\b"
)
DELIVERY_GATE_ROW_RE = re.compile(
    r'^\| <a id="(?P<anchor>(?:dor|dod)-[0-9]{3})"></a>`'
    r"(?P<gate>(?:DOR|DOD)-[0-9]{3})`\s*\|",
    re.MULTILINE,
)
WORK_PACKAGE_LINE_RE = re.compile(r"^Work package:\s*(WP-\d{2})\s*$", re.MULTILINE)
CANONICAL_INPUT_SET_VERSION = "bgow-canonical-input-set-v1"
CANONICAL_INPUT_SET_DOMAIN = "BGOW_CANONICAL_INPUT_SET_V1"
DERIVED_OUTPUT_ROOTS = (
    "docs/evidence/artifacts",
    "docs/threat-models",
    "docs/data-inventories",
)
UPSTREAM_REGULAR_FILE_ALLOWLIST = frozenset(
    {
        "upstream/README.md",
        "upstream/member-states/README.md",
    }
)
REGULAR_GIT_MODES = frozenset({b"100644", b"100755"})


@dataclass(frozen=True)
class SpecInventory:
    categories: dict[str, frozenset[str]]
    derived_outputs: frozenset[str]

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


def _control_refs(text: str) -> set[str]:
    """Return explicit controls plus closed same-parent child ranges."""

    plain = text.replace("`", "")
    result = set(CONTROL_RE.findall(plain))
    for match in CONTROL_RANGE_RE.finditer(plain):
        start, end = int(match.group("start")), int(match.group("end"))
        parent = match.group("parent")
        right_parent = match.group("right_parent") or parent
        if right_parent != parent:
            raise ValueError(
                f"atomic-control range crosses parents: {match.group(0)}"
            )
        if start > end:
            raise ValueError(f"atomic-control range is reversed: {match.group(0)}")
        result.update(
            f"{parent}-C{number:02d}" for number in range(start, end + 1)
        )
    return result


def _canonical_control_ids(requirement_text: str, traceability_csv: str) -> frozenset[str]:
    requirement_controls = _control_refs(requirement_text)
    try:
        rows = list(csv.DictReader(io.StringIO(traceability_csv)))
    except csv.Error as exc:
        raise ValueError(f"cannot parse canonical traceability controls: {exc}") from exc
    if not rows or "control_id" not in rows[0]:
        raise ValueError("canonical traceability CSV has no control_id column")
    trace_controls = [
        row.get("control_id", "")
        for row in rows
        if CONTROL_RE.fullmatch(row.get("control_id", "")) is not None
    ]
    duplicate_controls = sorted(
        control for control in set(trace_controls) if trace_controls.count(control) != 1
    )
    if duplicate_controls:
        raise ValueError(
            "canonical traceability repeats atomic controls: "
            + ", ".join(duplicate_controls)
        )
    trace_control_set = set(trace_controls)
    if requirement_controls != trace_control_set:
        missing = sorted(requirement_controls - trace_control_set)
        extra = sorted(trace_control_set - requirement_controls)
        raise ValueError(
            "canonical requirement/traceability control mismatch; "
            f"missing rows={missing}, extra rows={extra}"
        )
    if not requirement_controls:
        raise ValueError("canonical atomic-control registry is empty")
    return frozenset(requirement_controls)


def _delivery_gate_ids(quality_gates: str) -> frozenset[str]:
    rows = DELIVERY_GATE_ROW_RE.findall(quality_gates)
    gates = [gate for anchor, gate in rows if anchor == gate.casefold()]
    if len(gates) != len(rows) or len(gates) != len(set(gates)):
        raise ValueError("canonical delivery-gate rows have mismatched or duplicate IDs")
    for prefix in ("DOR", "DOD"):
        numbers = sorted(
            int(gate.rsplit("-", 1)[1])
            for gate in gates
            if gate.startswith(prefix + "-")
        )
        if not numbers or numbers != list(range(1, max(numbers) + 1)):
            raise ValueError(
                f"canonical {prefix} registry must be nonempty and contiguous from 001"
            )
    return frozenset(gates)


def _contains(root: str, path: str) -> bool:
    normalized = root.rstrip("/")
    return path == normalized or path.startswith(normalized + "/")


def _stage_zero_entries(
    repo: Path, *pathspecs: str
) -> tuple[tuple[str, bytes, bytes], ...]:
    """Return deterministic ``(path, mode, object-id)`` records from the index."""

    raw = git_bytes(repo, "ls-files", "--stage", "-z", "--", *pathspecs)
    entries: list[tuple[str, bytes, bytes]] = []
    seen: set[str] = set()
    for record in (item for item in raw.split(b"\0") if item):
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_id, stage = metadata.split(b" ", 2)
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise ValueError("cannot parse tracked Git index inventory") from exc
        if stage != b"0":
            raise ValueError(f"tracked input has unresolved Git index stages: {path}")
        if path in seen:
            raise ValueError(f"tracked input appears more than once in Git index: {path}")
        if re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", object_id) is None:
            raise ValueError(f"tracked input has malformed Git object id: {path}")
        seen.add(path)
        entries.append((path, mode, object_id))
    return tuple(sorted(entries))


def _blob(repo: Path, object_id: bytes, path: str) -> bytes:
    try:
        return git_bytes(repo, "cat-file", "blob", object_id.decode("ascii"))
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"cannot read stage-0 Git blob for {path}: {exc}") from exc


def _jcs_bytes(value: dict[str, object]) -> bytes:
    """Serialize this string/list/object-only descriptor in its RFC 8785 form."""

    def validate(node: object) -> None:
        if isinstance(node, str):
            return
        if isinstance(node, list):
            for item in node:
                validate(item)
            return
        if isinstance(node, dict) and all(isinstance(key, str) for key in node):
            for item in node.values():
                validate(item)
            return
        raise ValueError(
            "canonical input descriptor permits only string, list and object values"
        )

    validate(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _tracked_spec_files(repo: Path) -> tuple[frozenset[str], frozenset[str]]:
    """Separate immutable canonical inputs from candidate-writable derived outputs."""

    canonical: set[str] = set()
    derived: set[str] = set()
    for path, mode, _object_id in _stage_zero_entries(repo, "docs", "baseline"):
        if mode not in REGULAR_GIT_MODES:
            raise ValueError(
                f"tracked canonical path must be a regular Git blob: {path} ({mode.decode('ascii', errors='replace')})"
            )
        if any(_contains(root, path) for root in DERIVED_OUTPUT_ROOTS):
            derived.add(path)
        else:
            canonical.add(path)
    if not canonical:
        raise ValueError("tracked canonical file inventory is empty")
    return frozenset(canonical), frozenset(derived)


def _tracked_canonical_files(repo: Path) -> frozenset[str]:
    return _tracked_spec_files(repo)[0]


def canonical_snapshot_descriptor(repo: Path | str) -> dict[str, object]:
    """Build the named-domain JCS descriptor for the immutable stage-0 inputs."""

    root = Path(repo).resolve()
    canonical, _derived = _tracked_spec_files(root)
    records: list[dict[str, str]] = []

    canonical_entries = {
        path: (mode, object_id)
        for path, mode, object_id in _stage_zero_entries(root, "docs", "baseline")
        if path in canonical
    }
    if set(canonical_entries) != set(canonical):
        raise ValueError("canonical input inventory changed while its snapshot was built")
    for path in sorted(canonical_entries):
        mode, object_id = canonical_entries[path]
        records.append(
            {
                "content_sha256": hashlib.sha256(
                    _blob(root, object_id, path)
                ).hexdigest(),
                "kind": "canonical_blob",
                "mode": mode.decode("ascii"),
                "path": path,
            }
        )

    gitmodules = _stage_zero_entries(root, ".gitmodules")
    if len(gitmodules) != 1 or gitmodules[0][0] != ".gitmodules":
        raise ValueError("canonical input snapshot requires one stage-0 .gitmodules blob")
    gitmodules_path, gitmodules_mode, gitmodules_object_id = gitmodules[0]
    if gitmodules_mode not in REGULAR_GIT_MODES:
        raise ValueError(".gitmodules must be a regular stage-0 Git blob")
    records.append(
        {
            "content_sha256": hashlib.sha256(
                _blob(root, gitmodules_object_id, gitmodules_path)
            ).hexdigest(),
            "kind": "gitmodules_blob",
            "mode": gitmodules_mode.decode("ascii"),
            "path": gitmodules_path,
        }
    )

    observed_regular: set[str] = set()
    for path, mode, object_id in _stage_zero_entries(root, "upstream"):
        if mode == b"160000":
            records.append(
                {
                    "git_object_id": object_id.decode("ascii"),
                    "kind": "upstream_gitlink",
                    "path": path,
                }
            )
            continue
        if path not in UPSTREAM_REGULAR_FILE_ALLOWLIST or mode not in REGULAR_GIT_MODES:
            raise ValueError(
                f"tracked non-gitlink under upstream is not allowlisted: {path} "
                f"({mode.decode('ascii', errors='replace')})"
            )
        observed_regular.add(path)
        records.append(
            {
                "content_sha256": hashlib.sha256(
                    _blob(root, object_id, path)
                ).hexdigest(),
                "kind": "upstream_owned_blob",
                "mode": mode.decode("ascii"),
                "path": path,
            }
        )
    missing_allowlisted = UPSTREAM_REGULAR_FILE_ALLOWLIST - observed_regular
    if missing_allowlisted:
        raise ValueError(
            "required repository-owned upstream files are missing: "
            + ", ".join(sorted(missing_allowlisted))
        )

    records.sort(key=lambda record: record["path"].encode("utf-8"))
    paths = [record["path"] for record in records]
    if len(paths) != len(set(paths)):
        raise ValueError("canonical input descriptor contains duplicate paths")
    return {
        "domain": CANONICAL_INPUT_SET_DOMAIN,
        "records": records,
        "schema_version": CANONICAL_INPUT_SET_VERSION,
    }


def canonical_snapshot_digest(repo: Path | str) -> str:
    """Return SHA-256 over exact RFC 8785 JCS bytes of the input descriptor."""

    return hashlib.sha256(_jcs_bytes(canonical_snapshot_descriptor(repo))).hexdigest()


def inventory(repo: Path | str) -> SpecInventory:
    root = Path(repo).resolve()
    canonical_files, derived_outputs = _tracked_spec_files(root)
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
    controls = _canonical_control_ids(
        requirement_text,
        _read(root, "docs/evidence/traceability.csv"),
    )
    delivery_gates = _delivery_gate_ids(
        _read(root, "docs/delivery/quality-gates.md")
    )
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
        "controls": controls,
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
        "delivery_gates": delivery_gates,
        "canonical_files": canonical_files,
    }
    empty = sorted(name for name, values in categories.items() if not values)
    if empty:
        raise ValueError(f"canonical inventory categories are empty: {', '.join(empty)}")
    return SpecInventory(categories=categories, derived_outputs=derived_outputs)


def coverage(repo: Path | str, backlog: Backlog) -> dict[str, object]:
    descriptor = canonical_snapshot_descriptor(repo)
    descriptor_digest = hashlib.sha256(_jcs_bytes(descriptor)).hexdigest()
    spec = inventory(repo)
    implementation_tasks = [task for task in backlog.tasks.values() if not task.is_campaign]
    searchable = "\n".join(task_text(task) for task in implementation_tasks)
    found: set[str] = set()
    for family in (*REQUIREMENT_FAMILIES, "ACC", "CTR", "CAP"):
        found.update(_numeric_refs(searchable, family))
    found.update(_control_refs(searchable))
    for family in ("DOR", "DOD"):
        found.update(_numeric_refs(searchable, family))
    found.update(COMPONENT_RE.findall(searchable))
    found.update(INTEGRATION_RE.findall(searchable))
    found.update(_numeric_refs(searchable, "J", 2))
    found.update(_numeric_refs(searchable, "R", 2))
    for task in implementation_tasks:
        found.update(WORK_PACKAGE_LINE_RE.findall(task.section("Description")))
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
        "canonical_input_set_version": descriptor["schema_version"],
        "canonical_input_set_digest": descriptor_digest,
        "canonical_input_record_count": len(descriptor["records"]),
        "inventory_counts": {
            name: len(values) for name, values in sorted(spec.categories.items())
        },
        "derived_output_count": len(spec.derived_outputs),
        "derived_outputs": sorted(spec.derived_outputs),
        "missing_by_category": missing_by_category,
        "missing_count": sum(len(values) for values in missing_by_category.values()),
    }
