#!/usr/bin/env python3
"""Compile a content-addressed agent input snapshot from frozen project docs."""

from __future__ import annotations

import argparse
import csv
from functools import lru_cache
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Protocol


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIRECTORY = ROOT / "tools"
if str(TOOLS_DIRECTORY) not in sys.path:
    # Keep ``python tools/spec_bridge/export_spec_snapshot.py ...`` working:
    # direct script execution does not otherwise put ``tools/`` on sys.path.
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import json_schema as checked_json_schema  # noqa: E402


SNAPSHOT_SCHEMA_PATH = ROOT / "backlog/schemas/spec-snapshot.schema.json"
QUALITY_GATES_PATH = "docs/delivery/quality-gates.md"
CAPABILITIES_PATH = "docs/architecture/capabilities.md"
RELEASE_PROFILES_PATH = "docs/architecture/release-profiles.md"
COMPONENTS_PATH = "docs/components/README.md"
INTEGRATIONS_PATH = "docs/integrations/README.md"
RISKS_PATH = "docs/governance/risks.md"
TRACEABILITY_PATH = "docs/evidence/traceability.csv"
SPEC_PATHS = {
    "work_packages": "docs/delivery/work-packages.md",
    "acceptance": "docs/requirements/acceptance-criteria.md",
    "contracts": "docs/architecture/interfaces.md",
    "questions": "docs/governance/decision-register.md",
}
REQUIREMENT_PATHS = (
    "docs/requirements/wallet.md",
    "docs/requirements/services.md",
    "docs/requirements/cross-cutting.md",
    "docs/requirements/incidents.md",
)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ATOMIC_CONTROL_ID_RE = re.compile(
    r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2,3}"
)
DISABLED_GATE_RE = re.compile(
    r"(?<![A-Z0-9-])DISABLED-GATE: (ACC-[0-9]{3})(?![A-Z0-9-])"
)
COMPONENT_SELECTORS = {
    "ALL-COMPONENTS",
    "ALL-REPOS",
    "ALL-SERVICES",
    "ALL-WRITE-PATHS",
    "KEY-BEARING-SERVICES",
    "STATEFUL-SERVICES",
    "CI",
    "RELEASE",
    "GOVERNANCE",
}
TRACEABILITY_STATUSES = {
    "NOT_ASSESSED",
    "PLANNED",
    "IMPLEMENTED",
    "VERIFIED",
    "COMPLIANT",
    "NOT_APPLICABLE",
    "DEVIATION",
}


def _strict_json_document(text: str) -> object:
    """Load one checked-in JSON document without decoder extensions."""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key: {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    return json.loads(
        text,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )


@lru_cache(maxsize=None)
def _checked_schema(path: Path) -> object:
    try:
        schema = _strict_json_document(path.read_text(encoding="utf-8"))
        checked_json_schema.check_schema(schema)
    except (OSError, ValueError, checked_json_schema.SchemaError) as exc:
        raise ValueError(f"checked-in schema {path.relative_to(ROOT)} is invalid: {exc}") from exc
    return schema


def _snapshot_schema_issues(snapshot: object) -> list[checked_json_schema.ValidationIssue]:
    """Return deterministic schema findings for the public snapshot envelope."""

    try:
        return checked_json_schema.validate(snapshot, _checked_schema(SNAPSHOT_SCHEMA_PATH))
    except checked_json_schema.SchemaError as exc:
        raise ValueError(
            f"checked-in schema {SNAPSHOT_SCHEMA_PATH.relative_to(ROOT)} is invalid: {exc}"
        ) from exc


def _raise_snapshot_schema_issues(
    issues: list[checked_json_schema.ValidationIssue],
) -> None:
    if issues:
        raise ValueError(
            "snapshot does not satisfy checked-in schema: "
            + "; ".join(str(issue) for issue in issues)
        )


class SourceReader(Protocol):
    def read_bytes(self, ref: str, path: str) -> bytes: ...

    def read_text(self, ref: str, path: str) -> str: ...

    def list_paths(self, ref: str, prefix: str) -> list[str]: ...


class GitReader:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _git_bytes(self, *args: str) -> bytes:
        # The snapshot must reflect this repository's stored object graph, not
        # caller-supplied config, repository redirects, or replacement refs.
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_CONFIG_")
            and key
            not in {
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_COMMON_DIR",
                "GIT_CONFIG",
                "GIT_CEILING_DIRECTORIES",
                "GIT_DISCOVERY_ACROSS_FILESYSTEM",
                "GIT_DIR",
                "GIT_EXEC_PATH",
                "GIT_GLOB_PATHSPECS",
                "GIT_GRAFT_FILE",
                "GIT_ICASE_PATHSPECS",
                "GIT_INDEX_FILE",
                "GIT_LITERAL_PATHSPECS",
                "GIT_NAMESPACE",
                "GIT_NOGLOB_PATHSPECS",
                "GIT_OBJECT_DIRECTORY",
                "GIT_PREFIX",
                "GIT_REPLACE_REF_BASE",
                "GIT_SHALLOW_FILE",
                "GIT_WORK_TREE",
            }
        }
        environment.update(
            {
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_GRAFT_FILE": os.devnull,
                "GIT_LITERAL_PATHSPECS": "1",
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_OPTIONAL_LOCKS": "0",
                "LC_ALL": "C",
                "LANG": "C",
            }
        )
        result = subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=False,
            capture_output=True,
            env=environment,
        )
        if result.returncode:
            detail = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
            raise ValueError(detail)
        return result.stdout

    def _git(self, *args: str) -> str:
        try:
            return self._git_bytes(*args).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Git output is not UTF-8: {exc}") from exc

    def require_commit(self, ref: str) -> None:
        if not SHA_RE.fullmatch(ref):
            raise ValueError(f"source ref must be a full lowercase commit SHA: {ref!r}")
        resolved = self._git("rev-parse", f"{ref}^{{commit}}").strip()
        if resolved != ref:
            raise ValueError(f"source ref does not resolve to itself: {ref!r}")

    def read_text(self, ref: str, path: str) -> str:
        try:
            return self.read_bytes(ref, path).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{path} is not UTF-8: {exc}") from exc

    def read_bytes(self, ref: str, path: str) -> bytes:
        safe_path = canonical_repo_path(path)
        entry = self._git("ls-tree", ref, "--", safe_path).strip()
        if not entry:
            raise ValueError(f"missing Git source path: {safe_path}")
        mode = entry.split(maxsplit=1)[0]
        if mode not in {"100644", "100755"}:
            raise ValueError(f"Git source path is not a regular file: {safe_path} ({mode})")
        return self._git_bytes("show", f"{ref}:{safe_path}")

    def list_paths(self, ref: str, prefix: str) -> list[str]:
        safe_prefix = canonical_repo_path(prefix)
        output = self._git("ls-tree", "-r", "--name-only", ref, "--", safe_prefix)
        return sorted(line for line in output.splitlines() if line)


class WorkingTreeReader:
    def __init__(self, root: Path) -> None:
        self.root = root

    def read_text(self, ref: str, path: str) -> str:
        try:
            return self.read_bytes(ref, path).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{path} is not UTF-8: {exc}") from exc

    def read_bytes(self, ref: str, path: str) -> bytes:
        del ref
        return strict_worktree_path(self.root, path).read_bytes()

    def list_paths(self, ref: str, prefix: str) -> list[str]:
        del ref
        base = strict_worktree_path(self.root, prefix, require_file=False)
        if not base.exists():
            return []
        values: list[str] = []
        for path in base.rglob("*"):
            relative = str(path.relative_to(self.root))
            if path.is_symlink():
                raise ValueError(f"working-tree source must not be a symlink: {relative}")
            if path.is_file():
                values.append(relative)
        return sorted(values)


def canonical_repo_path(value: str) -> str:
    """Return one canonical POSIX repository-relative path or fail closed."""

    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", value) is None
    ):
        raise ValueError(f"unsafe repository path: {value!r}")
    candidate = Path(value)
    if candidate.is_absolute() or value.startswith("~") or any(
        part in {"", ".", ".."} for part in candidate.parts
    ):
        raise ValueError(f"unsafe repository path: {value!r}")
    canonical = candidate.as_posix()
    if canonical != value:
        raise ValueError(f"repository path is not canonical: {value!r}")
    return canonical


def strict_worktree_path(root: Path, value: str, *, require_file: bool = True) -> Path:
    relative = canonical_repo_path(value)
    current = root.resolve()
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"working-tree source must not traverse a symlink: {relative}")
    resolved = current.resolve(strict=False)
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError(f"working-tree source escapes repository: {relative}")
    if require_file and (not current.exists() or not current.is_file()):
        raise ValueError(f"working-tree source is not a regular file: {relative}")
    return current


def canonical_digest(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def text_digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def bytes_digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def normalized_section(text: str, heading: str) -> str:
    match = re.search(rf"^## {re.escape(heading)}\s*$", text, re.MULTILINE)
    if match is None:
        raise ValueError(f"missing section: {heading}")
    next_heading = re.search(r"^##\s+", text[match.end() :], re.MULTILINE)
    end = len(text) if next_heading is None else match.end() + next_heading.start()
    return text[match.start() : end].replace("\r\n", "\n").strip() + "\n"


def anchored_ids(text: str, prefix: str, digits: int) -> list[str]:
    pattern = re.compile(
        rf'<a id="({prefix.lower()}-[0-9]{{{digits}}})"></a>\s*`?({prefix}-[0-9]{{{digits}}})`?'
    )
    values: list[str] = []
    for anchor, identifier in pattern.findall(text):
        if anchor.upper() != identifier:
            raise ValueError(f"anchor and identifier differ: {anchor!r}, {identifier!r}")
        values.append(identifier)
    if not values or len(values) != len(set(values)):
        raise ValueError(f"{prefix} definitions must be non-empty and unique")
    return sorted(values)


def contract_catalog(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        if not re.match(r'^\|\s*<a id="ctr-[0-9]{3}"></a>', line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        anchor_match = re.search(r'<a id="(ctr-[0-9]{3})"></a>', cells[0])
        identifier_match = re.search(r"\bCTR-[0-9]{3}\b", cells[0])
        if anchor_match is None or identifier_match is None or len(cells) < 2:
            raise ValueError("malformed canonical contract row")
        if anchor_match.group(1).upper() != identifier_match.group(0):
            raise ValueError("contract anchor and identifier differ")
        rows.append({"id": identifier_match.group(0), "status": cells[-1].strip("`")})
    identifiers = [row["id"] for row in rows]
    if not rows or len(identifiers) != len(set(identifiers)):
        raise ValueError("contract definitions must be non-empty and unique")
    allowed = {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"}
    unexpected = sorted({row["status"] for row in rows} - allowed)
    if unexpected:
        raise ValueError(f"unsupported contract status: {unexpected}")
    return sorted(rows, key=lambda row: row["id"])


def question_catalog(text: str) -> list[dict[str, str | None]]:
    headings = list(re.finditer(r"^## (Q-[0-9]{2})\s+—", text, re.MULTILINE))
    anchored = re.findall(
        r'<a id="(q-[0-9]{2})"></a>\s*\n\s*## (Q-[0-9]{2})\s+—',
        text,
    )
    if [anchor.upper() for anchor, _ in anchored] != [identifier for _, identifier in anchored]:
        raise ValueError("question anchor and identifier differ")
    if [identifier for _, identifier in anchored] != [heading.group(1) for heading in headings]:
        raise ValueError("every question heading must have one matching explicit anchor")
    rows: list[dict[str, str | None]] = []
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        section = text[heading.start() : end]
        status_match = re.search(r"^- \*\*Статус:\*\* (OPEN|READY|DECIDED|SUPERSEDED)\s*$", section, re.MULTILINE)
        decision_line = re.search(r"^- \*\*Decision record:\*\* (.+?)\s*$", section, re.MULTILINE)
        if status_match is None or decision_line is None:
            raise ValueError(f"question {heading.group(1)} has incomplete lifecycle metadata")
        decision_match = re.search(r"\bDEC-[0-9]{3}\b", decision_line.group(1))
        decision_id = decision_match.group(0) if decision_match else None
        status = status_match.group(1)
        if status == "DECIDED" and decision_id is None:
            raise ValueError(f"decided question {heading.group(1)} has no decision record")
        if status != "DECIDED" and decision_id is not None:
            raise ValueError(f"non-decided question {heading.group(1)} references {decision_id}")
        rows.append({"id": heading.group(1), "status": status, "decision_id": decision_id})
    identifiers = [row["id"] for row in rows]
    if not rows or len(identifiers) != len(set(identifiers)):
        raise ValueError("question definitions must be non-empty and unique")
    return sorted(rows, key=lambda row: str(row["id"]))


def markdown_cells(line: str, expected: int, label: str) -> list[str]:
    if not line.startswith("|") or not line.endswith("|"):
        raise ValueError(f"malformed {label} row")
    cells = [cell.strip() for cell in line[1:-1].split("|")]
    if len(cells) != expected:
        raise ValueError(f"{label} row must contain exactly {expected} cells")
    return cells


def plain_cell(value: str) -> str:
    value = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", value)
    return value.replace("`", "").strip()


def expanded_ids(text: str, pattern: str) -> list[str]:
    """Extract identifiers and expand same-family numeric ranges."""

    values = set(re.findall(rf"\b(?:{pattern})-[0-9]{{2,3}}\b", text))
    range_re = re.compile(
        rf"\b((?:{pattern})-([0-9]{{2,3}}))\s*[–—-]\s*`?((?:{pattern})-([0-9]{{2,3}}))\b"
    )
    for first, first_number, last, last_number in range_re.findall(text):
        first_prefix = first.rsplit("-", 1)[0]
        last_prefix = last.rsplit("-", 1)[0]
        if first_prefix != last_prefix or len(first_number) != len(last_number):
            raise ValueError(f"cross-family or mixed-width identifier range: {first}–{last}")
        start, end = int(first_number), int(last_number)
        if start > end or end - start > 999:
            raise ValueError(f"invalid identifier range: {first}–{last}")
        for number in range(start, end + 1):
            values.add(f"{first_prefix}-{number:0{len(first_number)}d}")
    return sorted(values)


def delimited_ids(
    value: str,
    separator: str,
    pattern: re.Pattern[str],
    label: str,
) -> list[str]:
    """Parse one canonical placeholder-or-ID list without losing identifiers."""

    if value in {"", "PENDING"}:
        return []
    values = value.split(separator)
    if (
        any(not pattern.fullmatch(item) for item in values)
        or values != list(dict.fromkeys(values))
    ):
        raise ValueError(f"{label} must contain unique canonical IDs separated by {separator!r}")
    return sorted(values)


def linked_path(cell: str, directory: str) -> str:
    match = re.search(r"\[[^]]+\]\(([^)#]+)(?:#[^)]+)?\)", cell)
    if match is None:
        raise ValueError(f"missing dossier link in {cell!r}")
    return canonical_repo_path(f"{directory}/{match.group(1)}")


def component_mentions(text: str, component_ids: set[str]) -> list[str]:
    matches = sorted(
        (
            (match.start(), identifier)
            for identifier in component_ids
            for match in re.finditer(rf"(?<![A-Z0-9-]){re.escape(identifier)}(?![A-Z0-9-])", text)
        ),
        key=lambda item: (item[0], item[1]),
    )
    ordered: list[str] = []
    for _, identifier in matches:
        if identifier not in ordered:
            ordered.append(identifier)
    return ordered


def source_locator(
    reader: SourceReader,
    ref: str,
    ref_alias: str,
    path: str,
    anchor: str | None,
) -> dict[str, str | None]:
    canonical = canonical_repo_path(path)
    return {
        "ref": ref_alias,
        "path": canonical,
        "anchor": anchor,
        "content_digest": bytes_digest(reader.read_bytes(ref, canonical)),
    }


def acceptance_catalog(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        if not re.match(r'^\|\s*<a id="acc-[0-9]{3}"></a>', line):
            continue
        cells = markdown_cells(line, 3, "acceptance")
        identifier_match = re.search(r"\bACC-[0-9]{3}\b", cells[0])
        if identifier_match is None:
            raise ValueError("acceptance row has no identifier")
        rows.append(
            {
                "id": identifier_match.group(0),
                "scenario": plain_cell(cells[1]),
                "expected_result": plain_cell(cells[2]),
            }
        )
    identifiers = [row["id"] for row in rows]
    if not rows or identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
        raise ValueError("acceptance definitions must be non-empty, sorted and unique")
    return rows


def component_catalog(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        if not re.match(r"^\|\s*`(?:APP|SVC|ADP|PKG|OPS)-", line):
            continue
        cells = markdown_cells(line, 7, "component")
        identifier = plain_cell(cells[0])
        dossier_path = linked_path(cells[6], "docs/components")
        rows.append(
            {
                "id": identifier,
                "kind": plain_cell(cells[2]),
                "target_path": canonical_repo_path(plain_cell(cells[3]).rstrip("/")),
                "work_package": plain_cell(cells[4]),
                "status": plain_cell(cells[5]),
                "dossier_path": dossier_path,
            }
        )
    rows.sort(key=lambda row: row["id"])
    identifiers = [row["id"] for row in rows]
    if not rows or len(identifiers) != len(set(identifiers)):
        raise ValueError("component definitions must be non-empty, sorted and unique")
    return rows


def capability_catalog(text: str, component_ids: set[str]) -> list[dict]:
    rows: list[dict] = []
    for line in text.splitlines():
        if not re.match(r'^\|\s*<a id="cap-[0-9]{3}"></a>', line):
            continue
        cells = markdown_cells(line, 5, "capability")
        identifier_match = re.search(r"\bCAP-[0-9]{3}\b", cells[0])
        if identifier_match is None:
            raise ValueError("capability row has no identifier")
        participants = component_mentions(cells[3], component_ids)
        if not participants:
            raise ValueError(f"capability {identifier_match.group(0)} has no component owner")
        references = cells[4]
        rows.append(
            {
                "id": identifier_match.group(0),
                "profile": plain_cell(cells[2]),
                "owner_component_id": participants[0],
                "collaborator_component_ids": sorted(participants[1:]),
                "requirement_ids": expanded_ids(references, "WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS"),
                "acceptance_ids": expanded_ids(references, "ACC"),
                "contract_ids": expanded_ids(references, "CTR"),
                "question_ids": expanded_ids(references, "Q"),
                "decision_ids": expanded_ids(references, "DEC"),
                "blocker_reasons": [plain_cell(references)] if re.search(r"\bOPEN\b", references) else [],
            }
        )
    rows.sort(key=lambda row: row["id"])
    identifiers = [row["id"] for row in rows]
    if not rows or len(identifiers) != len(set(identifiers)):
        raise ValueError("capability definitions must be non-empty, sorted and unique")
    return rows


def disabled_gate_ids(gate_text: str, label: str) -> list[str]:
    """Return only explicitly declared negative acceptance gates."""

    marker_count = len(
        re.findall(r"(?<![A-Z0-9-])DISABLED-GATE(?=[^A-Z0-9-]|$)", gate_text)
    )
    values = DISABLED_GATE_RE.findall(gate_text)
    if marker_count != len(values):
        raise ValueError(
            f"{label} has a malformed disabled gate; use exactly "
            "'DISABLED-GATE: ACC-###'"
        )
    if len(values) != len(set(values)):
        raise ValueError(f"{label} repeats a disabled acceptance gate")
    return sorted(values)


def release_profile_catalog(text: str, acceptance_ids: set[str]) -> list[dict]:
    rows: list[dict] = []
    for line in text.splitlines():
        if not re.match(r"^\|\s*\[`CAP-[0-9]{3}`\]", line):
            continue
        cells = markdown_cells(line, 5, "release profile")
        identifier_match = re.search(r"\bCAP-[0-9]{3}\b", cells[0])
        if identifier_match is None:
            raise ValueError("release-profile row has no capability id")
        gate_text = plain_cell(cells[3])
        pilot_state = plain_cell(cells[2])
        negative_gates = disabled_gate_ids(
            gate_text, f"release profile {identifier_match.group(0)}"
        )
        if negative_gates and pilot_state != "DISABLED":
            raise ValueError(
                f"release profile {identifier_match.group(0)} declares disabled gates "
                f"while its pilot state is {pilot_state}"
            )
        unknown_gates = set(negative_gates) - acceptance_ids
        if unknown_gates:
            raise ValueError(
                f"release profile {identifier_match.group(0)} references unknown "
                f"disabled acceptance gates: {sorted(unknown_gates)}"
            )
        rows.append(
            {
                "id": identifier_match.group(0),
                "release_profile": "PILOT",
                "target_profile": plain_cell(cells[1]),
                "pilot_state": pilot_state,
                "question_ids": expanded_ids(gate_text, "Q"),
                "decision_ids": expanded_ids(gate_text, "DEC"),
                "contract_ids": expanded_ids(gate_text, "CTR"),
                "disabled_acceptance_ids": negative_gates,
                "gate_text": gate_text,
            }
        )
    identifiers = [row["id"] for row in rows]
    if not rows or identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
        raise ValueError("release-profile definitions must be non-empty, sorted and unique")
    return rows


def integration_catalog(text: str, component_ids: set[str]) -> list[dict]:
    rows: list[dict] = []
    for line in text.splitlines():
        if not re.match(r"^\|\s*`EXT-[A-Z0-9-]+`", line):
            continue
        cells = markdown_cells(line, 4, "integration")
        identifier = plain_cell(cells[0])
        gate_text = cells[3]
        rows.append(
            {
                "id": identifier,
                "component_ids": sorted(component_mentions(cells[2], component_ids)),
                "contract_ids": expanded_ids(gate_text, "CTR"),
                "question_ids": expanded_ids(gate_text, "Q"),
                "blocker_reasons": [plain_cell(gate_text)] if re.search(r"\bOPEN\b", gate_text) else [],
                "dossier_path": linked_path(cells[1], "docs/integrations"),
            }
        )
    rows.sort(key=lambda row: row["id"])
    identifiers = [row["id"] for row in rows]
    if not rows or len(identifiers) != len(set(identifiers)):
        raise ValueError("integration definitions must be non-empty, sorted and unique")
    return rows


def risk_catalog(text: str) -> list[dict]:
    rows: list[dict] = []
    for line in text.splitlines():
        if not re.match(r'^\|\s*<a id="r-[0-9]{2}"></a>', line):
            continue
        cells = markdown_cells(line, 7, "risk")
        identifier_match = re.search(r"\bR-[0-9]{2}\b", cells[0])
        status_review = plain_cell(cells[5])
        status, _, review = status_review.partition(" · ")
        owner = plain_cell(cells[4])
        relations = " ".join(cells[1:])
        rows.append(
            {
                "id": identifier_match.group(0) if identifier_match else "",
                "status": status,
                "owner": owner,
                "review": review,
                "question_ids": expanded_ids(relations, "Q"),
                "decision_ids": expanded_ids(relations, "DEC"),
                "capability_ids": expanded_ids(relations, "CAP"),
                "blocker_reasons": (
                    ["accountable owner is UNASSIGNED"] if "UNASSIGNED" in owner else []
                ),
            }
        )
    identifiers = [row["id"] for row in rows]
    if not rows or identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
        raise ValueError("risk definitions must be non-empty, sorted and unique")
    return rows


def catalog_blockers(rows: list[dict], code: str, scope: str) -> list[dict]:
    """Project normalized catalog blocker reasons into the snapshot envelope."""

    identifiers_by_reason: dict[str, set[str]] = {}
    for row in rows:
        for reason in row["blocker_reasons"]:
            identifiers_by_reason.setdefault(reason, set()).add(row["id"])
    return sorted(
        (
            {
                "code": code,
                "scope": scope,
                "ids": sorted(identifiers),
                "detail": reason,
            }
            for reason, identifiers in identifiers_by_reason.items()
        ),
        key=lambda row: (row["code"], row["scope"], tuple(row["ids"]), row["detail"]),
    )


TRACEABILITY_FIELDS = (
    "requirement_id", "norm_class", "source_reference", "source_clause",
    "actor", "effective_from", "applicability", "interpretation",
    "component_id", "control_id", "implementation_uri", "test_id",
    "test_result_uri", "manual_evidence_uri", "owner", "legal_reviewer",
    "legal_reviewed_at", "technical_reviewer", "technical_reviewed_at",
    "reviewer", "reviewed_at", "status", "deviation_id", "notes",
)


def traceability_catalog(
    text: str,
    known_component_ids: set[str],
) -> tuple[list[dict], list[dict], list[dict]]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if tuple(reader.fieldnames or ()) != TRACEABILITY_FIELDS:
        raise ValueError("traceability CSV header differs from the canonical schema")
    records: list[dict] = []
    control_rows: dict[str, list[dict]] = {}
    pending_requirements: set[str] = set()
    for raw in reader:
        if None in raw or any(not isinstance(raw.get(field), str) for field in TRACEABILITY_FIELDS):
            raise ValueError("traceability CSV contains a malformed row")
        fields = {field: raw[field] for field in TRACEABILITY_FIELDS}
        if fields["status"] not in TRACEABILITY_STATUSES:
            raise ValueError(
                f"traceability row {fields['requirement_id']} has unsupported status {fields['status']!r}"
            )
        row_digest = canonical_digest(fields)
        component_ids = delimited_ids(
            fields["component_id"],
            ";",
            re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*"),
            f"traceability row {fields['requirement_id']} component_id",
        )
        for item in component_ids:
            if item not in known_component_ids and item not in COMPONENT_SELECTORS:
                raise ValueError(
                    f"traceability row {fields['requirement_id']} references unknown component {item}"
                )
        control_ids = delimited_ids(
            fields["control_id"],
            ";",
            ATOMIC_CONTROL_ID_RE,
            f"traceability row {fields['requirement_id']} control_id",
        )
        test_ids = delimited_ids(
            fields["test_id"],
            "/",
            re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+"),
            f"traceability row {fields['requirement_id']} test_id",
        )
        record = {
            "row_digest": row_digest,
            **fields,
            "component_ids": component_ids,
            "control_ids": control_ids,
            "test_ids": test_ids,
        }
        records.append(record)
        if not control_ids:
            pending_requirements.add(fields["requirement_id"])
        for control_id in control_ids:
            control_rows.setdefault(control_id, []).append(record)
    records.sort(key=lambda item: (item["requirement_id"], item["row_digest"]))
    if not records or len({item["row_digest"] for item in records}) != len(records):
        raise ValueError("traceability rows must be non-empty and content-unique")

    controls: list[dict] = []
    for control_id, rows in sorted(control_rows.items()):
        statuses = sorted({row["status"] for row in rows})
        controls.append(
            {
                "id": control_id,
                "parent_requirement_ids": sorted({row["requirement_id"] for row in rows}),
                "component_ids": sorted({item for row in rows for item in row["component_ids"]}),
                "acceptance_ids": sorted({item for row in rows for item in row["test_ids"] if item.startswith("ACC-")}),
                "test_ids": sorted({item for row in rows for item in row["test_ids"]}),
                "status": statuses[0] if len(statuses) == 1 else "MIXED",
                "row_digests": sorted(row["row_digest"] for row in rows),
            }
        )

    blockers: list[dict] = []
    if pending_requirements:
        blockers.append(
            {
                "code": "ATOMIC_CONTROLS_MISSING",
                "scope": "traceability",
                "ids": sorted(pending_requirements),
                "detail": "requirements with PENDING or empty control_id cannot enter autonomous implementation",
            }
        )
    unresolved = sorted(
        {row["requirement_id"] for row in records if row["status"] == "NOT_ASSESSED"}
    )
    if unresolved:
        blockers.append(
            {
                "code": "TRACEABILITY_NOT_IMPLEMENTABLE",
                "scope": "traceability",
                "ids": unresolved,
                "detail": "NOT_ASSESSED traceability rows must reach PLANNED or stronger before feature dispatch",
            }
        )
    return records, controls, blockers


DECISION_FIELDS = {
    "Decision ID": "id",
    "Question ID": "question_id",
    "Date": "date",
    "Decision owner": "owner",
    "Consulted parties": "consulted_parties",
    "Source labels (EU/BG/ARF/EUDI-TS/STANDARD/PROJECT/CONTRACT/OPEN)": "source_labels",
    "Formal norm classes and source references": "norm_references",
    "Normative references and clauses": "normative_references",
    "Decision": "decision",
    "Scope": "scope",
    "Effective milestone": "effective_milestone",
    "Evidence": "evidence",
    "Rejected alternatives": "rejected_alternatives",
    "Consequences": "consequences",
    "Required controlled-document changes": "required_changes",
    "Expiry/review date": "expiry_review_date",
}


def parse_formal_decision(identifier: str, text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for label, key in DECISION_FIELDS.items():
        matches = re.findall(rf"^{re.escape(label)}:\s*(.+?)\s*$", text, re.MULTILINE)
        if len(matches) != 1 or not matches[0].strip() or matches[0].strip() in {"—", "TBD", "TODO", "PENDING"}:
            raise ValueError(f"decision file {identifier} requires one non-placeholder {label} field")
        parsed[key] = matches[0].strip()
    if parsed["id"] != identifier:
        raise ValueError(f"decision file {identifier} does not declare its own ID")
    if not re.fullmatch(r"Q-[0-9]{2}", parsed["question_id"]):
        raise ValueError(f"decision file {identifier} has an invalid Question ID")
    return parsed


def accepted_decisions(reader: SourceReader, ref: str) -> list[dict[str, str]]:
    paths = reader.list_paths(ref, "docs/governance/decisions")
    identifiers = sorted(
        path.rsplit("/", 1)[-1].removesuffix(".md")
        for path in paths
        if re.fullmatch(r"docs/governance/decisions/DEC-[0-9]{3}\.md", path)
    )
    rows: list[dict[str, str]] = []
    for identifier in identifiers:
        text = reader.read_text(ref, f"docs/governance/decisions/{identifier}.md")
        rows.append(parse_formal_decision(identifier, text))
    return rows


def build_snapshot(
    reader: SourceReader,
    *,
    spec_ref: str,
    baseline_ref: str,
    assurance_policy_ref: str,
) -> dict:
    requirements: list[str] = []
    sources: dict[str, dict[str, str | None]] = {}

    def add_sources(
        identifiers: list[str],
        path: str,
        ref_name: str,
        ref: str,
        *,
        anchored: bool = True,
    ) -> None:
        for identifier in identifiers:
            if identifier in sources:
                raise ValueError(f"duplicate source locator for {identifier}")
            sources[identifier] = source_locator(
                reader,
                ref,
                ref_name,
                path,
                identifier.lower() if anchored else None,
            )

    for path in REQUIREMENT_PATHS:
        text = reader.read_text(spec_ref, path)
        definitions = re.findall(
            r'<a id="((?:wal|srv|inc|gov|dat|sec|sup|ops)-[0-9]{3})"></a>\s*`?((?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3})`?',
            text,
        )
        for anchor, identifier in definitions:
            if anchor.upper() != identifier:
                raise ValueError(f"requirement anchor and identifier differ in {path}")
            requirements.append(identifier)
            add_sources([identifier], path, "spec_ref", spec_ref)
    if not requirements or len(requirements) != len(set(requirements)):
        raise ValueError("requirement definitions must be non-empty and unique")

    decisions = accepted_decisions(reader, spec_ref)
    decision_ids = [row["id"] for row in decisions]
    for row in decisions:
        identifier = row["id"]
        add_sources(
            [identifier],
            f"docs/governance/decisions/{identifier}.md",
            "spec_ref",
            spec_ref,
            anchored=False,
        )
    questions = question_catalog(reader.read_text(spec_ref, SPEC_PATHS["questions"]))
    add_sources(
        [str(row["id"]) for row in questions],
        SPEC_PATHS["questions"],
        "spec_ref",
        spec_ref,
    )
    linked_decisions = sorted(
        row["decision_id"] for row in questions if row["decision_id"] is not None
    )
    if linked_decisions != decision_ids:
        raise ValueError(
            "accepted decision files must exactly match DECIDED question records: "
            f"files={decision_ids}, linked={linked_decisions}"
        )
    question_by_decision = {
        str(row["decision_id"]): str(row["id"])
        for row in questions
        if row["decision_id"] is not None
    }
    for row in decisions:
        if question_by_decision.get(row["id"]) != row["question_id"]:
            raise ValueError(
                f"decision {row['id']} Question ID differs from its DECIDED question link"
            )

    quality_text = reader.read_text(assurance_policy_ref, QUALITY_GATES_PATH)
    ready_section = normalized_section(quality_text, "Definition of Ready")
    done_section = normalized_section(quality_text, "Definition of Done")
    work_packages = anchored_ids(
        reader.read_text(spec_ref, SPEC_PATHS["work_packages"]), "WP", 2
    )
    acceptance = acceptance_catalog(reader.read_text(spec_ref, SPEC_PATHS["acceptance"]))
    contracts = contract_catalog(reader.read_text(spec_ref, SPEC_PATHS["contracts"]))
    components = component_catalog(reader.read_text(spec_ref, COMPONENTS_PATH))
    component_ids = {row["id"] for row in components}
    capabilities = capability_catalog(
        reader.read_text(spec_ref, CAPABILITIES_PATH), component_ids
    )
    release_profiles = release_profile_catalog(
        reader.read_text(spec_ref, RELEASE_PROFILES_PATH),
        {row["id"] for row in acceptance},
    )
    if [row["id"] for row in release_profiles] != [row["id"] for row in capabilities]:
        raise ValueError("release-profile capability coverage differs from capability catalog")
    integrations = integration_catalog(
        reader.read_text(spec_ref, INTEGRATIONS_PATH), component_ids
    )
    risks = risk_catalog(reader.read_text(spec_ref, RISKS_PATH))
    traceability, controls, blockers = traceability_catalog(
        reader.read_text(spec_ref, TRACEABILITY_PATH), component_ids
    )
    blockers.extend(
        catalog_blockers(integrations, "INTEGRATION_BLOCKED", "integrations")
    )
    blockers.extend(catalog_blockers(risks, "RISK_BLOCKED", "risks"))
    blockers.sort(
        key=lambda row: (row["code"], row["scope"], tuple(row["ids"]), row["detail"])
    )
    traceability_requirements = {row["requirement_id"] for row in traceability}
    if traceability_requirements != set(requirements):
        raise ValueError(
            "traceability requirement coverage differs from the requirement catalog"
        )
    ready_ids = anchored_ids(ready_section, "DOR", 3)
    done_ids = anchored_ids(done_section, "DOD", 3)
    add_sources(work_packages, SPEC_PATHS["work_packages"], "spec_ref", spec_ref)
    add_sources(
        [row["id"] for row in acceptance],
        SPEC_PATHS["acceptance"],
        "spec_ref",
        spec_ref,
    )
    add_sources(
        [row["id"] for row in contracts],
        SPEC_PATHS["contracts"],
        "spec_ref",
        spec_ref,
    )
    add_sources(
        [row["id"] for row in capabilities],
        CAPABILITIES_PATH,
        "spec_ref",
        spec_ref,
    )
    for row in components:
        add_sources(
            [row["id"]], row["dossier_path"], "spec_ref", spec_ref, anchored=False
        )
    for row in integrations:
        add_sources(
            [row["id"]], row["dossier_path"], "spec_ref", spec_ref, anchored=False
        )
    add_sources(
        [row["id"] for row in risks], RISKS_PATH, "spec_ref", spec_ref
    )
    for row in controls:
        identifier = row["id"]
        if identifier in sources:
            raise ValueError(f"duplicate source locator for {identifier}")
        sources[identifier] = source_locator(
            reader,
            spec_ref,
            "spec_ref",
            TRACEABILITY_PATH,
            "row:" + row["row_digests"][0].removeprefix("sha256:"),
        )
    add_sources(
        ready_ids + done_ids,
        QUALITY_GATES_PATH,
        "assurance_policy_ref",
        assurance_policy_ref,
    )
    baseline_artifacts = [
        {"path": path, "digest": bytes_digest(reader.read_bytes(baseline_ref, path))}
        for path in reader.list_paths(baseline_ref, "baseline")
    ]
    if not baseline_artifacts:
        raise ValueError("baseline source must contain at least one controlled artifact")

    snapshot = {
        "schema_version": 2,
        "kind": "spec-snapshot",
        "snapshot_digest": "",
        "source_refs": {
            "spec_ref": spec_ref,
            "baseline_ref": baseline_ref,
            "assurance_policy_ref": assurance_policy_ref,
        },
        "catalogs": {
            "work_packages": work_packages,
            "requirements": sorted(requirements),
            "acceptance_criteria": acceptance,
            "contracts": contracts,
            "questions": questions,
            "decisions": decisions,
            "release_profiles": release_profiles,
            "capabilities": capabilities,
            "components": components,
            "integrations": integrations,
            "risks": risks,
            "controls": controls,
            "traceability": traceability,
            "whole_release_gates": done_ids,
        },
        "blockers": blockers,
        "baseline_artifacts": baseline_artifacts,
        "sources": dict(sorted(sources.items())),
        "quality_gates": {
            "source_path": QUALITY_GATES_PATH,
            "definition_of_ready": {
                "digest": text_digest(ready_section),
                "ids": ready_ids,
            },
            "definition_of_done": {
                "digest": text_digest(done_section),
                "ids": done_ids,
            },
        },
    }
    material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    snapshot["snapshot_digest"] = canonical_digest(material)
    validate_snapshot(snapshot)
    return snapshot


def require_keys(value: object, expected: set[str], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError(f"snapshot {label} has missing or unexpected keys")
    return value


def require_sorted_ids(
    value: object,
    pattern: re.Pattern[str],
    label: str,
    *,
    allow_empty: bool = False,
) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"snapshot {label} must be a string list")
    if not allow_empty and not value:
        raise ValueError(f"snapshot {label} must not be empty")
    if value != sorted(value) or len(value) != len(set(value)):
        raise ValueError(f"snapshot {label} must be sorted and unique")
    if any(not pattern.fullmatch(item) for item in value):
        raise ValueError(f"snapshot {label} contains an invalid identifier")
    return value


def validate_snapshot(snapshot: dict) -> None:
    # Run the checked-in public contract even though the semantic checks below
    # remain deliberately more specific.  Findings are raised after those
    # checks so established domain diagnostics stay actionable.
    schema_issues = _snapshot_schema_issues(snapshot)
    expected_keys = {
        "schema_version", "kind", "snapshot_digest", "source_refs", "catalogs",
        "blockers", "baseline_artifacts", "sources", "quality_gates",
    }
    if set(snapshot) != expected_keys:
        raise ValueError("snapshot has missing or unexpected top-level keys")
    if snapshot.get("schema_version") != 2 or snapshot.get("kind") != "spec-snapshot":
        raise ValueError("snapshot schema_version/kind is invalid")
    refs = require_keys(
        snapshot.get("source_refs"),
        {"spec_ref", "baseline_ref", "assurance_policy_ref"},
        "source_refs",
    )
    if any(not isinstance(value, str) or not SHA_RE.fullmatch(value) for value in refs.values()):
        raise ValueError("snapshot source_refs must be full commit SHAs")

    catalog_keys = {
        "work_packages", "requirements", "acceptance_criteria", "contracts",
        "questions", "decisions", "release_profiles", "capabilities",
        "components", "integrations", "risks", "controls", "traceability",
        "whole_release_gates",
    }
    catalogs = require_keys(snapshot.get("catalogs"), catalog_keys, "catalogs")
    work_package_ids = set(require_sorted_ids(catalogs["work_packages"], re.compile(r"WP-[0-9]{2}"), "work_packages"))
    requirement_ids = set(require_sorted_ids(
        catalogs["requirements"],
        re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
        "requirements",
    ))

    def structured_rows(name: str, keys: set[str], pattern: str, *, allow_empty: bool = False) -> tuple[list[dict], set[str]]:
        values = catalogs[name]
        if not isinstance(values, list) or (not allow_empty and not values):
            raise ValueError(f"snapshot {name} must be {'a' if allow_empty else 'a non-empty'} list")
        identifiers: list[str] = []
        for value in values:
            row = require_keys(value, keys, f"{name} row")
            identifier = row["id"]
            if not isinstance(identifier, str) or not re.fullmatch(pattern, identifier):
                raise ValueError(f"snapshot {name} row has an invalid id")
            identifiers.append(identifier)
        if identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
            raise ValueError(f"snapshot {name} must be sorted and unique by id")
        return values, set(identifiers)

    def validate_string_list(value: object, label: str) -> list[str]:
        if not isinstance(value, list) or not all(
            isinstance(item, str) and item for item in value
        ):
            raise ValueError(f"snapshot {label} must be a non-empty-string list")
        if value != sorted(value) or len(value) != len(set(value)):
            raise ValueError(f"snapshot {label} must be sorted and unique")
        return value

    acceptance, acceptance_ids = structured_rows(
        "acceptance_criteria", {"id", "scenario", "expected_result"}, r"ACC-[0-9]{3}"
    )
    if any(
        not isinstance(row["scenario"], str)
        or not row["scenario"]
        or not isinstance(row["expected_result"], str)
        or not row["expected_result"]
        for row in acceptance
    ):
        raise ValueError("snapshot acceptance criteria must contain scenario and expected result")

    contracts, contract_ids = structured_rows("contracts", {"id", "status"}, r"CTR-[0-9]{3}")
    if any(row["status"] not in {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"} for row in contracts):
        raise ValueError("snapshot contract row has an invalid status")

    questions, question_ids = structured_rows(
        "questions", {"id", "status", "decision_id"}, r"Q-[0-9]{2}"
    )
    linked_decisions: set[str] = set()
    question_by_decision: dict[str, str] = {}
    for row in questions:
        if row["status"] not in {"OPEN", "READY", "DECIDED", "SUPERSEDED"}:
            raise ValueError("snapshot question row has an invalid status")
        decision_id = row["decision_id"]
        if (row["status"] == "DECIDED") != (decision_id is not None):
            raise ValueError("snapshot question status and decision link differ")
        if decision_id is not None:
            if not isinstance(decision_id, str) or not re.fullmatch(r"DEC-[0-9]{3}", decision_id):
                raise ValueError("snapshot question row has an invalid decision link")
            linked_decisions.add(decision_id)
            question_by_decision[decision_id] = row["id"]

    decision_keys = set(DECISION_FIELDS.values())
    decisions, decision_ids = structured_rows(
        "decisions", decision_keys, r"DEC-[0-9]{3}", allow_empty=True
    )
    if linked_decisions != decision_ids:
        raise ValueError("snapshot decisions must exactly match DECIDED question links")
    for row in decisions:
        if row["question_id"] != question_by_decision.get(row["id"]):
            raise ValueError("snapshot decision Question ID differs from question catalog")
        if any(not isinstance(row[key], str) or not row[key] for key in decision_keys):
            raise ValueError("snapshot decision row contains an empty field")

    components, component_ids = structured_rows(
        "components", {"id", "kind", "target_path", "work_package", "status", "dossier_path"},
        r"(?:APP|SVC|ADP|PKG|OPS)-[A-Z0-9-]+",
    )
    for row in components:
        if (
            not isinstance(row["kind"], str)
            or not row["kind"]
            or row["work_package"] not in work_package_ids
            or row["status"] not in {"SKELETON", "DRAFT", "REVIEWED", "BASELINED"}
        ):
            raise ValueError("snapshot component has invalid work package or status")
        if canonical_repo_path(row["target_path"]) != row["target_path"]:
            raise ValueError("snapshot component target path is invalid")
        if canonical_repo_path(row["dossier_path"]) != row["dossier_path"] or not row["dossier_path"].endswith(".md"):
            raise ValueError("snapshot component dossier path is invalid")

    relation_keys = {
        "requirement_ids": requirement_ids,
        "acceptance_ids": acceptance_ids,
        "contract_ids": contract_ids,
        "question_ids": question_ids,
    }
    relation_patterns = {
        "requirement_ids": re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
        "acceptance_ids": re.compile(r"ACC-[0-9]{3}"),
        "contract_ids": re.compile(r"CTR-[0-9]{3}"),
        "question_ids": re.compile(r"Q-[0-9]{2}"),
        "decision_ids": re.compile(r"DEC-[0-9]{3}"),
    }

    def validate_relations(row: dict, names: tuple[str, ...], label: str) -> None:
        for name in names:
            values = row[name]
            if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
                raise ValueError(f"snapshot {label} {name} must be a string list")
            if values != sorted(values) or len(values) != len(set(values)):
                raise ValueError(f"snapshot {label} {name} must be sorted and unique")
            if any(not relation_patterns[name].fullmatch(item) for item in values):
                raise ValueError(f"snapshot {label} {name} contains an invalid id")
            unknown = set(values) - relation_keys.get(name, set(values))
            if unknown:
                raise ValueError(f"snapshot {label} {name} references unknown ids: {sorted(unknown)}")

    capability_keys = {
        "id", "profile", "owner_component_id", "collaborator_component_ids",
        "requirement_ids", "acceptance_ids", "contract_ids", "question_ids",
        "decision_ids", "blocker_reasons",
    }
    capabilities, capability_ids = structured_rows("capabilities", capability_keys, r"CAP-[0-9]{3}")
    for row in capabilities:
        if row["profile"] not in {"CORE", "CONDITIONAL", "FUTURE"} or row["owner_component_id"] not in component_ids:
            raise ValueError("snapshot capability has invalid profile or owner")
        validate_relations(row, ("requirement_ids", "acceptance_ids", "contract_ids", "question_ids", "decision_ids"), f"capability {row['id']}")
        collaborators = row["collaborator_component_ids"]
        if not isinstance(collaborators, list) or collaborators != sorted(set(collaborators)) or set(collaborators) - component_ids:
            raise ValueError("snapshot capability collaborators are invalid")
        validate_string_list(
            row["blocker_reasons"], f"capability {row['id']} blocker_reasons"
        )

    profile_keys = {
        "id", "release_profile", "target_profile", "pilot_state", "question_ids",
        "decision_ids", "contract_ids", "disabled_acceptance_ids", "gate_text",
    }
    profiles, profile_ids = structured_rows("release_profiles", profile_keys, r"CAP-[0-9]{3}")
    if profile_ids != capability_ids:
        raise ValueError("snapshot release-profile coverage differs from capability catalog")
    capability_by_id = {row["id"]: row for row in capabilities}
    for row in profiles:
        if row["release_profile"] != "PILOT" or row["target_profile"] not in {"CORE", "CONDITIONAL", "FUTURE"} or row["pilot_state"] not in {"ENABLED", "CONDITIONAL", "DISABLED"}:
            raise ValueError("snapshot release-profile row has an invalid state/profile")
        capability = capability_by_id[row["id"]]
        if row["target_profile"] != capability["profile"]:
            raise ValueError("snapshot release-profile target differs from capability profile")
        validate_relations(row, ("question_ids", "decision_ids", "contract_ids"), f"release profile {row['id']}")
        disabled_acceptance_ids = require_sorted_ids(
            row["disabled_acceptance_ids"],
            re.compile(r"ACC-[0-9]{3}"),
            f"release profile {row['id']} disabled_acceptance_ids",
            allow_empty=True,
        )
        if set(disabled_acceptance_ids) - acceptance_ids:
            raise ValueError(
                "snapshot release profile references an unknown disabled acceptance gate"
            )
        if not isinstance(row["gate_text"], str) or not row["gate_text"]:
            raise ValueError("snapshot release-profile gate_text must not be empty")
        parsed_disabled_gates = disabled_gate_ids(
            row["gate_text"], f"snapshot release profile {row['id']}"
        )
        if parsed_disabled_gates != disabled_acceptance_ids:
            raise ValueError(
                "snapshot release-profile disabled_acceptance_ids differ from gate_text"
            )
        if disabled_acceptance_ids and row["pilot_state"] != "DISABLED":
            raise ValueError(
                "snapshot disabled acceptance gates require DISABLED pilot state"
            )

    integration_keys = {"id", "component_ids", "contract_ids", "question_ids", "blocker_reasons", "dossier_path"}
    integrations, integration_ids = structured_rows("integrations", integration_keys, r"EXT-[A-Z0-9-]+")
    for row in integrations:
        integration_components = validate_string_list(
            row["component_ids"], f"integration {row['id']} component_ids"
        )
        if set(integration_components) - component_ids:
            raise ValueError("snapshot integration component_ids are invalid")
        validate_relations(row, ("contract_ids", "question_ids"), f"integration {row['id']}")
        validate_string_list(
            row["blocker_reasons"], f"integration {row['id']} blocker_reasons"
        )
        if (
            canonical_repo_path(row["dossier_path"]) != row["dossier_path"]
            or not row["dossier_path"].endswith(".md")
        ):
            raise ValueError("snapshot integration dossier path is invalid")

    risk_keys = {"id", "status", "owner", "review", "question_ids", "decision_ids", "capability_ids", "blocker_reasons"}
    risks, risk_ids = structured_rows("risks", risk_keys, r"R-[0-9]{2}")
    for row in risks:
        if (
            row["status"] not in {"OPEN", "MITIGATING", "ACCEPTED", "CLOSED"}
            or not isinstance(row["owner"], str)
            or not row["owner"]
            or not isinstance(row["review"], str)
        ):
            raise ValueError("snapshot risk row has an invalid status")
        validate_relations(row, ("question_ids", "decision_ids"), f"risk {row['id']}")
        linked_capabilities = validate_string_list(
            row["capability_ids"], f"risk {row['id']} capability_ids"
        )
        if set(linked_capabilities) - capability_ids:
            raise ValueError("snapshot risk capability_ids are invalid")
        validate_string_list(row["blocker_reasons"], f"risk {row['id']} blocker_reasons")

    trace_keys = set(TRACEABILITY_FIELDS) | {"row_digest", "component_ids", "control_ids", "test_ids"}
    traceability = catalogs["traceability"]
    if not isinstance(traceability, list) or not traceability:
        raise ValueError("snapshot traceability must be a non-empty list")
    trace_digests: set[str] = set()
    ordering: list[tuple[str, str]] = []
    for row_value in traceability:
        row = require_keys(row_value, trace_keys, "traceability row")
        raw = {field: row[field] for field in TRACEABILITY_FIELDS}
        if not all(isinstance(value, str) for value in raw.values()) or row["row_digest"] != canonical_digest(raw):
            raise ValueError("snapshot traceability row digest or field type is invalid")
        if raw["requirement_id"] not in requirement_ids:
            raise ValueError("snapshot traceability references an unknown requirement")
        linked_components = validate_string_list(
            row["component_ids"],
            f"traceability {row['row_digest']} component_ids",
        )
        linked_controls = validate_string_list(
            row["control_ids"],
            f"traceability {row['row_digest']} control_ids",
        )
        linked_tests = validate_string_list(
            row["test_ids"],
            f"traceability {row['row_digest']} test_ids",
        )
        if set(linked_components) - component_ids - COMPONENT_SELECTORS:
            raise ValueError("snapshot traceability references an unknown component")
        if any(not ATOMIC_CONTROL_ID_RE.fullmatch(item) for item in linked_controls):
            raise ValueError("snapshot traceability contains an invalid control id")
        if any(
            not re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", item)
            for item in linked_tests
        ):
            raise ValueError("snapshot traceability contains an invalid test id")
        if {
            item for item in linked_tests if re.fullmatch(r"ACC-[0-9]{3}", item)
        } - acceptance_ids:
            raise ValueError("snapshot traceability references an unknown acceptance criterion")
        trace_digests.add(row["row_digest"])
        ordering.append((raw["requirement_id"], row["row_digest"]))
    if len(trace_digests) != len(traceability) or ordering != sorted(ordering):
        raise ValueError("snapshot traceability rows must be content-unique and sorted")

    control_keys = {"id", "parent_requirement_ids", "component_ids", "acceptance_ids", "test_ids", "status", "row_digests"}
    controls, control_ids = structured_rows(
        "controls",
        control_keys,
        ATOMIC_CONTROL_ID_RE.pattern,
        allow_empty=True,
    )
    for row in controls:
        parent_ids = require_sorted_ids(
            row["parent_requirement_ids"],
            re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
            f"control {row['id']} parent_requirement_ids",
        )
        control_components = require_sorted_ids(
            row["component_ids"],
            re.compile(
                r"(?:(?:APP|SVC|ADP|PKG|OPS)-[A-Z0-9-]+|"
                + "|".join(sorted(COMPONENT_SELECTORS))
                + r")"
            ),
            f"control {row['id']} component_ids",
            allow_empty=True,
        )
        control_acceptance = require_sorted_ids(
            row["acceptance_ids"],
            re.compile(r"ACC-[0-9]{3}"),
            f"control {row['id']} acceptance_ids",
            allow_empty=True,
        )
        control_tests = validate_string_list(
            row["test_ids"], f"control {row['id']} test_ids"
        )
        if any(
            not re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", item)
            for item in control_tests
        ):
            raise ValueError("snapshot control contains an invalid test id")
        row_digests = validate_string_list(
            row["row_digests"], f"control {row['id']} row_digests"
        )
        if any(not DIGEST_RE.fullmatch(item) for item in row_digests):
            raise ValueError("snapshot control contains an invalid row digest")
        if row["status"] not in TRACEABILITY_STATUSES | {"MIXED"}:
            raise ValueError("snapshot control status is invalid")
        if control_acceptance != sorted(
            item for item in control_tests if re.fullmatch(r"ACC-[0-9]{3}", item)
        ):
            raise ValueError(
                "snapshot control acceptance_ids must be the ACC subset of test_ids"
            )
        if (
            set(parent_ids) - requirement_ids
            or set(control_components) - component_ids - COMPONENT_SELECTORS
            or set(control_acceptance) - acceptance_ids
            or set(row_digests) - trace_digests
        ):
            raise ValueError("snapshot control references unknown catalog entries")
    for row in traceability:
        if set(row["control_ids"]) - control_ids:
            raise ValueError("snapshot traceability references an unknown control")

    quality_gates = require_keys(
        snapshot.get("quality_gates"),
        {"source_path", "definition_of_ready", "definition_of_done"},
        "quality_gates",
    )
    if canonical_repo_path(quality_gates["source_path"]) != quality_gates["source_path"]:
        raise ValueError("snapshot quality_gates source_path is unsafe")
    gate_sets: dict[str, list[str]] = {}
    for name, prefix in (("definition_of_ready", "DOR"), ("definition_of_done", "DOD")):
        gate = require_keys(quality_gates[name], {"digest", "ids"}, name)
        if not isinstance(gate["digest"], str) or not DIGEST_RE.fullmatch(gate["digest"]):
            raise ValueError(f"snapshot {name} digest is invalid")
        gate_sets[name] = require_sorted_ids(gate["ids"], re.compile(rf"{prefix}-[0-9]{{3}}"), name)
    if catalogs["whole_release_gates"] != gate_sets["definition_of_done"]:
        raise ValueError("snapshot whole_release_gates must equal Definition of Done IDs")

    blockers = snapshot["blockers"]
    if not isinstance(blockers, list):
        raise ValueError("snapshot blockers must be a list")
    blocker_order: list[tuple[str, str, tuple[str, ...], str]] = []
    for value in blockers:
        row = require_keys(value, {"code", "scope", "ids", "detail"}, "blocker")
        if not all(isinstance(row[key], str) and row[key] for key in ("code", "scope", "detail")):
            raise ValueError("snapshot blocker has an invalid string field")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]+", row["code"]):
            raise ValueError("snapshot blocker has an invalid code")
        if not isinstance(row["ids"], list) or row["ids"] != sorted(set(row["ids"])):
            raise ValueError("snapshot blocker ids must be sorted and unique")
        blocker_order.append((row["code"], row["scope"], tuple(row["ids"]), row["detail"]))
    if blocker_order != sorted(blocker_order):
        raise ValueError("snapshot blockers must be canonically sorted")
    expected_catalog_blockers = sorted(
        catalog_blockers(integrations, "INTEGRATION_BLOCKED", "integrations")
        + catalog_blockers(risks, "RISK_BLOCKED", "risks"),
        key=lambda row: (row["code"], row["scope"], tuple(row["ids"]), row["detail"]),
    )
    actual_catalog_blockers = [
        row
        for row in blockers
        if row["code"] in {"INTEGRATION_BLOCKED", "RISK_BLOCKED"}
    ]
    if actual_catalog_blockers != expected_catalog_blockers:
        raise ValueError(
            "snapshot top-level catalog blockers differ from integration/risk reasons"
        )

    baseline_artifacts = snapshot["baseline_artifacts"]
    if not isinstance(baseline_artifacts, list) or not baseline_artifacts:
        raise ValueError("snapshot baseline_artifacts must be a non-empty list")
    baseline_paths: list[str] = []
    for value in baseline_artifacts:
        artifact = require_keys(value, {"path", "digest"}, "baseline artifact")
        path = canonical_repo_path(artifact["path"])
        if not path.startswith("baseline/") or not DIGEST_RE.fullmatch(str(artifact["digest"])):
            raise ValueError("snapshot baseline artifact path or digest is invalid")
        baseline_paths.append(path)
    if baseline_paths != sorted(baseline_paths) or len(baseline_paths) != len(set(baseline_paths)):
        raise ValueError("snapshot baseline_artifacts must be sorted and unique by path")

    expected_source_ids = (
        work_package_ids | requirement_ids | acceptance_ids | contract_ids | question_ids |
        decision_ids | capability_ids | component_ids | integration_ids | risk_ids | control_ids |
        set(gate_sets["definition_of_ready"]) | set(gate_sets["definition_of_done"])
    )
    sources = snapshot["sources"]
    if not isinstance(sources, dict) or set(sources) != expected_source_ids or list(sources) != sorted(sources):
        raise ValueError("snapshot sources must exactly and canonically cover exported IDs")
    whole_document_ids = decision_ids | component_ids | integration_ids
    control_source_anchors = {
        row["id"]: "row:" + row["row_digests"][0].removeprefix("sha256:")
        for row in controls
    }
    for identifier, value in sources.items():
        locator = require_keys(value, {"ref", "path", "anchor", "content_digest"}, f"source {identifier}")
        if locator["ref"] not in refs:
            raise ValueError(f"snapshot source {identifier} has an unknown ref alias")
        path = canonical_repo_path(locator["path"])
        allowed_suffix = ".csv" if identifier in control_ids else ".md"
        if not path.endswith(allowed_suffix) or not DIGEST_RE.fullmatch(str(locator["content_digest"])):
            raise ValueError(f"snapshot source {identifier} path or digest is invalid")
        expected_anchor = control_source_anchors.get(
            identifier,
            None if identifier in whole_document_ids else identifier.lower(),
        )
        if locator["anchor"] != expected_anchor:
            raise ValueError(f"snapshot source {identifier} has an invalid anchor")

    digest = snapshot.get("snapshot_digest")
    material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest) or digest != canonical_digest(material):
        raise ValueError("snapshot_digest does not match canonical snapshot content")
    _raise_snapshot_schema_issues(schema_issues)


def serialized_snapshot(snapshot: dict) -> str:
    """Return the only accepted on-disk representation of a snapshot."""

    return json.dumps(snapshot, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def validate_snapshot_file(path: Path, reader: GitReader) -> dict:
    """Replay a committed snapshot from its exact Git sources.

    Structural and self-digest validation alone cannot prove provenance: an
    internally consistent JSON file can still be fabricated.  The bridge owns
    that provenance check, so every stored snapshot is rebuilt from its pinned
    commits and compared with both the parsed value and canonical bytes.
    """

    if path.is_symlink() or not path.is_file():
        raise ValueError(f"snapshot must be an existing regular non-symlink file: {path}")
    try:
        content = path.read_bytes().decode("utf-8")
        snapshot = _strict_json_document(content)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"cannot read snapshot {path}: {exc}") from exc
    if not isinstance(snapshot, dict):
        raise ValueError(f"snapshot {path} must contain a JSON object")
    validate_snapshot(snapshot)

    digest = snapshot["snapshot_digest"]
    expected_name = digest.removeprefix("sha256:") + ".json"
    if path.name != expected_name:
        raise ValueError(
            f"snapshot filename does not match its digest: {path.name!r} != {expected_name!r}"
        )

    refs = snapshot["source_refs"]
    for ref in refs.values():
        reader.require_commit(ref)
    rebuilt = build_snapshot(
        reader,
        spec_ref=refs["spec_ref"],
        baseline_ref=refs["baseline_ref"],
        assurance_policy_ref=refs["assurance_policy_ref"],
    )
    if snapshot != rebuilt:
        raise ValueError(f"snapshot {path} does not match replay from source_refs")
    if content != serialized_snapshot(rebuilt):
        raise ValueError(f"snapshot {path} is not in canonical serialized form")
    return snapshot


def write_snapshot(snapshot: dict, output_directory: Path) -> Path:
    absolute_output = output_directory.absolute()
    if absolute_output.is_relative_to(ROOT.resolve()):
        relative_output = absolute_output.relative_to(ROOT.resolve()).as_posix()
        if relative_output == ".":
            raise ValueError("snapshot output directory must not be the repository root")
        strict_worktree_path(ROOT, relative_output, require_file=False)
    if output_directory.is_symlink():
        raise ValueError(f"snapshot output directory must not be a symlink: {output_directory}")
    output_directory.mkdir(parents=True, exist_ok=True)
    filename = snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
    path = output_directory / filename
    content = serialized_snapshot(snapshot)
    if path.is_symlink():
        raise ValueError(f"refusing to write snapshot through a symlink: {path}")
    if path.exists() and path.read_bytes() != content.encode("utf-8"):
        raise ValueError(f"refusing to overwrite non-identical snapshot: {path}")
    path.write_bytes(content.encode("utf-8"))
    return path


def normalized_snapshot_digest(value: str) -> str:
    digest = value if value.startswith("sha256:") else "sha256:" + value
    if not DIGEST_RE.fullmatch(digest):
        raise ValueError("snapshot digest must be sha256:<64 lowercase hex>")
    return digest


def snapshot_path_for_digest(value: str) -> Path:
    digest = normalized_snapshot_digest(value)
    relative = f"backlog/snapshots/{digest.removeprefix('sha256:')}.json"
    return strict_worktree_path(ROOT, relative)


def normalized_markdown_fragment(text: str, anchor: str | None) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if anchor is None:
        return normalized.strip() + "\n"
    token_re = re.compile(rf'<a id="{re.escape(anchor)}"></a>')
    matches = list(token_re.finditer(normalized))
    if len(matches) != 1:
        raise ValueError(f"source anchor {anchor!r} must occur exactly once")
    match = matches[0]
    line_start = normalized.rfind("\n", 0, match.start()) + 1
    line_end = normalized.find("\n", match.end())
    if line_end == -1:
        line_end = len(normalized)
    line = normalized[line_start:line_end]
    if line.lstrip().startswith("|"):
        return line.strip() + "\n"

    following = normalized[line_end + 1 :]
    heading = re.search(r"^(#{1,6})\s+", following, re.MULTILINE)
    if heading is None:
        return normalized[line_start:].strip() + "\n"
    heading_start = line_end + 1 + heading.start()
    level = len(heading.group(1))
    heading_line_end = normalized.find("\n", heading_start)
    following_start = len(normalized) if heading_line_end == -1 else heading_line_end + 1
    later = re.search(
        rf"^#{{1,{level}}}\s+", normalized[following_start:], re.MULTILINE
    )
    fragment_end = len(normalized) if later is None else following_start + later.start()
    return normalized[line_start:fragment_end].strip() + "\n"


def resolved_identifier(snapshot: dict, identifier: str, reader: GitReader) -> dict:
    locator = snapshot["sources"].get(identifier)
    if locator is None:
        raise ValueError(f"identifier is not exported by snapshot: {identifier}")
    records: dict[str, object] = {}
    for name, values in snapshot["catalogs"].items():
        if not isinstance(values, list):
            continue
        if identifier in values:
            records[name] = identifier
            continue
        matches = [row for row in values if isinstance(row, dict) and row.get("id") == identifier]
        if matches:
            if len(matches) != 1:
                raise ValueError(f"identifier {identifier} occurs more than once in catalog {name}")
            records[name] = matches[0]

    ref = snapshot["source_refs"][locator["ref"]]
    content = reader.read_bytes(ref, locator["path"])
    if bytes_digest(content) != locator["content_digest"]:
        raise ValueError(f"source content digest mismatch for {identifier}")
    if locator["path"].endswith(".csv"):
        anchor = locator["anchor"]
        if not isinstance(anchor, str) or not anchor.startswith("row:"):
            raise ValueError(f"CSV source for {identifier} has no canonical row anchor")
        wanted = "sha256:" + anchor.removeprefix("row:")
        known_components = {row["id"] for row in snapshot["catalogs"]["components"]}
        traceability, _, _ = traceability_catalog(
            content.decode("utf-8"), known_components
        )
        matches = [row for row in traceability if row["row_digest"] == wanted]
        if len(matches) != 1:
            raise ValueError(f"CSV row anchor for {identifier} does not resolve exactly once")
        fragment: object = matches[0]
    else:
        fragment = normalized_markdown_fragment(content.decode("utf-8"), locator["anchor"])
    return {
        "id": identifier,
        "snapshot_digest": snapshot["snapshot_digest"],
        "records": dict(sorted(records.items())),
        "source": {"locator": locator, "fragment": fragment},
    }


def read_baseline_artifact(snapshot: dict, path: str, reader: GitReader) -> bytes:
    canonical = canonical_repo_path(path)
    if not canonical.startswith("baseline/"):
        raise ValueError("baseline path must be under baseline/")
    matches = [item for item in snapshot["baseline_artifacts"] if item["path"] == canonical]
    if len(matches) != 1:
        raise ValueError(f"baseline path is not exported by snapshot: {canonical}")
    content = reader.read_bytes(snapshot["source_refs"]["baseline_ref"], canonical)
    if bytes_digest(content) != matches[0]["digest"]:
        raise ValueError(f"baseline content digest mismatch: {canonical}")
    return content


def current_commit(root: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("check", help="validate working-tree sources without writing state")
    export = subparsers.add_parser("export", help="export from exact Git commits")
    export.add_argument("--spec-ref", required=True)
    export.add_argument("--baseline-ref", required=True)
    export.add_argument("--assurance-policy-ref", required=True)
    export.add_argument("--output-directory", type=Path, default=ROOT / "backlog/snapshots")
    for name, help_text in (
        ("verify", "replay and verify one canonical stored snapshot"),
        ("resolve", "resolve one identifier through a verified snapshot"),
        ("read-baseline", "read one verified baseline artifact as raw bytes"),
    ):
        command = subparsers.add_parser(name, help=help_text)
        command.add_argument("--snapshot-digest", required=True)
        if name == "resolve":
            command.add_argument("--id", required=True, dest="identifier")
        elif name == "read-baseline":
            command.add_argument("--path", required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.command == "check":
            ref = current_commit(ROOT)
            snapshot = build_snapshot(
                WorkingTreeReader(ROOT),
                spec_ref=ref,
                baseline_ref=ref,
                assurance_policy_ref=ref,
            )
            catalogs = snapshot["catalogs"]
            print(
                "Validated working-tree spec bridge: "
                f"{len(catalogs['requirements'])} requirements, "
                f"{len(catalogs['acceptance_criteria'])} acceptance criteria, "
                f"{len(catalogs['contracts'])} contracts, "
                f"{len(catalogs['work_packages'])} work packages."
            )
            return 0

        reader = GitReader(ROOT)
        if args.command in {"verify", "resolve", "read-baseline"}:
            path = snapshot_path_for_digest(args.snapshot_digest)
            snapshot = validate_snapshot_file(path, reader)
            if args.command == "verify":
                print(
                    f"Verified {path.relative_to(ROOT)} against exact source Git objects."
                )
            elif args.command == "resolve":
                print(
                    json.dumps(
                        resolved_identifier(snapshot, args.identifier, reader),
                        ensure_ascii=False,
                        sort_keys=True,
                        indent=2,
                    )
                )
            else:
                sys.stdout.buffer.write(read_baseline_artifact(snapshot, args.path, reader))
            return 0

        for ref in (args.spec_ref, args.baseline_ref, args.assurance_policy_ref):
            reader.require_commit(ref)
        snapshot = build_snapshot(
            reader,
            spec_ref=args.spec_ref,
            baseline_ref=args.baseline_ref,
            assurance_policy_ref=args.assurance_policy_ref,
        )
        path = write_snapshot(snapshot, args.output_directory)
        print(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path)
        return 0
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
