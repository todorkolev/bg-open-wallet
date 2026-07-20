#!/usr/bin/env python3
"""Compile a content-addressed agent input snapshot from frozen project docs."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Protocol


ROOT = Path(__file__).resolve().parents[2]
QUALITY_GATES_PATH = "docs/delivery/quality-gates.md"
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


class SourceReader(Protocol):
    def read_text(self, ref: str, path: str) -> str: ...

    def list_paths(self, ref: str, prefix: str) -> list[str]: ...


class GitReader:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _git(self, *args: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            raise ValueError((result.stderr or result.stdout).strip())
        return result.stdout

    def require_commit(self, ref: str) -> None:
        if not SHA_RE.fullmatch(ref):
            raise ValueError(f"source ref must be a full lowercase commit SHA: {ref!r}")
        resolved = self._git("rev-parse", f"{ref}^{{commit}}").strip()
        if resolved != ref:
            raise ValueError(f"source ref does not resolve to itself: {ref!r}")

    def read_text(self, ref: str, path: str) -> str:
        return self._git("show", f"{ref}:{path}")

    def list_paths(self, ref: str, prefix: str) -> list[str]:
        output = self._git("ls-tree", "-r", "--name-only", ref, "--", prefix)
        return sorted(line for line in output.splitlines() if line)


class WorkingTreeReader:
    def __init__(self, root: Path) -> None:
        self.root = root

    def read_text(self, ref: str, path: str) -> str:
        del ref
        return (self.root / path).read_text(encoding="utf-8")

    def list_paths(self, ref: str, prefix: str) -> list[str]:
        del ref
        base = self.root / prefix
        if not base.exists():
            return []
        return sorted(str(path.relative_to(self.root)) for path in base.rglob("*") if path.is_file())


def canonical_digest(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def text_digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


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


def accepted_decisions(reader: SourceReader, ref: str) -> list[str]:
    paths = reader.list_paths(ref, "docs/governance/decisions")
    identifiers = sorted(
        path.rsplit("/", 1)[-1].removesuffix(".md")
        for path in paths
        if re.fullmatch(r"docs/governance/decisions/DEC-[0-9]{3}\.md", path)
    )
    for identifier in identifiers:
        text = reader.read_text(ref, f"docs/governance/decisions/{identifier}.md")
        if not re.search(rf"^Decision ID:\s*{re.escape(identifier)}\s*$", text, re.MULTILINE):
            raise ValueError(f"decision file {identifier} does not declare its own ID")
    return identifiers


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
        identifiers: list[str], path: str, ref_name: str, *, anchored: bool = True
    ) -> None:
        for identifier in identifiers:
            if identifier in sources:
                raise ValueError(f"duplicate source locator for {identifier}")
            sources[identifier] = {
                "ref": ref_name,
                "path": path,
                "anchor": identifier.lower() if anchored else None,
            }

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
            add_sources([identifier], path, "spec_ref")
    if not requirements or len(requirements) != len(set(requirements)):
        raise ValueError("requirement definitions must be non-empty and unique")

    decisions = accepted_decisions(reader, spec_ref)
    for identifier in decisions:
        add_sources(
            [identifier],
            f"docs/governance/decisions/{identifier}.md",
            "spec_ref",
            anchored=False,
        )
    questions = question_catalog(reader.read_text(spec_ref, SPEC_PATHS["questions"]))
    add_sources(
        [str(row["id"]) for row in questions], SPEC_PATHS["questions"], "spec_ref"
    )
    linked_decisions = sorted(
        row["decision_id"] for row in questions if row["decision_id"] is not None
    )
    if linked_decisions != decisions:
        raise ValueError(
            "accepted decision files must exactly match DECIDED question records: "
            f"files={decisions}, linked={linked_decisions}"
        )

    quality_text = reader.read_text(assurance_policy_ref, QUALITY_GATES_PATH)
    ready_section = normalized_section(quality_text, "Definition of Ready")
    done_section = normalized_section(quality_text, "Definition of Done")
    work_packages = anchored_ids(
        reader.read_text(spec_ref, SPEC_PATHS["work_packages"]), "WP", 2
    )
    acceptance = anchored_ids(
        reader.read_text(spec_ref, SPEC_PATHS["acceptance"]), "ACC", 3
    )
    contracts = contract_catalog(reader.read_text(spec_ref, SPEC_PATHS["contracts"]))
    ready_ids = anchored_ids(ready_section, "DOR", 3)
    done_ids = anchored_ids(done_section, "DOD", 3)
    add_sources(work_packages, SPEC_PATHS["work_packages"], "spec_ref")
    add_sources(acceptance, SPEC_PATHS["acceptance"], "spec_ref")
    add_sources([row["id"] for row in contracts], SPEC_PATHS["contracts"], "spec_ref")
    add_sources(ready_ids + done_ids, QUALITY_GATES_PATH, "assurance_policy_ref")
    baseline_artifacts = [
        {"path": path, "digest": text_digest(reader.read_text(baseline_ref, path))}
        for path in reader.list_paths(baseline_ref, "baseline")
    ]
    if not baseline_artifacts:
        raise ValueError("baseline source must contain at least one controlled artifact")

    snapshot = {
        "schema_version": 1,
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
        },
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
    expected_keys = {
        "schema_version", "kind", "snapshot_digest", "source_refs", "catalogs", "baseline_artifacts", "sources", "quality_gates"
    }
    if set(snapshot) != expected_keys:
        raise ValueError("snapshot has missing or unexpected top-level keys")
    if snapshot.get("schema_version") != 1 or snapshot.get("kind") != "spec-snapshot":
        raise ValueError("snapshot schema_version/kind is invalid")
    refs = require_keys(
        snapshot.get("source_refs"),
        {"spec_ref", "baseline_ref", "assurance_policy_ref"},
        "source_refs",
    )
    if any(not isinstance(value, str) or not SHA_RE.fullmatch(value) for value in refs.values()):
        raise ValueError("snapshot source_refs must be full commit SHAs")

    catalogs = require_keys(
        snapshot.get("catalogs"),
        {"work_packages", "requirements", "acceptance_criteria", "contracts", "questions", "decisions"},
        "catalogs",
    )
    require_sorted_ids(catalogs["work_packages"], re.compile(r"WP-[0-9]{2}"), "work_packages")
    require_sorted_ids(
        catalogs["requirements"],
        re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
        "requirements",
    )
    require_sorted_ids(catalogs["acceptance_criteria"], re.compile(r"ACC-[0-9]{3}"), "acceptance_criteria")
    decisions = set(
        require_sorted_ids(
            catalogs["decisions"], re.compile(r"DEC-[0-9]{3}"), "decisions", allow_empty=True
        )
    )

    contracts = catalogs["contracts"]
    if not isinstance(contracts, list) or not contracts:
        raise ValueError("snapshot contracts must be a non-empty list")
    contract_ids: list[str] = []
    for row_value in contracts:
        row = require_keys(row_value, {"id", "status"}, "contract row")
        identifier = row["id"]
        if not isinstance(identifier, str) or not re.fullmatch(r"CTR-[0-9]{3}", identifier):
            raise ValueError("snapshot contract row has an invalid id")
        if row["status"] not in {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"}:
            raise ValueError("snapshot contract row has an invalid status")
        contract_ids.append(identifier)
    if contract_ids != sorted(contract_ids) or len(contract_ids) != len(set(contract_ids)):
        raise ValueError("snapshot contracts must be sorted and unique by id")

    questions = catalogs["questions"]
    if not isinstance(questions, list) or not questions:
        raise ValueError("snapshot questions must be a non-empty list")
    question_ids: list[str] = []
    linked_decisions: set[str] = set()
    for row_value in questions:
        row = require_keys(row_value, {"id", "status", "decision_id"}, "question row")
        identifier = row["id"]
        status = row["status"]
        decision_id = row["decision_id"]
        if not isinstance(identifier, str) or not re.fullmatch(r"Q-[0-9]{2}", identifier):
            raise ValueError("snapshot question row has an invalid id")
        if status not in {"OPEN", "READY", "DECIDED", "SUPERSEDED"}:
            raise ValueError("snapshot question row has an invalid status")
        if decision_id is not None:
            if not isinstance(decision_id, str) or not re.fullmatch(r"DEC-[0-9]{3}", decision_id):
                raise ValueError("snapshot question row has an invalid decision link")
            linked_decisions.add(decision_id)
        if (status == "DECIDED") != (decision_id is not None):
            raise ValueError("snapshot question status and decision link differ")
        question_ids.append(identifier)
    if question_ids != sorted(question_ids) or len(question_ids) != len(set(question_ids)):
        raise ValueError("snapshot questions must be sorted and unique by id")
    if linked_decisions != decisions:
        raise ValueError("snapshot decisions must exactly match DECIDED question links")

    baseline_artifacts = snapshot.get("baseline_artifacts")
    if not isinstance(baseline_artifacts, list) or not baseline_artifacts:
        raise ValueError("snapshot baseline_artifacts must be a non-empty list")
    baseline_paths: list[str] = []
    for artifact_value in baseline_artifacts:
        artifact = require_keys(artifact_value, {"path", "digest"}, "baseline artifact")
        artifact_path = artifact["path"]
        if (
            not isinstance(artifact_path, str)
            or not artifact_path.startswith("baseline/")
            or ".." in Path(artifact_path).parts
        ):
            raise ValueError("snapshot baseline artifact has an unsafe path")
        if not isinstance(artifact["digest"], str) or not DIGEST_RE.fullmatch(artifact["digest"]):
            raise ValueError("snapshot baseline artifact digest is invalid")
        baseline_paths.append(artifact_path)
    if baseline_paths != sorted(baseline_paths) or len(baseline_paths) != len(set(baseline_paths)):
        raise ValueError("snapshot baseline_artifacts must be sorted and unique by path")

    quality_gates = require_keys(
        snapshot.get("quality_gates"),
        {"source_path", "definition_of_ready", "definition_of_done"},
        "quality_gates",
    )
    source_path = quality_gates["source_path"]
    if not isinstance(source_path, str) or not source_path or source_path.startswith(("/", "~")) or ".." in Path(source_path).parts:
        raise ValueError("snapshot quality_gates source_path is unsafe")
    for name, prefix in (("definition_of_ready", "DOR"), ("definition_of_done", "DOD")):
        gate = require_keys(quality_gates[name], {"digest", "ids"}, name)
        if not isinstance(gate["digest"], str) or not DIGEST_RE.fullmatch(gate["digest"]):
            raise ValueError(f"snapshot {name} digest is invalid")
        require_sorted_ids(gate["ids"], re.compile(rf"{prefix}-[0-9]{{3}}"), name)

    expected_source_ids = (
        set(catalogs["work_packages"])
        | set(catalogs["requirements"])
        | set(catalogs["acceptance_criteria"])
        | set(contract_ids)
        | set(question_ids)
        | decisions
        | set(quality_gates["definition_of_ready"]["ids"])
        | set(quality_gates["definition_of_done"]["ids"])
    )
    sources = snapshot.get("sources")
    if not isinstance(sources, dict) or set(sources) != expected_source_ids:
        raise ValueError("snapshot sources must exactly cover every catalog and quality-gate id")
    if list(sources) != sorted(sources):
        raise ValueError("snapshot sources must be sorted by identifier")
    for identifier, locator_value in sources.items():
        locator = require_keys(locator_value, {"ref", "path", "anchor"}, f"source {identifier}")
        if locator["ref"] not in refs:
            raise ValueError(f"snapshot source {identifier} has an unknown ref alias")
        source_path = locator["path"]
        if (
            not isinstance(source_path, str)
            or not source_path.endswith(".md")
            or source_path.startswith(("/", "~"))
            or ".." in Path(source_path).parts
        ):
            raise ValueError(f"snapshot source {identifier} has an unsafe path")
        expected_anchor = None if identifier.startswith("DEC-") else identifier.lower()
        if locator["anchor"] != expected_anchor:
            raise ValueError(f"snapshot source {identifier} has an invalid anchor")

    digest = snapshot.get("snapshot_digest")
    material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest) or digest != canonical_digest(material):
        raise ValueError("snapshot_digest does not match canonical snapshot content")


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

    try:
        content = path.read_text(encoding="utf-8")
        snapshot = json.loads(content)
    except (OSError, json.JSONDecodeError) as exc:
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
    output_directory.mkdir(parents=True, exist_ok=True)
    filename = snapshot["snapshot_digest"].removeprefix("sha256:") + ".json"
    path = output_directory / filename
    content = serialized_snapshot(snapshot)
    if path.exists() and path.read_text(encoding="utf-8") != content:
        raise ValueError(f"refusing to overwrite non-identical snapshot: {path}")
    path.write_text(content, encoding="utf-8")
    return path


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
