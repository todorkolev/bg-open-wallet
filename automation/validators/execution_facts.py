#!/usr/bin/env python3
"""Read-only verification of one worker/result/review/evidence fact set.

The validator deliberately has no lifecycle transitions and performs no state
writes.  It treats the current task attempt as the authority, checks every
record against the checked-in schemas, and replays the candidate relationship
from Git objects rather than trusting agent-authored path or commit claims.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence


sys.dont_write_bytecode = True
PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS = PROJECT_ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import json_schema as checked_json_schema  # noqa: E402


RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
EVIDENCE_ID_RE = re.compile(r"^BGOW-EVIDENCE-[0-9]{3,}$")
TIMESTAMP_RE = re.compile(
    r"^(?P<date>[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01]))"
    r"T(?P<time>(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?Z$"
)

# This repeats the immutable control-plane boundary intentionally: importing
# validate_automation would bind this reusable validator to that module's
# checkout-level globals.  Any changed path matching one of these scopes is
# rejected even if a malformed task attempts to claim it as owned.
PROTECTED_SCOPES = frozenset(
    {
        ".git/**",
        ".github/**",
        ".agents/**",
        ".claude/**",
        ".codex/**",
        ".gitignore",
        ".gitmodules",
        "AGENTS.md",
        "CLAUDE.md",
        "Makefile",
        "README.md",
        "automation/**",
        "backlog/**",
        "baseline/**",
        "docs/**",
        "scripts/**",
        "tools/spec_bridge/**",
        "upstream/**",
    }
)


class ExecutionFactsError(ValueError):
    """One or more fail-closed execution-fact invariants failed."""

    def __init__(self, findings: str | Sequence[str]) -> None:
        if isinstance(findings, str):
            normalized = (findings,)
        else:
            normalized = tuple(findings)
        self.findings = normalized
        super().__init__("\n".join(normalized))


@dataclass(frozen=True, slots=True)
class AttemptContext:
    run_id: str
    task_id: str
    attempt: int
    attempt_id: str
    task_contract_digest: str
    spec_snapshot_digest: str
    scope_kind: str
    scope_digest: str
    base_commit: str
    candidate_commit: str
    reviewer_role: str
    owned_paths: tuple[str, ...]
    forbidden_paths: tuple[str, ...]
    verification_commands: tuple[str, ...]
    state: str


@dataclass(frozen=True, slots=True)
class _PinnedRecord:
    path: Path
    content: bytes
    value: dict[str, Any]


def _strict_json_loads(text: str, label: str) -> object:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ExecutionFactsError(f"{label}: duplicate JSON key {key!r}")
            value[key] = item
        return value

    def reject_constant(token: str) -> object:
        raise ExecutionFactsError(f"{label}: non-finite number {token!r} is forbidden")

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ExecutionFactsError(f"{label}: invalid JSON: {exc}") from exc


def _json_snapshot(label: str, value: object) -> dict[str, Any]:
    """Detach a library input from mutable caller-owned objects."""

    try:
        encoded = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise ExecutionFactsError(f"{label}: value is not finite canonical JSON: {exc}") from exc
    parsed = _strict_json_loads(encoded, label)
    if not isinstance(parsed, dict):
        raise ExecutionFactsError(f"{label}: top-level value must be an object")
    return parsed


def _schema_validate(name: str, value: object) -> None:
    schema_path = PROJECT_ROOT / "automation/schemas" / f"{name}.schema.json"
    try:
        schema = _strict_json_loads(schema_path.read_text(encoding="utf-8"), str(schema_path))
        checked_json_schema.check_schema(schema)
        issues = checked_json_schema.validate(value, schema)
    except (OSError, checked_json_schema.SchemaError) as exc:
        raise ExecutionFactsError(f"{name}: checked-in schema is unavailable or unsupported: {exc}") from exc
    if issues:
        raise ExecutionFactsError(
            [f"{name}: {issue}" for issue in issues]
        )


def _canonical_repo_path(value: object, *, allow_dot: bool = False) -> str | None:
    if allow_dot and value == ".":
        return "."
    if not isinstance(value, str) or not value or value.startswith(("/", "~")):
        return None
    if value.endswith("/") or "\\" in value or "\x00" in value:
        return None
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return None
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None
    if any(any(token in part for token in ("*", "?", "[", "]")) for part in parts):
        return None
    return value


def _parse_scope(value: object) -> tuple[tuple[str, ...], bool] | None:
    if not isinstance(value, str) or not value or value.startswith(("/", "~")):
        return None
    if value.endswith("/") or "\\" in value or "\x00" in value:
        return None
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return None
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None
    recursive = parts[-1] == "**"
    literals = parts[:-1] if recursive else parts
    if not literals or any(
        any(token in part for token in ("*", "?", "[", "]"))
        for part in literals
    ):
        return None
    return tuple(literals), recursive


def _scope_matches_path(scope: str, path: str) -> bool:
    parsed = _parse_scope(scope)
    if parsed is None:
        return False
    prefix, recursive = parsed
    path_parts = tuple(path.split("/"))
    if recursive:
        return len(path_parts) >= len(prefix) and path_parts[: len(prefix)] == prefix
    return path_parts == prefix


def _scopes_overlap(left: str, right: str) -> bool:
    left_value = _parse_scope(left)
    right_value = _parse_scope(right)
    if left_value is None or right_value is None:
        return True
    left_parts, left_recursive = left_value
    right_parts, right_recursive = right_value
    if left_parts == right_parts:
        return True
    if left_recursive and right_parts[: len(left_parts)] == left_parts:
        return True
    if right_recursive and left_parts[: len(right_parts)] == right_parts:
        return True
    return False


def _valid_command(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and not any(ord(character) < 32 or ord(character) == 127 for character in value)
    )


def _timestamp(value: object, label: str) -> tuple[datetime, int]:
    if not isinstance(value, str):
        raise ExecutionFactsError(f"{label}: timestamp must be a UTC RFC3339 string")
    match = TIMESTAMP_RE.fullmatch(value)
    if match is None:
        raise ExecutionFactsError(f"{label}: timestamp must be canonical RFC3339 UTC")
    try:
        seconds = datetime.strptime(
            f"{match.group('date')}T{match.group('time')}",
            "%Y-%m-%dT%H:%M:%S",
        )
    except ValueError as exc:
        raise ExecutionFactsError(f"{label}: invalid calendar timestamp") from exc
    fraction = match.group("fraction") or ""
    return seconds, int(fraction.ljust(9, "0") or "0")


def _require_string_list(value: object, label: str, *, nonempty: bool = False) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or any(not isinstance(item, str) or not item for item in value)
        or len(value) != len(set(value))
        or (nonempty and not value)
    ):
        qualifier = "non-empty " if nonempty else ""
        raise ExecutionFactsError(f"{label}: must be a {qualifier}unique string list")
    return tuple(value)


def _attempt_context(task: Mapping[str, Any]) -> AttemptContext:
    if task.get("schema_version") not in {3, 4} or task.get("kind") != "task":
        raise ExecutionFactsError("task: expected a schema-version 3 or 4 task envelope")
    immutable = task.get("immutable")
    execution = task.get("execution")
    if not isinstance(immutable, Mapping) or not isinstance(execution, Mapping):
        raise ExecutionFactsError("task: immutable and execution must be objects")

    run_id = immutable.get("run_id")
    task_id = immutable.get("id")
    attempt = execution.get("attempt")
    attempt_id = execution.get("attempt_id")
    base_commit = execution.get("base_commit")
    candidate_commit = execution.get("candidate_commit")
    state = execution.get("state")
    if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
        raise ExecutionFactsError("task: invalid canonical run_id")
    if not isinstance(task_id, str) or TASK_ID_RE.fullmatch(task_id) is None:
        raise ExecutionFactsError("task: invalid canonical task id")
    if type(attempt) is not int or attempt < 1:
        raise ExecutionFactsError("task: current attempt must be a positive integer")
    expected_attempt_id = f"{run_id}/{task_id}/{attempt}"
    if attempt_id != expected_attempt_id:
        raise ExecutionFactsError(
            f"task: current attempt_id must be {expected_attempt_id}"
        )
    if not isinstance(base_commit, str) or SHA_RE.fullmatch(base_commit) is None:
        raise ExecutionFactsError("task: base_commit must be one full lowercase commit SHA")
    if not isinstance(candidate_commit, str) or SHA_RE.fullmatch(candidate_commit) is None:
        raise ExecutionFactsError("task: candidate_commit must be one full lowercase commit SHA")
    if base_commit == candidate_commit:
        raise ExecutionFactsError("task: candidate_commit must differ from base_commit")
    if state not in {"VERIFYING", "DONE"}:
        raise ExecutionFactsError(
            "task: execution facts may be checked only for the current VERIFYING or replayed DONE attempt"
        )

    digest_fields: dict[str, str] = {}
    for field in ("task_contract_digest", "spec_snapshot_digest"):
        value = immutable.get(field)
        if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
            raise ExecutionFactsError(f"task: invalid {field}")
        digest_fields[field] = value

    scope_kind = immutable.get("scope_kind")
    scope_digest = immutable.get("scope_digest")
    legacy_scope_digest = immutable.get("release_scope_digest")
    if scope_kind is None and scope_digest is None and legacy_scope_digest is not None:
        scope_kind = "RELEASE"
        scope_digest = legacy_scope_digest
    elif legacy_scope_digest is not None and scope_digest != legacy_scope_digest:
        raise ExecutionFactsError("task: legacy and generic scope digests disagree")
    if scope_kind not in {"BOOTSTRAP", "RELEASE"}:
        raise ExecutionFactsError("task: scope_kind must be BOOTSTRAP or RELEASE")
    if not isinstance(scope_digest, str) or DIGEST_RE.fullmatch(scope_digest) is None:
        raise ExecutionFactsError("task: invalid scope_digest")

    reviewer_role = immutable.get("reviewer_role")
    if reviewer_role not in {"reviewer", "security-reviewer"}:
        raise ExecutionFactsError("task: invalid reviewer_role")
    owned_paths = _require_string_list(
        immutable.get("owned_paths"), "task.immutable.owned_paths", nonempty=True
    )
    forbidden_paths = _require_string_list(
        immutable.get("forbidden_paths"), "task.immutable.forbidden_paths"
    )
    for label, scopes in (("owned_paths", owned_paths), ("forbidden_paths", forbidden_paths)):
        invalid = [scope for scope in scopes if _parse_scope(scope) is None]
        if invalid:
            raise ExecutionFactsError(f"task: invalid {label} scope(s): {', '.join(invalid)}")
    for owned in owned_paths:
        protected = sorted(
            scope for scope in PROTECTED_SCOPES if _scopes_overlap(owned, scope)
        )
        if protected:
            raise ExecutionFactsError(
                f"task: owned scope {owned!r} overlaps protected scope {protected[0]!r}"
            )

    verification_commands = _require_string_list(
        immutable.get("verification_commands"),
        "task.immutable.verification_commands",
        nonempty=True,
    )
    if any(not _valid_command(command) for command in verification_commands):
        raise ExecutionFactsError("task: verification_commands contain a non-canonical command")

    return AttemptContext(
        run_id=run_id,
        task_id=task_id,
        attempt=attempt,
        attempt_id=expected_attempt_id,
        task_contract_digest=digest_fields["task_contract_digest"],
        spec_snapshot_digest=digest_fields["spec_snapshot_digest"],
        scope_kind=scope_kind,
        scope_digest=scope_digest,
        base_commit=base_commit,
        candidate_commit=candidate_commit,
        reviewer_role=reviewer_role,
        owned_paths=owned_paths,
        forbidden_paths=forbidden_paths,
        verification_commands=verification_commands,
        state=state,
    )


def _git(root: Path, arguments: Sequence[str], *, allowed: set[int] | None = None) -> subprocess.CompletedProcess[bytes]:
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
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_LITERAL_PATHSPECS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    try:
        result = subprocess.run(
            ["git", *arguments],
            cwd=root,
            env=environment,
            check=False,
            capture_output=True,
        )
    except OSError as exc:
        raise ExecutionFactsError(f"git: cannot execute read-only query: {exc}") from exc
    accepted = {0} if allowed is None else allowed
    if result.returncode not in accepted:
        detail = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
        raise ExecutionFactsError(
            f"git {' '.join(arguments)} failed with exit {result.returncode}"
            + (f": {detail}" if detail else "")
        )
    return result


def _validate_git_root(root: Path) -> Path:
    try:
        candidate = root.resolve(strict=True)
    except OSError as exc:
        raise ExecutionFactsError(f"repository root is unavailable: {exc}") from exc
    result = _git(candidate, ["rev-parse", "--show-toplevel"])
    try:
        reported = Path(result.stdout.decode("utf-8").strip()).resolve(strict=True)
    except (UnicodeDecodeError, OSError) as exc:
        raise ExecutionFactsError("git: repository root is not a canonical UTF-8 path") from exc
    if reported != candidate:
        raise ExecutionFactsError(
            f"repository root must be the Git top level, got {candidate} (top level {reported})"
        )
    return candidate


def _require_commit(root: Path, sha: str, label: str) -> None:
    result = _git(root, ["cat-file", "-e", f"{sha}^{{commit}}"], allowed={0, 1, 128})
    if result.returncode != 0:
        raise ExecutionFactsError(f"git: {label} {sha} does not exist as a commit object")


def _changed_paths(root: Path, base: str, candidate: str) -> tuple[str, ...]:
    result = _git(
        root,
        [
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            base,
            candidate,
            "--",
        ],
    )
    raw_paths = result.stdout.split(b"\x00")
    if raw_paths and raw_paths[-1] == b"":
        raw_paths.pop()
    paths: list[str] = []
    for raw in raw_paths:
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ExecutionFactsError("git: changed path is not canonical UTF-8") from exc
        if _canonical_repo_path(path) is None:
            raise ExecutionFactsError(f"git: changed path has a forbidden form: {path!r}")
        paths.append(path)
    if len(paths) != len(set(paths)):
        raise ExecutionFactsError("git: diff returned duplicate changed paths")
    return tuple(sorted(paths))


def _tree_entries(root: Path, commit: str) -> dict[str, tuple[str, str]]:
    result = _git(root, ["ls-tree", "-rz", "--full-tree", commit])
    entries: dict[str, tuple[str, str]] = {}
    for raw in result.stdout.split(b"\x00"):
        if not raw:
            continue
        try:
            metadata, encoded_path = raw.split(b"\t", 1)
            mode, object_type, _object_id = metadata.decode("ascii").split(" ", 2)
            path = encoded_path.decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExecutionFactsError("git: malformed or non-UTF-8 tree entry") from exc
        entries[path] = (mode, object_type)
    return entries


def _validate_git_facts(root: Path, context: AttemptContext, claimed_paths: Sequence[str]) -> tuple[str, ...]:
    _require_commit(root, context.base_commit, "base_commit")
    _require_commit(root, context.candidate_commit, "candidate_commit")
    ancestry = _git(
        root,
        ["merge-base", "--is-ancestor", context.base_commit, context.candidate_commit],
        allowed={0, 1},
    )
    if ancestry.returncode != 0:
        raise ExecutionFactsError(
            "git: candidate_commit does not descend from the exact base_commit"
        )

    actual_paths = _changed_paths(root, context.base_commit, context.candidate_commit)
    if not actual_paths:
        raise ExecutionFactsError("git: candidate has no changes relative to the exact base")
    if tuple(claimed_paths) != actual_paths:
        raise ExecutionFactsError(
            "result.changed_paths does not exactly equal the sorted Git diff: "
            f"claimed={list(claimed_paths)!r}, actual={list(actual_paths)!r}"
        )

    base_entries = _tree_entries(root, context.base_commit)
    candidate_entries = _tree_entries(root, context.candidate_commit)
    violations: list[str] = []
    for path in actual_paths:
        if not any(_scope_matches_path(scope, path) for scope in context.owned_paths):
            violations.append(f"changed path is outside owned_paths: {path}")
        matched_forbidden = sorted(
            scope for scope in context.forbidden_paths if _scope_matches_path(scope, path)
        )
        if matched_forbidden:
            violations.append(
                f"changed path {path} matches forbidden scope {matched_forbidden[0]!r}"
            )
        matched_protected = sorted(
            scope for scope in PROTECTED_SCOPES if _scope_matches_path(scope, path)
        )
        if matched_protected:
            violations.append(
                f"changed path {path} matches protected scope {matched_protected[0]!r}"
            )
        for label, entries in (("base", base_entries), ("candidate", candidate_entries)):
            entry = entries.get(path)
            if entry is not None and (entry[0] == "120000" or entry[1] == "commit"):
                kind = "symlink" if entry[0] == "120000" else "gitlink"
                violations.append(f"changed path {path} is a {kind} in the {label} tree")
    if violations:
        raise ExecutionFactsError(violations)
    return actual_paths


def _binding_values(context: AttemptContext) -> dict[str, object]:
    return {
        "run_id": context.run_id,
        "task_id": context.task_id,
        "attempt": context.attempt,
        "attempt_id": context.attempt_id,
        "task_contract_digest": context.task_contract_digest,
        "spec_snapshot_digest": context.spec_snapshot_digest,
        "scope_kind": context.scope_kind,
        "scope_digest": context.scope_digest,
        "base_commit": context.base_commit,
        "candidate_commit": context.candidate_commit,
    }


def _validate_bindings(label: str, value: Mapping[str, Any], context: AttemptContext) -> None:
    findings = [
        f"{label}.{field} is not bound to the exact current attempt: "
        f"expected {expected!r}, got {value.get(field)!r}"
        for field, expected in _binding_values(context).items()
        if value.get(field) != expected
    ]
    if findings:
        raise ExecutionFactsError(findings)


def _verification_map(label: str, value: object) -> dict[str, Mapping[str, Any]]:
    if not isinstance(value, list):
        raise ExecutionFactsError(f"{label}: verification must be an array")
    by_command: dict[str, Mapping[str, Any]] = {}
    for index, entry in enumerate(value):
        if not isinstance(entry, Mapping):
            raise ExecutionFactsError(f"{label}.verification[{index}] must be an object")
        command = entry.get("command")
        if not _valid_command(command):
            raise ExecutionFactsError(
                f"{label}.verification[{index}].command is not canonical"
            )
        assert isinstance(command, str)
        if command in by_command:
            raise ExecutionFactsError(f"{label}: duplicate verification command {command!r}")
        by_command[command] = entry
    return by_command


def _validate_evidence(
    root: Path,
    evidence: Sequence[Mapping[str, Any]],
    context: AttemptContext,
) -> tuple[dict[str, Mapping[str, Any]], dict[str, tuple[datetime, int]]]:
    by_id: dict[str, Mapping[str, Any]] = {}
    completed: dict[str, tuple[datetime, int]] = {}
    for index, record in enumerate(evidence):
        _schema_validate("evidence", record)
        label = f"evidence[{index}]"
        _validate_bindings(label, record, context)
        record_id = record.get("record_id")
        if not isinstance(record_id, str) or EVIDENCE_ID_RE.fullmatch(record_id) is None:
            raise ExecutionFactsError(f"{label}: invalid evidence record_id")
        if record_id in by_id:
            raise ExecutionFactsError(f"evidence: duplicate record_id {record_id}")
        if record.get("subject_commit") != context.candidate_commit:
            raise ExecutionFactsError(
                f"{label}.subject_commit is not the exact candidate_commit"
            )
        if not _valid_command(record.get("command")):
            raise ExecutionFactsError(f"{label}.command is not canonical")
        working_directory = record.get("working_directory")
        if _canonical_repo_path(working_directory, allow_dot=True) is None:
            raise ExecutionFactsError(f"{label}.working_directory is not canonical")
        if working_directory != ".":
            assert isinstance(working_directory, str)
            tree_type = _git(
                root,
                ["cat-file", "-t", f"{context.candidate_commit}:{working_directory}"],
                allowed={0, 1, 128},
            )
            if tree_type.returncode != 0 or tree_type.stdout.strip() != b"tree":
                raise ExecutionFactsError(
                    f"{label}.working_directory is not a directory in the exact candidate tree"
                )
        for digest_field in ("stdout_digest", "stderr_digest"):
            digest = record.get(digest_field)
            if not isinstance(digest, str) or DIGEST_RE.fullmatch(digest) is None:
                raise ExecutionFactsError(f"{label}.{digest_field} is invalid")
        artifact_digest = record.get("artifact_digest")
        if artifact_digest is not None and (
            not isinstance(artifact_digest, str)
            or DIGEST_RE.fullmatch(artifact_digest) is None
        ):
            raise ExecutionFactsError(f"{label}.artifact_digest is invalid")
        started = _timestamp(record.get("started_at"), f"{label}.started_at")
        ended = _timestamp(record.get("completed_at"), f"{label}.completed_at")
        if ended < started:
            raise ExecutionFactsError(f"{label}: completed_at precedes started_at")
        by_id[record_id] = record
        completed[record_id] = ended
    if not by_id:
        raise ExecutionFactsError("evidence: at least one exact command record is required")
    return by_id, completed


def _validate_claim_evidence(
    label: str,
    claim: Mapping[str, Any],
    verification: Mapping[str, Mapping[str, Any]],
    evidence_by_id: Mapping[str, Mapping[str, Any]],
    allowed_producers: set[str],
) -> set[str]:
    evidence_ids = set(_require_string_list(claim.get("evidence"), f"{label}.evidence", nonempty=True))
    missing = sorted(evidence_ids - set(evidence_by_id))
    if missing:
        raise ExecutionFactsError(f"{label}: references missing evidence: {', '.join(missing)}")
    for command, verification_entry in verification.items():
        record_id = verification_entry.get("evidence_record_id")
        if record_id not in evidence_ids:
            raise ExecutionFactsError(
                f"{label}: verification {command!r} references evidence outside {label}.evidence"
            )
        evidence_record = evidence_by_id.get(str(record_id))
        if evidence_record is None:
            raise ExecutionFactsError(
                f"{label}: verification {command!r} references missing evidence {record_id!r}"
            )
        if evidence_record.get("command") != command:
            raise ExecutionFactsError(
                f"{label}: evidence {record_id} command differs from verification claim"
            )
        if evidence_record.get("exit_code") != verification_entry.get("exit_code"):
            raise ExecutionFactsError(
                f"{label}: evidence {record_id} exit_code differs from verification claim"
            )
        if evidence_record.get("producer") not in allowed_producers:
            raise ExecutionFactsError(
                f"{label}: evidence {record_id} has incompatible producer "
                f"{evidence_record.get('producer')!r}"
            )
    return evidence_ids


def validate_execution_facts(
    *,
    repo: Path,
    task: Mapping[str, Any],
    result: Mapping[str, Any],
    review: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Validate one exact candidate fact set without changing any state."""

    task = _json_snapshot("task", task)
    result = _json_snapshot("result", result)
    review = _json_snapshot("review", review)
    evidence = [
        _json_snapshot(f"evidence[{index}]", record)
        for index, record in enumerate(tuple(evidence))
    ]
    root = _validate_git_root(repo)
    context = _attempt_context(task)
    _schema_validate("result", result)
    _schema_validate("review", review)
    _validate_bindings("result", result, context)
    _validate_bindings("review", review, context)

    if result.get("requested_outcome") != "READY_FOR_REVIEW" or result.get("blocker") is not None:
        raise ExecutionFactsError(
            "result: a reviewed candidate requires READY_FOR_REVIEW and blocker null"
        )
    if review.get("reviewer_role") != context.reviewer_role:
        raise ExecutionFactsError("review.reviewer_role differs from the frozen task contract")
    task_verdict = task.get("execution", {}).get("review_verdict")
    if task_verdict is not None and task_verdict != review.get("verdict"):
        raise ExecutionFactsError("review.verdict differs from the recorded current-task verdict")
    if review.get("verdict") == "PASS" and review.get("findings"):
        raise ExecutionFactsError("review: PASS must not retain findings")
    if review.get("verdict") == "REWORK" and not review.get("findings"):
        raise ExecutionFactsError("review: REWORK requires at least one actionable finding")

    claimed_paths = _require_string_list(
        result.get("changed_paths"), "result.changed_paths", nonempty=True
    )
    for path in claimed_paths:
        if _canonical_repo_path(path) is None:
            raise ExecutionFactsError(f"result.changed_paths contains invalid path {path!r}")
    if tuple(sorted(claimed_paths)) != claimed_paths:
        raise ExecutionFactsError("result.changed_paths must be sorted lexicographically")
    actual_paths = _validate_git_facts(root, context, claimed_paths)

    result_verification = _verification_map("result", result.get("verification"))
    review_verification = _verification_map("review", review.get("verification"))
    required_commands = set(context.verification_commands)
    for label, verification in (
        ("result", result_verification),
        ("review", review_verification),
    ):
        missing_commands = sorted(required_commands - set(verification))
        if missing_commands:
            raise ExecutionFactsError(
                f"{label}: missing frozen verification command(s): {', '.join(missing_commands)}"
            )
    if any(entry.get("exit_code") != 0 for entry in result_verification.values()):
        raise ExecutionFactsError("result: READY_FOR_REVIEW requires every verification claim to pass")
    if review.get("verdict") == "PASS" and any(
        entry.get("exit_code") != 0 for entry in review_verification.values()
    ):
        raise ExecutionFactsError("review: PASS requires every verification claim to pass")

    evidence_by_id, evidence_completed = _validate_evidence(root, evidence, context)
    result_ids = _validate_claim_evidence(
        "result",
        result,
        result_verification,
        evidence_by_id,
        {"worker", "validator", "external-runner"},
    )
    review_ids = _validate_claim_evidence(
        "review",
        review,
        review_verification,
        evidence_by_id,
        {"reviewer", "validator", "external-runner"},
    )
    shared = sorted(result_ids & review_ids)
    if shared:
        raise ExecutionFactsError(
            "result and review must not reuse the same evidence record(s): " + ", ".join(shared)
        )
    referenced = result_ids | review_ids
    extra = sorted(set(evidence_by_id) - referenced)
    if extra:
        raise ExecutionFactsError(
            "unreferenced evidence records are not part of the exact fact set: " + ", ".join(extra)
        )

    result_created = _timestamp(result.get("created_at"), "result.created_at")
    reviewed_at = _timestamp(review.get("reviewed_at"), "review.reviewed_at")
    if reviewed_at < result_created:
        raise ExecutionFactsError("review.reviewed_at precedes result.created_at")
    if any(evidence_completed[record_id] > result_created for record_id in result_ids):
        raise ExecutionFactsError("result.created_at precedes completion of its evidence")
    if any(evidence_completed[record_id] > reviewed_at for record_id in review_ids):
        raise ExecutionFactsError("review.reviewed_at precedes completion of its evidence")

    if context.state == "DONE":
        task_evidence = set(task.get("execution", {}).get("evidence", []))
        if task_evidence != referenced:
            raise ExecutionFactsError(
                "task.execution.evidence does not exactly bind the accepted evidence records"
            )

    return {
        "status": "EXECUTION_FACTS_OK",
        "activation_authorized": False,
        "writes_performed": False,
        "command_execution_authenticated": False,
        "producer_identity_authenticated": False,
        "durable_fact_composition_authorized": False,
        "run_id": context.run_id,
        "task_id": context.task_id,
        "attempt": context.attempt,
        "attempt_id": context.attempt_id,
        "task_contract_digest": context.task_contract_digest,
        "spec_snapshot_digest": context.spec_snapshot_digest,
        "scope_kind": context.scope_kind,
        "scope_digest": context.scope_digest,
        "base_commit": context.base_commit,
        "candidate_commit": context.candidate_commit,
        "changed_paths": list(actual_paths),
        "review_verdict": review.get("verdict"),
        "evidence_record_ids": sorted(referenced),
    }


def _regular_file_bytes(root: Path, value: str) -> tuple[Path, bytes]:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = Path(os.path.abspath(candidate))
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise ExecutionFactsError(f"input escapes repository root: {candidate}") from exc
    cursor = root
    for part in relative.parts[:-1]:
        cursor /= part
        if cursor.is_symlink():
            raise ExecutionFactsError(f"input parent is a symlink: {cursor}")
    try:
        mode = candidate.lstat().st_mode
    except OSError as exc:
        raise ExecutionFactsError(f"cannot inspect input {candidate}: {exc}") from exc
    if candidate.is_symlink() or not stat.S_ISREG(mode):
        raise ExecutionFactsError(f"input is not a regular file: {candidate}")
    try:
        return candidate, candidate.read_bytes()
    except OSError as exc:
        raise ExecutionFactsError(f"cannot read input {candidate}: {exc}") from exc


def _pin_json(root: Path, value: str, *, front_matter: bool = False) -> _PinnedRecord:
    path, content = _regular_file_bytes(root, value)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExecutionFactsError(f"{path}: input is not UTF-8") from exc
    if front_matter:
        if not text.startswith("---\n") or "\n---\n" not in text[4:]:
            raise ExecutionFactsError(f"{path}: task has invalid JSON front matter")
        text = text[4:].split("\n---\n", 1)[0]
    parsed = _strict_json_loads(text, str(path))
    if not isinstance(parsed, dict):
        raise ExecutionFactsError(f"{path}: top-level value must be an object")
    return _PinnedRecord(path=path, content=content, value=parsed)


def _require_pins_unchanged(root: Path, pins: Sequence[_PinnedRecord]) -> None:
    for pin in pins:
        _path, current = _regular_file_bytes(root, str(pin.path))
        if current != pin.content:
            raise ExecutionFactsError(f"input changed during read-only validation: {pin.path}")


def validate_files(
    *,
    repo: Path,
    task_path: str,
    result_path: str,
    review_path: str,
    evidence_paths: Sequence[str],
) -> dict[str, Any]:
    """Pin file inputs, validate them, then reject any concurrent mutation."""

    root = _validate_git_root(repo)
    task = _pin_json(root, task_path, front_matter=True)
    result = _pin_json(root, result_path)
    review = _pin_json(root, review_path)
    evidence = [_pin_json(root, path) for path in evidence_paths]
    pins = [task, result, review, *evidence]
    summary = validate_execution_facts(
        repo=root,
        task=task.value,
        result=result.value,
        review=review.value,
        evidence=[record.value for record in evidence],
    )
    _require_pins_unchanged(root, pins)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only validation of one exact worker/review/evidence fact set."
    )
    parser.add_argument("--repo", default=".", help="exact Git repository top level")
    parser.add_argument("--task", required=True, help="task Markdown with JSON front matter")
    parser.add_argument("--result", required=True, help="worker result JSON")
    parser.add_argument("--review", required=True, help="review verdict JSON")
    parser.add_argument(
        "--evidence",
        action="append",
        required=True,
        help="evidence JSON; repeat for every referenced record",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary = validate_files(
            repo=Path(args.repo),
            task_path=args.task,
            result_path=args.result,
            review_path=args.review,
            evidence_paths=args.evidence,
        )
    except ExecutionFactsError as exc:
        for finding in exc.findings:
            print(f"ERROR: {finding}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
