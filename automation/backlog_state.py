#!/usr/bin/env python3
"""Read and validate the project-local Backlog.md task ledger.

Backlog.md owns task-file writes.  This module is deliberately read-only and
uses the public Markdown format so deterministic checks do not need to parse
human-oriented CLI output or import Backlog.md internals.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

from git_safe import GitError, git_bytes


TOP_LEVEL_TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}(?:\.[0-9]{2,})*$")
MILESTONE_ID_RE = re.compile(r"^m-[0-9]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CHECKBOX_RE = re.compile(r"^- \[([ xX])\](?:\s+#\d+)?\s+(.+?)\s*$", re.MULTILINE)
EXPECTED_STATUSES = ("To Do", "In Progress", "Rework", "Blocked", "Done")
EXPECTED_DEFINITION_OF_DONE = (
    "Declared verification commands pass",
    "Independent review passes for the exact candidate commit",
    "Accepted commit is integrated and recorded",
)
ACTIVE_PATTERNS = {
    "attempt": re.compile(r"^Attempt:\s*([1-9][0-9]*)\s*$", re.MULTILINE),
    "worker_branch": re.compile(r"^Worker branch:\s*(\S.*?)\s*$", re.MULTILINE),
    "verification_commands": re.compile(
        r"^Verification commands:\s*(\S.*?)\s*$", re.MULTILINE
    ),
}
EVIDENCE_PATTERNS = {
    "attempt": re.compile(r"^Attempt:\s*([1-9][0-9]*)\s*$", re.MULTILINE),
    "assigned_base": re.compile(
        r"^Assigned base:\s*`?([0-9a-f]{40})`?\s*$", re.MULTILINE
    ),
    "candidate": re.compile(r"^Candidate commit:\s*`?([0-9a-f]{40})`?\s*$", re.MULTILINE),
    "reviewed_candidate": re.compile(
        r"^Reviewed candidate:\s*`?([0-9a-f]{40})`?\s*$", re.MULTILINE
    ),
    "review_verdict": re.compile(r"^Review verdict:\s*(PASS)\s*$", re.MULTILINE),
    "verification_result": re.compile(
        r"^Verification result:\s*(PASS)\s*$", re.MULTILINE
    ),
    "integration": re.compile(r"^Integration commit:\s*`?([0-9a-f]{40})`?\s*$", re.MULTILINE),
}
FINAL_PATTERNS = {
    "reviewed_commit": re.compile(
        r"^Reviewed commit:\s*`?([0-9a-f]{40})`?\s*$", re.MULTILINE
    ),
    "specification_review": re.compile(
        r"^Specification review:\s*(PASS)\s*$", re.MULTILINE
    ),
    "repository_verification": re.compile(
        r"^Repository verification:\s*(PASS)\s*$", re.MULTILINE
    ),
    "residual_tasks": re.compile(r"^Residual tasks:\s*(0)\s*$", re.MULTILINE),
}
FIELD_LABELS = {
    "attempt": "Attempt",
    "worker_branch": "Worker branch",
    "verification_commands": "Verification commands",
    "assigned_base": "Assigned base",
    "candidate": "Candidate commit",
    "reviewed_candidate": "Reviewed candidate",
    "review_verdict": "Review verdict",
    "verification_result": "Verification result",
    "integration": "Integration commit",
    "reviewed_commit": "Reviewed commit",
    "specification_review": "Specification review",
    "repository_verification": "Repository verification",
    "residual_tasks": "Residual tasks",
}


class BacklogError(ValueError):
    """The committed task ledger cannot be interpreted safely."""


def _mask_fenced_code(text: str) -> str:
    """Preserve offsets while hiding CommonMark fenced-code contents."""

    masked: list[str] = []
    fence_character: str | None = None
    fence_length = 0
    for line in text.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        ending = line[len(content) :]
        if fence_character is None:
            opening = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", content)
            if opening is None:
                masked.append(line)
                continue
            fence_character = opening.group(1)[0]
            fence_length = len(opening.group(1))
        else:
            closing = re.fullmatch(
                rf" {{0,3}}{re.escape(fence_character)}{{{fence_length},}}[ \t]*",
                content,
            )
            if closing is not None:
                fence_character = None
                fence_length = 0
        masked.append(" " * len(content) + ending)
    return "".join(masked)


class StrictLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_mapping(loader: StrictLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise BacklogError(f"duplicate YAML key {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


@dataclass(frozen=True)
class Task:
    path: str
    metadata: dict[str, Any]
    body: str
    sections: dict[str, str]

    @property
    def id(self) -> str:
        return self.metadata["id"]

    @property
    def status(self) -> str:
        return self.metadata["status"]

    @property
    def dependencies(self) -> tuple[str, ...]:
        return tuple(self.metadata.get("dependencies", []))

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(self.metadata.get("labels", []))

    @property
    def modified_files(self) -> tuple[str, ...]:
        return tuple(self.metadata.get("modified_files", []))

    @property
    def is_campaign(self) -> bool:
        return "campaign" in self.labels

    @property
    def is_controlled_change(self) -> bool:
        return "controlled-change" in self.labels

    def section(self, name: str) -> str:
        return _mask_fenced_code(self.sections.get(name.casefold(), "")).strip()


@dataclass(frozen=True)
class Backlog:
    config: dict[str, Any]
    tasks: dict[str, Task]

    @property
    def campaign(self) -> Task | None:
        campaigns = [task for task in self.tasks.values() if task.is_campaign]
        return campaigns[0] if len(campaigns) == 1 else None


def _yaml_object(text: str, label: str) -> dict[str, Any]:
    try:
        value = yaml.load(text, Loader=StrictLoader)
    except (yaml.YAMLError, BacklogError) as exc:
        raise BacklogError(f"{label}: invalid YAML: {exc}") from exc
    if not isinstance(value, dict):
        raise BacklogError(f"{label}: expected one YAML object")
    return value


def _split_front_matter(text: str, label: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        raise BacklogError(f"{label}: missing YAML front matter")
    try:
        front, body = text[4:].split("\n---\n", 1)
    except ValueError as exc:
        raise BacklogError(f"{label}: unterminated YAML front matter") from exc
    return _yaml_object(front, label), body


def _sections(body: str, label: str) -> dict[str, str]:
    visible_body = _mask_fenced_code(body)
    headings = list(re.finditer(r"^##\s+(.+?)\s*$", visible_body, re.MULTILINE))
    result: dict[str, str] = {}
    for index, match in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        name = match.group(1).strip().casefold()
        if name in result:
            raise BacklogError(f"{label}: duplicate section {match.group(1).strip()!r}")
        result[name] = body[match.end() : end].strip()
    return result


def _git(repo: Path, *args: str) -> bytes:
    try:
        return git_bytes(repo, *args)
    except GitError as exc:
        raise BacklogError(str(exc)) from exc


def _markdown_sources(
    repo: Path, ref: str | None, directory_name: str
) -> Iterable[tuple[str, str]]:
    if ref is None:
        directory = repo / directory_name
        if not directory.exists():
            return
        if directory.is_symlink() or not directory.is_dir():
            raise BacklogError(f"{directory_name}: must be a real directory")
        for path in sorted(directory.rglob("*.md")):
            if path.is_symlink() or not path.is_file():
                raise BacklogError(f"{path.relative_to(repo)}: task must be a regular file")
            if path.parent != directory:
                raise BacklogError(
                    f"{path.relative_to(repo)}: Markdown must be directly under {directory_name}"
                )
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                raise BacklogError(f"{path.relative_to(repo)}: cannot read task: {exc}") from exc
            yield str(path.relative_to(repo)), text
        return

    raw_paths = _git(
        repo,
        "ls-tree",
        "-r",
        "-z",
        "--name-only",
        ref,
        "--",
        directory_name,
    )
    for raw_path in sorted(item for item in raw_paths.split(b"\0") if item):
        try:
            path = raw_path.decode("utf-8")
        except UnicodeError as exc:
            raise BacklogError("committed task path is not UTF-8") from exc
        if not path.endswith(".md"):
            continue
        if Path(path).parent.as_posix() != directory_name:
            raise BacklogError(f"{path}: Markdown must be directly under {directory_name}")
        raw = _git(repo, "show", f"{ref}:{path}")
        try:
            yield path, raw.decode("utf-8")
        except UnicodeError as exc:
            raise BacklogError(f"{path}: committed task is not UTF-8") from exc


def _task_sources(repo: Path, ref: str | None) -> Iterable[tuple[str, str]]:
    yield from _markdown_sources(repo, ref, "backlog/tasks")


def _outside_task_markdown(repo: Path, ref: str | None) -> list[str]:
    directories = ("backlog/drafts", "backlog/archive", "backlog/completed")
    if ref is None:
        paths: list[str] = []
        for directory_name in directories:
            directory = repo / directory_name
            if not directory.exists():
                continue
            if directory.is_symlink() or not directory.is_dir():
                raise BacklogError(f"{directory_name}: must be a real directory")
            for path in sorted(directory.rglob("*.md")):
                if path.is_symlink() or not path.is_file():
                    raise BacklogError(
                        f"{path.relative_to(repo)}: backlog Markdown must be a regular file"
                    )
                paths.append(str(path.relative_to(repo)))
        return paths
    raw = _git(repo, "ls-tree", "-r", "-z", "--name-only", ref, "--", *directories)
    paths = []
    for value in raw.split(b"\0"):
        if not value or not value.endswith(b".md"):
            continue
        try:
            paths.append(value.decode("utf-8"))
        except UnicodeError as exc:
            raise BacklogError("committed backlog path is not UTF-8") from exc
    return sorted(paths)


def _string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise BacklogError(f"{label}: expected a list of strings")
    if len(value) != len(set(value)):
        raise BacklogError(f"{label}: duplicate values are not allowed")
    return value


def _validate_relative_path(value: str, label: str) -> None:
    path = Path(value)
    if not value or path.is_absolute() or "\\" in value or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        raise BacklogError(f"{label}: expected a normalized project-relative path")


def _one_field(section: str, pattern: re.Pattern[str], path: str, name: str) -> str:
    label = FIELD_LABELS[name]
    raw_matches = re.findall(
        rf"^{re.escape(label)}:\s*(.*?)\s*$",
        section,
        re.MULTILINE,
    )
    if not raw_matches:
        raise BacklogError(f"{path}: section lacks {name}")
    if len(raw_matches) != 1:
        raise BacklogError(f"{path}: section contains duplicate {name}")
    match = pattern.fullmatch(f"{label}: {raw_matches[0]}")
    if match is None:
        raise BacklogError(f"{path}: section has invalid {name}")
    return match.group(1)


def _safe_branch(value: str) -> bool:
    if (
        len(value) > 128
        or value == "@"
        or value.startswith(("-", ".", "/"))
        or value.endswith((".", "/"))
        or ".." in value
        or "//" in value
        or "@{" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        or any(character in value for character in " ~^:?*[\\")
    ):
        return False
    return all(
        component
        and not component.startswith(".")
        and not component.endswith(".lock")
        for component in value.split("/")
    )


def _validate_task(task: Task, statuses: set[str]) -> None:
    metadata = task.metadata
    required = {"id", "title", "status", "assignee", "labels", "dependencies"}
    missing = sorted(required - set(metadata))
    if missing:
        raise BacklogError(f"{task.path}: missing fields: {', '.join(missing)}")
    if not isinstance(metadata["id"], str) or TASK_ID_RE.fullmatch(metadata["id"]) is None:
        raise BacklogError(f"{task.path}: id must match BGOW-NNN[.NN...]")
    expected_prefix = metadata["id"].lower() + " - "
    if not Path(task.path).name.lower().startswith(expected_prefix):
        raise BacklogError(f"{task.path}: filename does not match task id")
    if not isinstance(metadata["title"], str) or not metadata["title"].strip():
        raise BacklogError(f"{task.path}: title must be non-empty")
    if metadata["status"] not in statuses:
        raise BacklogError(f"{task.path}: unsupported status {metadata['status']!r}")
    _string_list(metadata["assignee"], f"{task.path}: assignee")
    labels = _string_list(metadata["labels"], f"{task.path}: labels")
    _string_list(metadata["dependencies"], f"{task.path}: dependencies")
    references = _string_list(metadata.get("references", []), f"{task.path}: references")
    modified = _string_list(
        metadata.get("modified_files", []), f"{task.path}: modified_files"
    )
    for reference in references:
        if "://" not in reference and not reference.startswith("urn:"):
            _validate_relative_path(reference.split("#", 1)[0], f"{task.path}: reference")
    for path in modified:
        _validate_relative_path(path.rstrip("/"), f"{task.path}: modified_file")

    acceptance = CHECKBOX_RE.findall(task.section("Acceptance Criteria"))
    done = CHECKBOX_RE.findall(task.section("Definition of Done"))
    if not acceptance:
        raise BacklogError(f"{task.path}: acceptance criteria are required")
    if not done:
        raise BacklogError(f"{task.path}: Definition of Done is required")
    if metadata["status"] in {"In Progress", "Rework", "Done"} and not task.section(
        "Implementation Plan"
    ):
        raise BacklogError(f"{task.path}: active task requires an implementation plan")
    if not task.is_campaign and metadata["status"] in {"In Progress", "Rework"}:
        notes = task.section("Implementation Notes")
        active = {
            name: _one_field(notes, pattern, task.path, name)
            for name, pattern in ACTIVE_PATTERNS.items()
        }
        if not _safe_branch(active["worker_branch"]):
            raise BacklogError(f"{task.path}: worker_branch is not a safe Git branch name")
    if metadata["status"] == "Done":
        if any(mark.casefold() != "x" for mark, _text in acceptance + done):
            raise BacklogError(f"{task.path}: Done task has unchecked AC or DoD items")
        summary = task.section("Final Summary")
        if task.is_campaign:
            for name, pattern in FINAL_PATTERNS.items():
                _one_field(summary, pattern, task.path, name)
        else:
            evidence: dict[str, str] = {}
            for name, pattern in EVIDENCE_PATTERNS.items():
                evidence[name] = _one_field(summary, pattern, task.path, name)
            if evidence["candidate"] != evidence["reviewed_candidate"]:
                raise BacklogError(f"{task.path}: reviewer did not bind the candidate commit")
            if evidence["candidate"] != evidence["integration"]:
                raise BacklogError(
                    f"{task.path}: integrated commit differs from the reviewed candidate"
                )
    if "campaign" in labels and metadata.get("parent_task_id"):
        raise BacklogError(f"{task.path}: campaign task cannot be a subtask")


def _validate_config(config: dict[str, Any]) -> None:
    expected = {
        "default_status": "To Do",
        "statuses": list(EXPECTED_STATUSES),
        "remote_operations": False,
        "auto_commit": False,
        "filesystem_only": False,
        "zero_padded_ids": 3,
        "bypass_git_hooks": False,
        "check_active_branches": False,
        "task_prefix": "bgow",
        "backlog_directory": "backlog",
        "definition_of_done": list(EXPECTED_DEFINITION_OF_DONE),
    }
    for name, value in expected.items():
        if config.get(name) != value:
            raise BacklogError(f"backlog.config.yml: {name} must be {value!r}")
    labels = _string_list(config.get("labels"), "backlog.config.yml: labels")
    missing_labels = sorted({"campaign", "controlled-change"} - set(labels))
    if missing_labels:
        raise BacklogError(
            "backlog.config.yml: labels must include " + ", ".join(missing_labels)
        )


def _milestones(repo: Path, ref: str | None) -> dict[str, str]:
    milestones: dict[str, str] = {}
    for path, text in _markdown_sources(repo, ref, "backlog/milestones"):
        metadata, _body = _split_front_matter(text, path)
        milestone_id = metadata.get("id")
        title = metadata.get("title")
        if not isinstance(milestone_id, str) or MILESTONE_ID_RE.fullmatch(milestone_id) is None:
            raise BacklogError(f"{path}: milestone id must match m-N")
        if not isinstance(title, str) or not title.strip():
            raise BacklogError(f"{path}: milestone title must be non-empty")
        if not Path(path).name.lower().startswith(milestone_id.lower() + " - "):
            raise BacklogError(f"{path}: filename does not match milestone id")
        if milestone_id in milestones:
            raise BacklogError(f"{path}: duplicate milestone id {milestone_id}")
        milestones[milestone_id] = path
    return milestones


def _validate_parent_graph(tasks: dict[str, Task], campaign: Task) -> None:
    parents: dict[str, str | None] = {}
    for task in tasks.values():
        parent = task.metadata.get("parent_task_id")
        if parent is not None and (
            not isinstance(parent, str) or TASK_ID_RE.fullmatch(parent) is None
        ):
            raise BacklogError(f"{task.path}: parent_task_id is malformed")
        if parent == task.id:
            raise BacklogError(f"{task.path}: task cannot parent itself")
        if parent is not None and parent not in tasks:
            raise BacklogError(f"{task.path}: unknown parent task {parent}")
        parents[task.id] = parent

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise BacklogError(f"task parent cycle includes {task_id}")
        if task_id in visited:
            return
        visiting.add(task_id)
        parent = parents[task_id]
        if parent is not None:
            visit(parent)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(tasks):
        visit(task_id)

    if TOP_LEVEL_TASK_ID_RE.fullmatch(campaign.id) is None:
        raise BacklogError("campaign task must use a top-level BGOW-NNN id")
    if parents[campaign.id] is not None:
        raise BacklogError("campaign task cannot have a parent")
    for task in tasks.values():
        if task.is_campaign:
            continue
        expected_parent = task.id.rsplit(".", 1)[0] if "." in task.id else None
        if expected_parent is None:
            raise BacklogError(f"{task.path}: non-campaign task must be nested under campaign")
        if parents[task.id] != expected_parent:
            raise BacklogError(f"{task.path}: parent_task_id does not match nested task id")
        root = task.id
        while parents[root] is not None:
            root = parents[root]  # type: ignore[assignment]
        if root != campaign.id:
            raise BacklogError(f"{task.path}: parent graph is not rooted at {campaign.id}")


def load_backlog(repo: Path | str, *, ref: str | None = None) -> Backlog:
    root = Path(repo).resolve()
    config_path = root / "backlog.config.yml"
    if ref is None:
        if config_path.is_symlink() or not config_path.is_file():
            raise BacklogError("backlog.config.yml must be a regular file")
        config = _yaml_object(config_path.read_text(encoding="utf-8"), "backlog.config.yml")
    else:
        config = _yaml_object(
            _git(root, "show", f"{ref}:backlog.config.yml").decode("utf-8"),
            "backlog.config.yml",
        )
    _validate_config(config)
    statuses = set(EXPECTED_STATUSES)

    outside = _outside_task_markdown(root, ref)
    if outside:
        raise BacklogError(
            "task/draft/archive Markdown must remain under backlog/tasks: "
            + ", ".join(outside)
        )
    milestones = _milestones(root, ref)
    if len(milestones) > 1:
        raise BacklogError("backlog must contain at most one active milestone file")

    tasks: dict[str, Task] = {}
    for path, text in _task_sources(root, ref):
        metadata, body = _split_front_matter(text, path)
        task = Task(path=path, metadata=metadata, body=body, sections=_sections(body, path))
        _validate_task(task, statuses)
        if task.id in tasks:
            raise BacklogError(f"{path}: duplicate task id {task.id}")
        tasks[task.id] = task

    known = set(tasks)
    campaigns = [task.id for task in tasks.values() if task.is_campaign]
    if tasks and len(campaigns) != 1:
        raise BacklogError("non-empty backlog must contain exactly one task labelled campaign")
    if tasks:
        campaign = tasks[campaigns[0]]
        if len(milestones) != 1:
            raise BacklogError("non-empty backlog requires exactly one active milestone file")
        milestone = campaign.metadata.get("milestone")
        if not isinstance(milestone, str) or milestone not in milestones:
            raise BacklogError("campaign task must belong to one Backlog.md milestone")
        outside_milestone = sorted(
            task.id for task in tasks.values() if task.metadata.get("milestone") != milestone
        )
        if outside_milestone:
            raise BacklogError(
                "all campaign tasks must share one milestone: " + ", ".join(outside_milestone)
            )
        _validate_parent_graph(tasks, campaign)
        active_tasks = sorted(
            task.id
            for task in tasks.values()
            if not task.is_campaign and task.status in {"In Progress", "Rework"}
        )
        if len(active_tasks) > 1:
            raise BacklogError(
                "serial workflow permits only one active implementation task: "
                + ", ".join(active_tasks)
            )
    for task in tasks.values():
        unknown = sorted(set(task.dependencies) - known)
        if unknown:
            raise BacklogError(f"{task.path}: unknown dependencies: {', '.join(unknown)}")
        if task.id in task.dependencies:
            raise BacklogError(f"{task.path}: task cannot depend on itself")

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise BacklogError(f"task dependency cycle includes {task_id}")
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in tasks[task_id].dependencies:
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(tasks):
        visit(task_id)
    return Backlog(config=config, tasks=tasks)


def task_text(task: Task) -> str:
    """Return the searchable planning contract used by coverage checks."""

    references = "\n".join(task.metadata.get("references", []))
    return f"{task.metadata['title']}\n{references}\n{_mask_fenced_code(task.body)}"
