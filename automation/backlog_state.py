#!/usr/bin/env python3
"""Read and validate the project-local Backlog.md task ledger.

Backlog.md owns task-file writes.  This module is deliberately read-only and
uses the public Markdown format so deterministic checks do not need to parse
human-oriented CLI output or import Backlog.md internals.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import re
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Protocol

import yaml

from git_safe import GitError, git_bytes


TOP_LEVEL_TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}(?:\.[0-9]{2,})*$")
MILESTONE_ID_RE = re.compile(r"^m-[0-9]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CHECKBOX_RE = re.compile(r"^- \[([ xX])\](?:\s+#\d+)?\s+(.+?)\s*$", re.MULTILINE)
NUMBERED_AC_RE = re.compile(r"^- \[([ xX])\]\s+#([1-9][0-9]*)\s+(.+?)\s*$", re.MULTILINE)
DEFERRED_DEMO_AC_RE = re.compile(
    r"^Deferred human-demo ACs:\s*((?:#[1-9][0-9]*(?:, #[1-9][0-9]*)*))\s*$",
    re.MULTILINE,
)
DEMO_EVIDENCE_RE = re.compile(
    r"^Demo evidence:\s+#([1-9][0-9]*) PASS (\S+)\s*$", re.MULTILINE
)
DEFERRED_DEMO_LABEL_RE = re.compile(r"^Deferred human-demo ACs:", re.MULTILINE)
DEMO_EVIDENCE_LABEL_RE = re.compile(r"^Demo evidence:", re.MULTILINE)
IAM_DEFERRAL_ROW_RE = re.compile(
    r"^IAM deferral (?P<kind>staging|settlement): urn:sha256:"
    r"(?P<digest>[0-9a-f]{64}) (?P<payload>\{.*\})$"
)
IAM_DEFERRAL_MEMBERS = frozenset(
    {
        "schema",
        "owner_task",
        "reviewed_candidate",
        "artefact_needed",
        "conditions",
        "evidence",
        "result",
    }
)
IAM_DEFERRAL_SCHEMA = "bgow.iam-deferral-settlement.v1"
HUMAN_DEMO_ACTION_RE = re.compile(
    r"\b(?:(?:a|an|one|the|each)\s+human"
    r"(?:\s+and\s+(?:(?:a|an|the)\s+)?(?:independent\s+)?reviewer)?(?:\s*,\s*[^,;.:()]{1,100},)?\s+"
    r"(?:executes?|performs?|demonstrates?|confirms?|observes?|runs?|completes?|"
    r"brings?|obtains?|presents?|browses?|follows?|installs?|activates?|reads?|"
    r"repeats?|verifies?|checks?|uses?|records?|exercises?|inspects?)"
    r"|(?:executed|performed|demonstrated|confirmed|observed|run|completed|followed)\s+"
    r"by\s+(?:a|an|one|the)\s+human|human[- ]facing\s+demonstration)\b",
    re.IGNORECASE,
)
HUMAN_DEMO_CONTEXT_RE = re.compile(
    r"\b(?:demo|demonstrat\w*|walkthrough|human[- ]visible)\b", re.IGNORECASE
)
SECTION_BOUNDARY_RE = re.compile(
    r"^<!-- SECTION:[A-Z0-9_-]+:(?:BEGIN|END) -->\s*$",
    re.MULTILINE,
)
FOUNDATION_GATE_RE = re.compile(r"^Foundation gate:\s*(\S.*?)\s*$", re.MULTILINE)
FOUNDATION_GATES = ("G1", "B10", "G2")
WORK_PACKAGE_RE = re.compile(r"^Work package:\s*(\S.*?)\s*$", re.MULTILINE)
RELEASE_GATE_RE = re.compile(r"^Release gate:\s*(\S.*?)\s*$", re.MULTILINE)
EVIDENCE_GATE_RE = re.compile(r"^Evidence gate:\s*(\S.*?)\s*$", re.MULTILINE)
WORK_PACKAGES = (
    "WP-00",
    "WP-10",
    "WP-20",
    "WP-21",
    "WP-30",
    "WP-40",
    "WP-50",
    "WP-60",
    "WP-70",
    "WP-80",
    "WP-90",
    "WP-99",
)
FOUNDATION_GATE_WORK_PACKAGES = {"G1": "WP-00", "B10": "WP-10", "G2": "WP-00"}
FEATURE_WORK_PACKAGES = frozenset(WORK_PACKAGES) - {"WP-00", "WP-10"}
FEATURE_LABEL = "feature"
IMPLEMENTATION_EVIDENCE_INDEX_PATHS = (
    "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json",
    "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.dsse.json",
    "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-release-binding.dsse.json",
)
FINAL_REVIEW_ARTIFACT_PATHS = (
    "docs/evidence/artifacts/synthetic-e2e-v1/real-teardown-observation.json",
    "docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json",
)
STATE_FORBIDDEN_SCOPES = (
    ".git",
    ".gitmodules",
    "upstream",
    "backlog/tasks",
    "backlog/milestones",
    "backlog/drafts",
    "backlog/archive",
    "backlog/completed",
)
WORKER_FORBIDDEN_SCOPES = (
    ".agents",
    ".codex",
    ".claude",
    "AGENTS.md",
    "CLAUDE.md",
    "backlog.config.yml",
    "automation",
    "backlog",
    "baseline",
    "docs",
)
CONTROLLED_CHANGE_ALLOWED_SCOPES = (
    ".agents",
    ".codex",
    ".claude",
    "AGENTS.md",
    "CLAUDE.md",
    "automation",
    "backlog.config.yml",
    "backlog/README.md",
    "docs/evidence/artifacts",
    "docs/threat-models",
    "docs/data-inventories",
)
EXPECTED_STATUSES = ("To Do", "In Progress", "Rework", "Blocked", "Demo Pending", "Done")
LEGACY_STATUSES = ("To Do", "In Progress", "Rework", "Blocked", "Done")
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


BOOKKEEPING_CODES = frozenset(
    {
        "CHECKPOINT_SCOPE_WIDENED",
        "CHECKPOINT_REFERENCE_CORRECTED",
        "CHECKPOINT_CRITERIA_APPENDED",
        "CHECKPOINT_PREDECESSOR_DONE",
        "CHECKPOINT_ATTEMPT_UNDERCOUNT",
        "ATTEMPT_LINE_DUPLICATED",
        "DONE_CHECKBOX_LAG",
        "DEPENDENCY_DECLARED_EARLY",
        "FEATURE_LABEL_ADDED_LATER",
        "DONE_STATE_COMMIT_SHAPE",
        "DONE_RECORD_SUPERSEDED",
        "DONE_STATE_SWEEP",
    }
)
"""Failure codes a recorded bookkeeping correction may answer.

Membership here is necessary but not sufficient, twice over. A check is answerable
only when its own ``raise`` site passes one of these codes, so a check that passes
no code can never be answered and a check added later is protected without anyone
remembering to exclude it. And a record is honoured only when the failure it names
also fits that code's shape predicate in ``ledger_errata`` -- an appended criterion
rather than a rewritten one, a widened scope rather than a narrowed one, a
predecessor that was Done rather than anything else. Nothing that binds a
candidate, a reviewer or an integration commit to its evidence appears here.
"""


class BacklogError(ValueError):
    """The committed task ledger cannot be interpreted safely.

    ``code`` opts a failure in to being answerable by a recorded correction, and
    defaults to ``None`` so every check is fatal unless its author says otherwise.
    ``task`` and ``commit`` identify which task state, at which commit, is
    defective -- not which replay happened to surface it. ``context`` carries the
    facts a shape predicate needs to confirm the defect is the narrow bookkeeping
    form the code names.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        task: str | None = None,
        commit: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if code is not None and code not in BOOKKEEPING_CODES:
            raise ValueError(f"unknown bookkeeping code: {code}")
        self.code = code
        self.task = task
        self.commit = commit
        self.context: dict[str, Any] = dict(context or {})

    def unanswered(self) -> "BacklogError":
        """The same failure, naming the code and commit a correction would have to cite.

        A coded failure that no record answers must say so by task, code and commit,
        so a deleted or wrong record fails naming exactly what is missing.
        """

        if self.code is None:
            return self
        message = f"{self} [unanswered {self.code} for {self.task or 'unknown task'} at {self.commit}]"
        return BacklogError(message, code=self.code, task=self.task, commit=self.commit, context=self.context)


class CorrectionSink(Protocol):
    def observe(self, error: BacklogError) -> bool: ...


_CORRECTIONS: contextvars.ContextVar[CorrectionSink | None] = contextvars.ContextVar(
    "ledger_corrections", default=None
)
_CURRENT_REF: contextvars.ContextVar[str] = contextvars.ContextVar(
    "ledger_ref", default="HEAD"
)


@contextmanager
def at_ref(ref: str) -> Iterator[None]:
    """Bind coded failures raised inside to the commit they describe."""

    token = _CURRENT_REF.set(ref)
    try:
        yield
    finally:
        _CURRENT_REF.reset(token)


@contextmanager
def corrections(sink: CorrectionSink | None) -> Iterator[None]:
    """Make a correction record available to ``record_or_raise``."""

    token = _CORRECTIONS.set(sink)
    try:
        yield
    finally:
        _CORRECTIONS.reset(token)


def record_or_raise(error: BacklogError) -> None:
    """Let an active correction record answer this exact coded failure, else raise.

    A failure without a code never reaches a record. An answered failure is an
    observation, not an exit: control returns to the caller, which keeps
    validating everything after it. That is what keeps a correction from
    silently reducing coverage.
    """

    if error.code is None:
        raise error
    if error.commit is None:
        error.commit = _CURRENT_REF.get()
    sink = _CORRECTIONS.get()
    if sink is not None and sink.observe(error):
        return
    raise error.unanswered()


def _listed(value: Any) -> list[str]:
    """The declared sequence, refusing anything that is not one.

    Coercing a scalar or a null to an empty list would make the repair of a
    malformed declaration look like an addition to an empty one, which is the
    shape a correction record may cover. Both sides of a transition come from a
    validated load, so this is unreachable today; it must stay unreachable.
    """

    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise BacklogError("expected a list of strings")
    if len(value) != len(set(value)):
        raise BacklogError("duplicate values are not allowed")
    return list(value)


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

    @property
    def requires_done_dependencies(self) -> bool:
        return bool(EVIDENCE_GATE_RE.findall(self.section("Description"))) or (
            "FINAL" in RELEASE_GATE_RE.findall(self.section("Description"))
        )

    def section(self, name: str) -> str:
        visible = _mask_fenced_code(self.sections.get(name.casefold(), ""))
        return SECTION_BOUNDARY_RE.sub("", visible).strip()


@dataclass(frozen=True)
class Backlog:
    config: dict[str, Any]
    tasks: dict[str, Task]

    @property
    def campaign(self) -> Task | None:
        campaigns = [task for task in self.tasks.values() if task.is_campaign]
        return campaigns[0] if len(campaigns) == 1 else None


TRANSITION_MUTABLE_METADATA = frozenset(
    {"status", "assignee", "updated_date", "updated_at", "last_updated"}
)


def _without_checkbox_marks(section: str) -> str:
    return re.sub(r"(?m)^(- \[)[ xX](\])", r"\1 \2", section.strip())


def validate_task_contract_transition(
    before: Task,
    after: Task,
    *,
    phase: str,
) -> None:
    """Preserve the reviewed planning contract across state-only checkpoints."""

    if before.id != after.id or before.path != after.path:
        raise BacklogError("task state transition changes task identity or path")
    if phase not in {
        "active",
        "demo_pending",
        "done",
        "done_legacy",
        "demo_done",
        "campaign_done",
    }:
        raise ValueError(f"unsupported task transition phase: {phase}")

    immutable_keys = sorted(
        (set(before.metadata) | set(after.metadata)) - TRANSITION_MUTABLE_METADATA
    )
    changed_metadata = [
        key
        for key in immutable_keys
        if (key in before.metadata) != (key in after.metadata)
        or before.metadata.get(key) != after.metadata.get(key)
    ]
    if changed_metadata:
        code: str | None = None
        context: dict[str, Any] = {"phase": phase, "keys": list(changed_metadata)}
        if phase == "active" and changed_metadata == ["modified_files"]:
            code = "CHECKPOINT_SCOPE_WIDENED"
            context.update(
                before=_listed(before.metadata.get("modified_files")),
                after=_listed(after.metadata.get("modified_files")),
                controlled=after.is_controlled_change,
            )
        elif phase == "active" and changed_metadata == ["references"]:
            code = "CHECKPOINT_REFERENCE_CORRECTED"
            context.update(
                before=_listed(before.metadata.get("references")),
                after=_listed(after.metadata.get("references")),
            )
        elif changed_metadata == ["labels"]:
            before_labels = _listed(before.metadata.get("labels"))
            after_labels = _listed(after.metadata.get("labels"))
            # Only the exact addition of the feature label is a bookkeeping shape;
            # any other label change carries no code at all.
            if set(before_labels) <= set(after_labels) and set(after_labels) - set(
                before_labels
            ) == {FEATURE_LABEL}:
                code = "FEATURE_LABEL_ADDED_LATER"
            context.update(before=before_labels, after=after_labels)
        record_or_raise(
            BacklogError(
                f"{after.path}: {phase} checkpoint changes immutable planning metadata: "
                + ", ".join(changed_metadata),
                code=code,
                task=after.id,
                context=context,
            )
        )

    if phase == "active":
        if after.status not in {"In Progress", "Rework"}:
            raise BacklogError(f"{after.path}: active checkpoint has invalid status")
        if before.status not in {"To Do", "In Progress", "Rework"}:
            record_or_raise(
                BacklogError(
                    f"{after.path}: active checkpoint has invalid predecessor status "
                    f"{before.status!r}",
                    code="CHECKPOINT_PREDECESSOR_DONE",
                    task=after.id,
                    context={"predecessor_status": before.status},
                )
            )
        if not before.section("Implementation Plan"):
            raise BacklogError(
                f"{before.path}: reviewed planning state lacks Implementation Plan"
            )
        mutable_sections = {"implementation notes"}
    elif phase == "demo_pending":
        if before.status not in {"In Progress", "Rework"} or after.status != "Demo Pending":
            raise BacklogError(
                f"{after.path}: Demo Pending checkpoint must transition an active task"
            )
        mutable_sections = {"final summary"}
    elif phase == "demo_done":
        if before.status != "Demo Pending" or after.status != "Done":
            raise BacklogError(
                f"{after.path}: final-demo checkpoint must transition Demo Pending to Done"
            )
        mutable_sections = {"final summary"}
        previous_summary = SECTION_BOUNDARY_RE.sub(
            "", before.sections.get("final summary", "")
        ).strip()
        final_summary = SECTION_BOUNDARY_RE.sub(
            "", after.sections.get("final summary", "")
        ).strip()
        if not final_summary.startswith(previous_summary):
            raise BacklogError(
                f"{after.path}: final-demo evidence must preserve the Demo Pending summary"
            )
        additions = final_summary[len(previous_summary):]
        if not additions.startswith("\n"):
            raise BacklogError(
                f"{after.path}: final-demo evidence must be appended to the prior summary"
            )
        deferred_ids = _deferred_demo_ids(before, previous_summary, required=True)
        demo_rows = _demo_evidence_rows(after, final_summary, required=True)
        if [identifier for identifier, _locator in demo_rows] != deferred_ids:
            raise BacklogError(
                f"{after.path}: final-demo evidence must cover each pending AC exactly once"
            )
        addition_lines = additions.strip().splitlines()
        expected_demo_lines = [
            f"Demo evidence: #{identifier} PASS {locator}"
            for identifier, locator in demo_rows
        ]
        if [line for line in addition_lines if line.startswith("Demo evidence:")] != expected_demo_lines:
            raise BacklogError(
                f"{after.path}: final-demo checkpoint may append only its exact evidence rows"
            )
        evidence = {
            name: _one_field(previous_summary, pattern, before.path, name, before.id)
            for name, pattern in EVIDENCE_PATTERNS.items()
        }
        if evidence["candidate"] != evidence["reviewed_candidate"]:
            raise BacklogError(f"{after.path}: reviewer did not bind the candidate commit")
        staged = _iam_deferral_rows(
            before,
            previous_summary.splitlines(),
            kind="staging",
            candidate=evidence["reviewed_candidate"],
        )
        settled = _iam_deferral_rows(
            after,
            addition_lines,
            kind="settlement",
            candidate=evidence["reviewed_candidate"],
        )
        if staged.keys() != settled.keys():
            raise BacklogError(
                f"{after.path}: final-demo checkpoint must settle every staged IAM deferral exactly once"
            )
        for category, staged_record in staged.items():
            expected_settlement = {**staged_record, "result": "SETTLED"}
            if settled[category] != expected_settlement:
                raise BacklogError(
                    f"{after.path}: final-demo checkpoint must preserve each staged IAM deferral"
                )
        if len(addition_lines) != len(expected_demo_lines) + len(settled):
            raise BacklogError(
                f"{after.path}: final-demo checkpoint may append only exact evidence and settlement rows"
            )
    else:
        if before.status == "Done" or after.status != "Done":
            raise BacklogError(
                f"{after.path}: {phase} checkpoint must transition status to Done"
            )
        if phase in {"done", "done_legacy"} and before.status not in {"In Progress", "Rework"}:
            raise BacklogError(
                f"{after.path}: Done checkpoint predecessor must be active"
            )
        if phase == "done" and (
            DEFERRED_DEMO_LABEL_RE.search(after.section("Final Summary"))
            or DEMO_EVIDENCE_LABEL_RE.search(after.section("Final Summary"))
        ):
            raise BacklogError(
                f"{after.path}: a direct Done checkpoint cannot claim deferred demo evidence"
            )
        if phase == "done" and _unchecked_human_demo_ids(before):
            raise BacklogError(
                f"{after.path}: pending human-demo ACs require a Demo Pending checkpoint before Done"
            )
        mutable_sections = {"final summary"}

    section_names = set(before.sections) | set(after.sections)
    changed_sections: list[str] = []
    for name in sorted(section_names):
        if name in mutable_sections:
            continue
        old = before.sections.get(name, "").strip()
        new = after.sections.get(name, "").strip()
        if phase != "active" and name in {"acceptance criteria", "definition of done"}:
            old = _without_checkbox_marks(old)
            new = _without_checkbox_marks(new)
        if old != new:
            changed_sections.append(name)
    if changed_sections:
        appended = {
            name: (before.sections.get(name, ""), after.sections.get(name, ""))
            for name in changed_sections
        }
        answerable = phase == "active" and set(changed_sections) <= {
            "acceptance criteria",
            "definition of done",
        }
        record_or_raise(
            BacklogError(
                f"{after.path}: {phase} checkpoint changes immutable planning sections: "
                + ", ".join(changed_sections),
                code="CHECKPOINT_CRITERIA_APPENDED" if answerable else None,
                task=after.id,
                context={"phase": phase, "sections": appended},
            )
        )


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
    first_heading = headings[0].start() if headings else len(body)
    if body[:first_heading].strip():
        raise BacklogError(f"{label}: content before the first H2 section is forbidden")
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

    raw_entries = _git(
        repo,
        "ls-tree",
        "-r",
        "-z",
        ref,
        "--",
        directory_name,
    )
    md_entries: list[tuple[str, str]] = []
    for raw_entry in raw_entries.split(b"\0"):
        if not raw_entry:
            continue
        meta_bytes, sep, raw_path = raw_entry.partition(b"\t")
        if not sep:
            raise BacklogError("unexpected git ls-tree output")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeError as exc:
            raise BacklogError("committed task path is not UTF-8") from exc
        if not path.endswith(".md"):
            continue
        if Path(path).parent.as_posix() != directory_name:
            raise BacklogError(f"{path}: Markdown must be directly under {directory_name}")
        meta_parts = meta_bytes.decode("ascii").split()
        if len(meta_parts) != 3:
            raise BacklogError(f"{path}: unexpected git ls-tree metadata")
        md_entries.append((path, meta_parts[2]))
    if not md_entries:
        return
    md_entries.sort(key=lambda item: item[0])
    batch_input = "".join(f"{oid}\n" for _, oid in md_entries).encode("ascii")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=repo,
        input=batch_input,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise BacklogError(
            proc.stderr.decode("utf-8", errors="replace").strip()
            or "git cat-file --batch failed"
        )
    stdout = proc.stdout
    offset = 0
    for path, _oid in md_entries:
        newline = stdout.find(b"\n", offset)
        if newline == -1:
            raise BacklogError(f"{path}: truncated git cat-file header")
        header = stdout[offset:newline].decode("ascii", errors="replace").split()
        if len(header) != 3 or header[1] == "missing":
            raise BacklogError(f"{path}: missing git blob in {ref}")
        size = int(header[2])
        body_start = newline + 1
        body_end = body_start + size
        raw = stdout[body_start:body_end]
        offset = body_end + 1  # trailing LF emitted by --batch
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
    if (
        not value
        or value == "."
        or path.as_posix() != value
        or path.is_absolute()
        or "\\" in value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise BacklogError(f"{label}: expected a normalized project-relative path")


def _scope_contains(root: str, path: str) -> bool:
    normalized = root.rstrip("/")
    return path == normalized or path.startswith(normalized + "/")


def invalid_candidate_scopes(
    scopes: Iterable[str],
    *,
    controlled_change: bool,
) -> tuple[str, ...]:
    """Return plan scopes that can never be legal candidate destinations."""

    invalid: set[str] = set()
    for scope in scopes:
        if any(
            _scope_contains(forbidden, scope) or _scope_contains(scope, forbidden)
            for forbidden in STATE_FORBIDDEN_SCOPES
        ):
            invalid.add(scope)
            continue
        overlaps_worker_forbidden = any(
            _scope_contains(forbidden, scope) or _scope_contains(scope, forbidden)
            for forbidden in WORKER_FORBIDDEN_SCOPES
        )
        if not overlaps_worker_forbidden:
            continue
        allowed_controlled_scope = controlled_change and any(
            _scope_contains(allowed, scope)
            for allowed in CONTROLLED_CHANGE_ALLOWED_SCOPES
        )
        if not allowed_controlled_scope:
            invalid.add(scope)
    return tuple(sorted(invalid))


def _one_field(
    section: str,
    pattern: re.Pattern[str],
    path: str,
    name: str,
    task_id: str | None = None,
) -> str:
    label = FIELD_LABELS[name]
    raw_matches = re.findall(
        rf"^{re.escape(label)}:\s*(.*?)\s*$",
        section,
        re.MULTILINE,
    )
    if not raw_matches:
        raise BacklogError(f"{path}: section lacks {name}")
    if len(raw_matches) != 1:
        strict = [pattern.fullmatch(f"{label}: {raw}") for raw in raw_matches]
        values = sorted({match.group(1) for match in strict if match is not None})
        record_or_raise(
            BacklogError(
                f"{path}: section contains duplicate {name}",
                code="ATTEMPT_LINE_DUPLICATED" if name == "attempt" else None,
                task=task_id,
                context={"field": name, "values": values, "lines": list(raw_matches)},
            )
        )
        if len(values) != 1:
            raise BacklogError(f"{path}: section has ambiguous {name}")
        return values[0]
    match = pattern.fullmatch(f"{label}: {raw_matches[0]}")
    if match is None:
        raise BacklogError(f"{path}: section has invalid {name}")
    return match.group(1)


def _deferred_demo_ids(task: Task, summary: str, *, required: bool = False) -> list[int]:
    labels = DEFERRED_DEMO_LABEL_RE.findall(summary)
    matches = DEFERRED_DEMO_AC_RE.findall(summary)
    if len(labels) != len(matches) or len(matches) > 1 or (required and len(matches) != 1):
        raise BacklogError(f"{task.path}: invalid or duplicate Deferred human-demo ACs field")
    if not matches:
        return []
    identifiers = [int(value) for value in re.findall(r"#([1-9][0-9]*)", matches[0])]
    if identifiers != sorted(set(identifiers)):
        raise BacklogError(f"{task.path}: deferred human-demo AC identifiers must be unique and ordered")
    criteria = NUMBERED_AC_RE.findall(task.section("Acceptance Criteria"))
    by_id = {int(identifier) for _mark, identifier, _text in criteria}
    if len(by_id) != len(criteria):
        raise BacklogError(f"{task.path}: numbered acceptance criteria must have unique identifiers")
    human_demo_ids = _human_demo_ids(task)
    unknown = sorted(set(identifiers) - by_id)
    non_demo = sorted(set(identifiers) - human_demo_ids)
    if unknown or non_demo:
        raise BacklogError(
            f"{task.path}: deferred identifiers must name human-demo acceptance criteria"
        )
    return identifiers


def _human_demo_ids(task: Task) -> set[int]:
    return {
        int(identifier)
        for _mark, identifier, text in NUMBERED_AC_RE.findall(
            task.section("Acceptance Criteria")
        )
        if HUMAN_DEMO_ACTION_RE.search(text)
        and HUMAN_DEMO_CONTEXT_RE.search(text)
    }


def _unchecked_human_demo_ids(task: Task) -> list[int]:
    human_demo_ids = _human_demo_ids(task)
    return sorted(
        int(identifier)
        for mark, identifier, _text in NUMBERED_AC_RE.findall(
            task.section("Acceptance Criteria")
        )
        if mark.casefold() != "x" and int(identifier) in human_demo_ids
    )


def _demo_evidence_rows(
    task: Task, summary: str, *, required: bool = False
) -> list[tuple[int, str]]:
    labels = DEMO_EVIDENCE_LABEL_RE.findall(summary)
    rows = [(int(identifier), locator) for identifier, locator in DEMO_EVIDENCE_RE.findall(summary)]
    if len(labels) != len(rows) or len(rows) != len(set(identifier for identifier, _ in rows)):
        raise BacklogError(f"{task.path}: invalid or duplicate Demo evidence rows")
    if required and not rows:
        raise BacklogError(f"{task.path}: final-demo checkpoint lacks Demo evidence")
    return rows


def _iam_deferral_rows(
    task: Task,
    lines: Iterable[str],
    *,
    kind: str,
    candidate: str,
) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    expected_result = {"staging": "STAGED", "settlement": "SETTLED"}[kind]
    for line in lines:
        if not line.startswith("IAM deferral "):
            continue
        match = IAM_DEFERRAL_ROW_RE.fullmatch(line)
        if match is None or match.group("kind") != kind:
            raise BacklogError(f"{task.path}: invalid {kind} IAM deferral carrier")
        payload = match.group("payload")
        try:
            record = json.loads(payload)
            canonical = json.dumps(
                record,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        except (TypeError, ValueError):
            raise BacklogError(f"{task.path}: invalid {kind} IAM deferral carrier") from None
        if (
            not isinstance(record, dict)
            or canonical != payload
            or hashlib.sha256(payload.encode("utf-8")).hexdigest() != match.group("digest")
            or set(record) != IAM_DEFERRAL_MEMBERS
            or record.get("schema") != IAM_DEFERRAL_SCHEMA
            or record.get("owner_task") != task.id
            or record.get("reviewed_candidate") != candidate
            or record.get("result") != expected_result
            or not isinstance(record.get("artefact_needed"), str)
            or not record["artefact_needed"].strip()
            or not isinstance(record.get("conditions"), list)
            or not record["conditions"]
            or not isinstance(record.get("evidence"), list)
            or not record["evidence"]
        ):
            raise BacklogError(f"{task.path}: invalid {kind} IAM deferral carrier")
        category = record["artefact_needed"]
        if category in rows:
            raise BacklogError(f"{task.path}: duplicate {kind} IAM deferral category")
        rows[category] = record
    return rows


def allows_demo_pending_dependencies(task: Task) -> bool:
    """Only non-final tasks may advance while predecessor demos are pending."""

    return not task.requires_done_dependencies


def unfinished_dependencies(task: Task, tasks: dict[str, Task]) -> list[str]:
    """Keep engineering eligibility through closure; final gates require all ancestors Done."""

    pending = list(task.dependencies)
    seen: set[str] = set()
    unfinished: set[str] = set()
    while pending:
        identifier = pending.pop()
        if identifier in seen:
            continue
        seen.add(identifier)
        dependency = tasks[identifier]
        if dependency.status != "Done" and not (
            dependency.status == "Demo Pending" and allows_demo_pending_dependencies(task)
        ):
            unfinished.add(identifier)
        if task.requires_done_dependencies:
            pending.extend(dependency.dependencies)
    return sorted(unfinished)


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
        _validate_relative_path(path, f"{task.path}: modified_file")

    acceptance = CHECKBOX_RE.findall(task.section("Acceptance Criteria"))
    done = CHECKBOX_RE.findall(task.section("Definition of Done"))
    if not acceptance:
        raise BacklogError(f"{task.path}: acceptance criteria are required")
    if not done:
        raise BacklogError(f"{task.path}: Definition of Done is required")
    if not task.section("Implementation Plan"):
        raise BacklogError(f"{task.path}: task requires an implementation plan")
    if not task.is_campaign:
        if not modified:
            raise BacklogError(f"{task.path}: non-campaign task requires modified_files")
        local_references = [
            reference.split("#", 1)[0]
            for reference in references
            if "://" not in reference and not reference.startswith("urn:")
        ]
        if not any(
            reference == root or reference.startswith(root + "/")
            for reference in local_references
            for root in ("docs", "baseline")
        ):
            raise BacklogError(
                f"{task.path}: non-campaign task requires a local canonical "
                "docs/ or baseline/ reference"
            )
    invalid_scopes = invalid_candidate_scopes(
        modified,
        controlled_change=task.is_controlled_change,
    )
    if invalid_scopes:
        raise BacklogError(
            f"{task.path}: modified_files contains intrinsically unexecutable scopes: "
            + ", ".join(invalid_scopes)
        )
    if not task.is_campaign and metadata["status"] in {"In Progress", "Rework"}:
        notes = task.section("Implementation Notes")
        active = {
            name: _one_field(notes, pattern, task.path, name, task.id)
            for name, pattern in ACTIVE_PATTERNS.items()
        }
        if not _safe_branch(active["worker_branch"]):
            raise BacklogError(f"{task.path}: worker_branch is not a safe Git branch name")
    if metadata["status"] == "Demo Pending":
        if task.is_campaign:
            raise BacklogError(f"{task.path}: campaign task cannot be Demo Pending")
        summary = task.section("Final Summary")
        deferred = _deferred_demo_ids(task, summary, required=True)
        acceptance_items = NUMBERED_AC_RE.findall(task.section("Acceptance Criteria"))
        if len(acceptance_items) != len(acceptance) or len(
            {identifier for _mark, identifier, _text in acceptance_items}
        ) != len(acceptance_items):
            raise BacklogError(
                f"{task.path}: Demo Pending requires uniquely numbered acceptance criteria"
            )
        unchecked = sorted(
            int(identifier)
            for mark, identifier, _text in acceptance_items
            if mark.casefold() != "x"
        )
        if unchecked != deferred:
            raise BacklogError(
                f"{task.path}: only the exact deferred human-demo ACs may remain unchecked"
            )
        if any(mark.casefold() != "x" for mark, _text in done):
            raise BacklogError(f"{task.path}: Demo Pending requires every DoD item checked")
        if _demo_evidence_rows(task, summary):
            raise BacklogError(f"{task.path}: Demo Pending cannot claim final-demo evidence")
        evidence = {
            name: _one_field(summary, pattern, task.path, name, task.id)
            for name, pattern in EVIDENCE_PATTERNS.items()
        }
        if evidence["candidate"] != evidence["reviewed_candidate"]:
            raise BacklogError(f"{task.path}: reviewer did not bind the candidate commit")
        if evidence["candidate"] != evidence["integration"]:
            raise BacklogError(
                f"{task.path}: integrated commit differs from the reviewed candidate"
            )
    if metadata["status"] == "Done":
        if any(mark.casefold() != "x" for mark, _text in acceptance + done):
            record_or_raise(
                BacklogError(
                    f"{task.path}: Done task has unchecked AC or DoD items",
                    code="DONE_CHECKBOX_LAG",
                    task=task.id,
                )
            )
        summary = task.section("Final Summary")
        if task.is_campaign:
            for name, pattern in FINAL_PATTERNS.items():
                _one_field(summary, pattern, task.path, name, task.id)
        else:
            evidence: dict[str, str] = {}
            for name, pattern in EVIDENCE_PATTERNS.items():
                evidence[name] = _one_field(summary, pattern, task.path, name, task.id)
            if evidence["candidate"] != evidence["reviewed_candidate"]:
                raise BacklogError(f"{task.path}: reviewer did not bind the candidate commit")
            if evidence["candidate"] != evidence["integration"]:
                raise BacklogError(
                    f"{task.path}: integrated commit differs from the reviewed candidate"
                )
            deferred = _deferred_demo_ids(task, summary)
            demo_rows = _demo_evidence_rows(task, summary)
            if [identifier for identifier, _locator in demo_rows] != deferred:
                raise BacklogError(
                    f"{task.path}: Done demo evidence must exactly cover its deferred ACs"
                )
    if "campaign" in labels and metadata.get("parent_task_id"):
        raise BacklogError(f"{task.path}: campaign task cannot be a subtask")


def _validate_config(config: dict[str, Any], *, allow_legacy_statuses: bool = False) -> None:
    expected = {
        "default_status": "To Do",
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
    statuses = config.get("statuses")
    if statuses != list(EXPECTED_STATUSES) and not (
        allow_legacy_statuses and statuses == list(LEGACY_STATUSES)
    ):
        raise BacklogError(f"backlog.config.yml: statuses must be {list(EXPECTED_STATUSES)!r}")
    labels = _string_list(config.get("labels"), "backlog.config.yml: labels")
    missing_labels = sorted(
        {"campaign", "controlled-change", "foundation", FEATURE_LABEL} - set(labels)
    )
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


def _validate_delivery_gate_graph(tasks: dict[str, Task]) -> None:
    """Require the executable G1 -> B10 -> G2 barrier before feature work."""

    gate_tasks: dict[str, list[str]] = {gate: [] for gate in FOUNDATION_GATES}
    feature_tasks: list[Task] = []
    work_package_by_task: dict[str, str] = {}
    release_gate_tasks: dict[str, list[str]] = {"RC": [], "FINAL": []}
    evidence_gate_tasks: dict[str, list[str]] = {"INDEX": []}
    for task in tasks.values():
        if task.is_campaign:
            continue
        description = task.section("Description")
        work_packages = WORK_PACKAGE_RE.findall(description)
        if len(work_packages) != 1:
            raise BacklogError(
                f"{task.path}: Description must contain exactly one Work package: WP-## line"
            )
        work_package = work_packages[0]
        work_package_by_task[task.id] = work_package
        if work_package not in WORK_PACKAGES:
            raise BacklogError(f"{task.path}: unsupported Work package {work_package!r}")
        markers = FOUNDATION_GATE_RE.findall(description)
        if len(markers) > 1:
            raise BacklogError(
                f"{task.path}: Description contains duplicate Foundation gate markers"
            )
        marker = markers[0] if markers else None
        if marker is not None:
            if marker not in FOUNDATION_GATES:
                raise BacklogError(
                    f"{task.path}: Foundation gate must be G1, B10 or G2"
                )
            if "foundation" not in task.labels:
                raise BacklogError(
                    f"{task.path}: Foundation gate task must have the foundation label"
                )
            expected_work_package = FOUNDATION_GATE_WORK_PACKAGES[marker]
            if work_package != expected_work_package:
                raise BacklogError(
                    f"{task.path}: {marker} Foundation gate must use "
                    f"Work package: {expected_work_package}"
                )
            gate_tasks[marker].append(task.id)
        elif "foundation" in task.labels:
            raise BacklogError(
                f"{task.path}: foundation-labelled task requires a Foundation gate marker"
            )
        if marker is not None and FEATURE_LABEL in task.labels:
            raise BacklogError(
                f"{task.path}: Foundation gate task cannot have the feature label"
            )
        if marker is None and work_package in FEATURE_WORK_PACKAGES:
            if FEATURE_LABEL not in task.labels:
                record_or_raise(
                    BacklogError(
                        f"{task.path}: WP-20 through WP-99 task must have the feature label",
                        code="FEATURE_LABEL_ADDED_LATER",
                        task=task.id,
                        context={"work_package": work_package},
                    )
                )
            feature_tasks.append(task)
        elif marker is None and FEATURE_LABEL in task.labels:
            raise BacklogError(
                f"{task.path}: feature-labelled task must use Work package: WP-20 through WP-99"
            )
        if marker is None and work_package == "WP-00":
            raise BacklogError(
                f"{task.path}: WP-00 task must be the G1 or G2 Foundation gate task"
            )

        release_markers = RELEASE_GATE_RE.findall(description)
        if len(release_markers) > 1:
            raise BacklogError(f"{task.path}: duplicate Release gate markers")
        release_marker = release_markers[0] if release_markers else None
        if release_marker is not None:
            if release_marker not in release_gate_tasks:
                raise BacklogError(f"{task.path}: Release gate must be RC or FINAL")
            if work_package != "WP-99" or FEATURE_LABEL not in task.labels:
                raise BacklogError(
                    f"{task.path}: Release gate requires a feature-labelled WP-99 task"
                )
            release_gate_tasks[release_marker].append(task.id)

        evidence_markers = EVIDENCE_GATE_RE.findall(description)
        if len(evidence_markers) > 1:
            raise BacklogError(f"{task.path}: duplicate Evidence gate markers")
        evidence_marker = evidence_markers[0] if evidence_markers else None
        if evidence_marker is not None:
            if evidence_marker not in evidence_gate_tasks:
                raise BacklogError(f"{task.path}: Evidence gate must be INDEX")
            if work_package != "WP-90" or FEATURE_LABEL not in task.labels:
                raise BacklogError(
                    f"{task.path}: Evidence gate requires a feature-labelled WP-90 task"
                )
            evidence_gate_tasks[evidence_marker].append(task.id)

    if not feature_tasks:
        return
    malformed = {
        gate: identifiers
        for gate, identifiers in gate_tasks.items()
        if len(identifiers) != 1
    }
    if malformed:
        rendered = ", ".join(
            f"{gate}={identifiers or 'missing'}"
            for gate, identifiers in malformed.items()
        )
        raise BacklogError(
            "feature plan requires exactly one G1, B10 and G2 Foundation gate task: "
            + rendered
        )

    gate_ids = {gate: identifiers[0] for gate, identifiers in gate_tasks.items()}

    def ancestors(task_id: str) -> set[str]:
        result: set[str] = set()
        pending = list(tasks[task_id].dependencies)
        while pending:
            dependency = pending.pop()
            if dependency in result:
                continue
            result.add(dependency)
            pending.extend(tasks[dependency].dependencies)
        return result

    b10_ancestors = ancestors(gate_ids["B10"])
    if gate_ids["G1"] not in b10_ancestors:
        raise BacklogError("B10 Foundation gate task must depend transitively on G1")
    g2_ancestors = ancestors(gate_ids["G2"])
    missing_g2_inputs = [
        gate for gate in ("G1", "B10") if gate_ids[gate] not in g2_ancestors
    ]
    if missing_g2_inputs:
        raise BacklogError(
            "G2 Foundation gate task must depend transitively on "
            + " and ".join(missing_g2_inputs)
        )
    orphaned = sorted(
        task.id
        for task in feature_tasks
        if gate_ids["G2"] not in ancestors(task.id)
    )
    if orphaned:
        raise BacklogError(
            "feature tasks must depend transitively on the G2 Foundation gate task: "
            + ", ".join(orphaned)
        )
    orphaned_wp10 = sorted(
        task.id
        for task in tasks.values()
        if not task.is_campaign
        and not FOUNDATION_GATE_RE.findall(task.section("Description"))
        and WORK_PACKAGE_RE.findall(task.section("Description")) == ["WP-10"]
        and gate_ids["B10"] not in ancestors(task.id)
    )
    if orphaned_wp10:
        raise BacklogError(
            "post-B10 WP-10 tasks must depend transitively on the B10 Foundation gate task: "
            + ", ".join(orphaned_wp10)
        )

    release_related = [
        task
        for task in feature_tasks
        if work_package_by_task[task.id] in {"WP-90", "WP-99"}
    ]
    if not release_related:
        return
    malformed_release = {
        marker: identifiers
        for marker, identifiers in release_gate_tasks.items()
        if len(identifiers) != 1
    }
    malformed_evidence = {
        marker: identifiers
        for marker, identifiers in evidence_gate_tasks.items()
        if len(identifiers) != 1
    }
    if malformed_release or malformed_evidence:
        rendered = ", ".join(
            f"{marker}={identifiers or 'missing'}"
            for marker, identifiers in {
                **malformed_release,
                **malformed_evidence,
            }.items()
        )
        raise BacklogError(
            "release plan requires exactly one Release gate: RC, one Evidence "
            "gate: INDEX and one Release gate: FINAL task: " + rendered
        )

    rc_id = release_gate_tasks["RC"][0]
    index_id = evidence_gate_tasks["INDEX"][0]
    final_id = release_gate_tasks["FINAL"][0]
    index_task = tasks[index_id]
    final_task = tasks[final_id]
    if not index_task.is_controlled_change:
        raise BacklogError(
            "Evidence gate: INDEX must be a manager-owned controlled-change task"
        )
    if index_task.modified_files != IMPLEMENTATION_EVIDENCE_INDEX_PATHS:
        raise BacklogError(
            "Evidence gate: INDEX modified_files must equal the three exact "
            "implementation evidence index artifacts: "
            + ", ".join(IMPLEMENTATION_EVIDENCE_INDEX_PATHS)
        )
    if not final_task.is_controlled_change:
        raise BacklogError(
            "Release gate: FINAL must be a manager-owned controlled-change task"
        )
    if final_task.modified_files != FINAL_REVIEW_ARTIFACT_PATHS:
        raise BacklogError(
            "Release gate: FINAL modified_files must equal the exact post-RC "
            "teardown-observation and final-review-request artifacts: "
            + ", ".join(FINAL_REVIEW_ARTIFACT_PATHS)
        )
    implementation_results = sorted(
        task.id
        for task in tasks.values()
        if not task.is_campaign
        if task.id not in {rc_id, index_id, final_id}
    )
    rc_ancestors = ancestors(rc_id)
    missing_implementation_results = sorted(
        set(implementation_results) - rc_ancestors
    )
    if missing_implementation_results:
        raise BacklogError(
            "Release gate: RC must depend transitively on every other pre-release "
            "non-campaign task: " + ", ".join(missing_implementation_results)
        )

    if rc_id not in ancestors(index_id):
        raise BacklogError(
            "Evidence gate: INDEX must depend transitively on Release gate: RC"
        )
    if index_id not in ancestors(final_id):
        raise BacklogError(
            "Release gate: FINAL must depend transitively on Evidence gate: INDEX"
        )


def read_task_snapshot(
    repo: Path | str,
    task_path: str,
    *,
    ref: str,
) -> Task:
    """Parse one historical task exactly as the ledger does, without validating it.

    This is the reader for evidence that must stay legible at a commit whose
    task file carries a defect; nothing here decides whether the file is valid.
    """

    root = Path(repo).resolve()
    _validate_relative_path(task_path, "historical task path")
    path = Path(task_path)
    if path.parent.as_posix() != "backlog/tasks" or path.suffix != ".md":
        raise BacklogError(
            "historical task path must name one Markdown file directly under "
            "backlog/tasks"
        )
    try:
        raw = _git(root, "show", f"{ref}:{task_path}")
    except BacklogError as exc:
        raise BacklogError(
            f"{task_path}: cannot read historical task at {ref}"
        ) from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise BacklogError(f"{task_path}: historical task is not UTF-8") from exc
    metadata, body = _split_front_matter(text, task_path)
    return Task(
        path=task_path,
        metadata=metadata,
        body=body,
        sections=_sections(body, task_path),
    )


def load_task_snapshot(
    repo: Path | str,
    task_path: str,
    *,
    ref: str,
) -> Task:
    """Load one historical task without revalidating its unrelated ledger."""

    task = read_task_snapshot(repo, task_path, ref=ref)
    _validate_task(task, set(EXPECTED_STATUSES))
    return task


def load_backlog(repo: Path | str, *, ref: str | None = None) -> Backlog:
    """Load the ledger with every coded failure bound to the ref that produced it."""

    with at_ref(ref or "HEAD"):
        return _load_backlog(repo, ref=ref)


def _load_backlog(repo: Path | str, *, ref: str | None = None) -> Backlog:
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
    _validate_config(config, allow_legacy_statuses=ref is not None)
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

    if "Demo Pending" not in config["statuses"] and any(
        task.status == "Demo Pending" for task in tasks.values()
    ):
        raise BacklogError(
            "backlog.config.yml: Demo Pending task requires the current status configuration"
        )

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
        if campaign.status == "Done":
            unfinished_tasks = sorted(
                task.id
                for task in tasks.values()
                if not task.is_campaign and task.status != "Done"
            )
            if unfinished_tasks:
                raise BacklogError(
                    f"{campaign.path}: Done campaign has unfinished non-campaign tasks: "
                    + ", ".join(unfinished_tasks)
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
    for task in tasks.values():
        if task.is_campaign or task.status not in {
            "In Progress",
            "Rework",
            "Demo Pending",
            "Done",
        }:
            continue
        open_dependencies = unfinished_dependencies(task, tasks)
        if open_dependencies:
            record_or_raise(
                BacklogError(
                    f"{task.path}: {task.status} task has unfinished dependencies: "
                    + ", ".join(open_dependencies),
                    code="DEPENDENCY_DECLARED_EARLY" if task.status == "Done" else None,
                    task=task.id,
                    context={
                        "status": task.status,
                        "open_dependencies": list(open_dependencies),
                    },
                )
            )
    if tasks:
        _validate_delivery_gate_graph(tasks)
    return Backlog(config=config, tasks=tasks)


def task_text(task: Task) -> str:
    """Return the searchable planning contract used by coverage checks."""

    references = "\n".join(task.metadata.get("references", []))
    return f"{task.metadata['title']}\n{references}\n{_mask_fenced_code(task.body)}"
