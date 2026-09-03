#!/usr/bin/env python3
"""Recorded corrections for bookkeeping defects in the committed task ledger.

The ledger validator replays every Done task from history and proves that the
recorded evidence really happened.  That strictness is the point.  What it cannot
otherwise express is that a specific commit carried a *bookkeeping* mistake -- a
mistyped attempt number, a checkpoint that also appended a clause to a criterion
-- as opposed to an attempt to forge evidence.  Without that distinction both are
permanent, and the only repair the replay admits is reopening a large dependency
closure and manufacturing candidate changes whose sole purpose is to satisfy it.

A correction record is therefore *not* an exemption.  An exemption says "ignore
this failure" and removes the check.  A record says "this exact commit carried
this exact bookkeeping defect, of this exact shape, and here is why", and it is
honoured only because the validator raised that coded failure at that commit,
the failure fits the code's shape predicate, and every other check still ran.
Four properties keep it from becoming an exemption:

* Only a failure whose ``raise`` site opted in by passing a code from
  :data:`backlog_state.BOOKKEEPING_CODES` can be answered at all.  Anything that
  binds a candidate, a reviewer or an integration commit to its evidence passes
  no code and is unanswerable.
* Each code has a shape predicate below.  A record for ``CHECKPOINT_CRITERIA_APPENDED``
  is refused if a criterion was rewritten rather than appended to; a record for
  ``CHECKPOINT_SCOPE_WIDENED`` is refused if scope was narrowed or a forbidden
  scope admitted; and so on.  The code names the defect, the predicate confirms
  it.
* A record answers one defect identity -- task, commit and code together.  The
  same defect may be observed more than once because the same ref is loaded more
  than once during a replay; a second observation with *different* facts is a
  second defect and is refused.
* A record that answers nothing is an error.  A record for a defect that does
  not exist therefore fails rather than sitting as ambient permission.

An answered failure is an observation, not an exit.  ``record_or_raise`` returns
to its caller, which keeps validating everything after it, so a correction never
reduces coverage of the checks that follow.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml

from backlog_state import (
    BOOKKEEPING_CODES,
    StrictLoader,
    CHECKBOX_RE,
    EVIDENCE_PATTERNS,
    FEATURE_LABEL,
    SHA_RE,
    TASK_ID_RE,
    Backlog,
    BacklogError,
    Task,
    _mask_fenced_code,
    _without_checkbox_marks,
    corrections,
    invalid_candidate_scopes,
    load_backlog,
)
from git_safe import GitError, git_bytes, run_git

ERRATA_PATH = Path("automation/ledger-errata.tsv")
HEADERS = ("task_id", "defect_commit", "reason_code", "detail", "rationale")
MIN_RATIONALE = 24
CRITERIA_SECTIONS = frozenset({"acceptance criteria", "definition of done"})
NO_DETAIL = "-"
CLAUSE_SEPARATOR = " || "
DETAILED_CODES = frozenset(
    {"CHECKPOINT_CRITERIA_APPENDED", "CHECKPOINT_REFERENCE_CORRECTED", "CHECKPOINT_SCOPE_WIDENED"}
)
"""Codes whose defect carries content. Their record must quote that content exactly --
the appended clause, the replaced reference, the added paths -- and the predicate
compares it byte for byte. Nothing content-bearing is admitted "by construction"."""


@dataclass(frozen=True)
class Erratum:
    """One recorded bookkeeping correction, bound to an exact defect identity."""

    task: str
    commit: str
    code: str
    detail: str
    rationale: str

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.task, self.commit, self.code)


def _read(root: Path, ref: str | None) -> str:
    path = root / ERRATA_PATH
    if ref is None:
        if path.is_symlink() or not path.is_file():
            raise BacklogError(f"{ERRATA_PATH}: must be a regular file")
        return path.read_text(encoding="utf-8")
    try:
        return git_bytes(root, "show", f"{ref}:{ERRATA_PATH.as_posix()}").decode("utf-8")
    except (GitError, UnicodeError) as error:
        raise BacklogError(f"{ERRATA_PATH}: unreadable at {ref}") from error


def load(root: Path | str, *, ref: str | None = None) -> tuple[Erratum, ...]:
    """Parse the correction record, rejecting anything it cannot verify."""

    root = Path(root).resolve()
    lines = _read(root, ref).splitlines()
    if not lines or tuple(lines[0].split("\t")) != HEADERS:
        raise BacklogError(f"{ERRATA_PATH}: header must be exactly {'/'.join(HEADERS)}")
    errata: list[Erratum] = []
    seen: set[tuple[str, str, str]] = set()
    for number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            raise BacklogError(f"{ERRATA_PATH}: line {number} is blank")
        cells = line.split("\t")
        if len(cells) != len(HEADERS) or any(not cell.strip() for cell in cells):
            raise BacklogError(f"{ERRATA_PATH}: line {number} must fill every column")
        task, commit, code, detail, rationale = (cell.strip() for cell in cells)
        if TASK_ID_RE.fullmatch(task) is None:
            raise BacklogError(f"{ERRATA_PATH}: line {number} has an invalid task id")
        if SHA_RE.fullmatch(commit) is None:
            raise BacklogError(
                f"{ERRATA_PATH}: line {number} must name a full lowercase commit SHA"
            )
        if code not in BOOKKEEPING_CODES:
            raise BacklogError(
                f"{ERRATA_PATH}: line {number} names a code that is not a recorded "
                f"bookkeeping defect: {code}"
            )
        if len(rationale) < MIN_RATIONALE:
            raise BacklogError(
                f"{ERRATA_PATH}: line {number} needs a rationale a reader can check"
            )
        if (code in DETAILED_CODES) == (detail == NO_DETAIL):
            raise BacklogError(
                f"{ERRATA_PATH}: line {number} must quote the exact content for {code}"
                if code in DETAILED_CODES
                else f"{ERRATA_PATH}: line {number} must carry no detail for {code}"
            )
        erratum = Erratum(task=task, commit=commit, code=code, detail=detail, rationale=rationale)
        if erratum.identity in seen:
            raise BacklogError(
                f"{ERRATA_PATH}: line {number} duplicates an earlier correction"
            )
        seen.add(erratum.identity)
        errata.append(erratum)
    return tuple(errata)


def _rows_in(text: str) -> tuple[str, ...]:
    lines = text.splitlines()
    return tuple(line for line in lines[1:] if line.strip())


def assert_append_only(root: Path | str) -> None:
    """Refuse any history in which a committed correction row was altered or removed.

    Rows are immutable once committed: the file may only grow. This is checked over
    the file's whole Git history and again between HEAD and the working tree, so a
    rewritten rationale or a quietly dropped row is an error wherever it happened.
    A wrong rationale is therefore caught by review before it is committed, not
    edited afterwards.
    """

    root = Path(root).resolve()
    listed = run_git(
        root,
        "rev-list",
        # The whole history, not Git's simplified view of it: a rewrite that was
        # restored before a merge would otherwise never appear in the walk.
        "--full-history",
        "--topo-order",
        "--reverse",
        "HEAD",
        "--",
        ERRATA_PATH.as_posix(),
        check=False,
    )
    if listed.returncode:
        return
    commits = listed.stdout.decode("ascii").split()
    previous: set[str] | None = None
    for commit in commits:
        try:
            rows = set(_rows_in(_read(root, commit)))
        except BacklogError:
            rows = set()
        if previous is not None and not previous <= rows:
            lost = sorted(previous - rows)[:2]
            raise BacklogError(
                f"{ERRATA_PATH}: a committed correction row was rewritten or removed at "
                f"{commit}: " + "; ".join(_row_identity(row) for row in lost)
            )
        previous = rows
    if previous is not None:
        current = set(_rows_in(_read(root, None)))
        # The working tree's record must be the committed one, not a superset of
        # it: an uncommitted row is a grant no reviewer ever saw, and the whole
        # value of the record is that a reader can check what it says.
        if previous != current:
            missing = sorted(previous - current)[:2]
            if missing:
                raise BacklogError(
                    f"{ERRATA_PATH}: a committed correction row was rewritten or removed in the "
                    "working tree: " + "; ".join(_row_identity(row) for row in missing)
                )
            added = sorted(current - previous)[:2]
            raise BacklogError(
                f"{ERRATA_PATH}: the working tree carries a correction row that is not committed: "
                + "; ".join(_row_identity(row) for row in added)
            )
        if not previous <= current:
            lost = sorted(previous - current)[:2]
            raise BacklogError(
                f"{ERRATA_PATH}: a committed correction row was rewritten or removed in the "
                "working tree: " + "; ".join(_row_identity(row) for row in lost)
            )


def _row_identity(row: str) -> str:
    """Task, commit and code of a record row, never truncated; the rest is preview."""

    columns = row.split("\t")
    identity = " ".join(columns[:3])
    rest = "\t".join(columns[3:])
    return identity + (f" ({rest[:40]}...)" if len(rest) > 40 else f" ({rest})" if rest else "")


def _under(path: str, scopes) -> bool:
    return any(
        path == scope or path.startswith(scope.rstrip("/") + "/") for scope in scopes
    )


# --- shape predicates ------------------------------------------------------
# Each returns None when the observed failure is the narrow bookkeeping form the
# code names, or a reason string when it is not.  A predicate that raises is
# treated as "could not be verified", which refuses the record.

Predicate = Callable[["ErrataIndex", BacklogError, Erratum], "str | None"]


def _fits_scope_widened(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    before = set(error.context.get("before", []))
    after = set(error.context.get("after", []))
    if not before <= after:
        return "scope was narrowed or replaced, not widened"
    added = sorted(after - before)
    if not added:
        return "no path was added"
    # The same allowlist the candidate-scope check enforces: a controlled change may
    # widen only into CONTROLLED_CHANGE_ALLOWED_SCOPES, a worker task never into a
    # worker-forbidden scope, and nothing into a state-forbidden scope.
    invalid = invalid_candidate_scopes(
        added, controlled_change=bool(error.context.get("controlled"))
    )
    if invalid:
        return "widening admits a scope the task may not change: " + ", ".join(invalid)
    if erratum.detail != ", ".join(added):
        return "the record does not quote exactly the paths that were added"
    return None


def _repository_path(reference: str) -> bool:
    return bool(reference) and not (
        reference.startswith(("/", "urn:", "#"))
        or "://" in reference
        or "#" in reference
        or "?" in reference
        or any(part in ("", ".", "..") for part in reference.split("/"))
    )


def _fits_reference_corrected(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    before = set(error.context.get("before", []))
    after = set(error.context.get("after", []))
    removed, added = sorted(before - after), sorted(after - before)
    if len(removed) != 1 or len(added) != 1:
        return "a reference correction replaces exactly one dangling reference with one real one"
    old, new = removed[0], added[0]
    # Only a plain repository path can be proved dangling or real by the object
    # store: an anchored, absolute or URL-form reference would be reported as
    # missing while its file exists, so such references are never a correction.
    for reference in (old, new):
        if not _repository_path(reference):
            return f"a reference correction covers plain repository paths only: {reference}"
    # The claim is that ``old`` was dangling and ``new`` real when the checkpoint
    # was made, so both facts are checked at the defect commit, not at HEAD.
    if index.is_file_at(erratum.commit, old):
        return f"removed reference existed at the defect commit, so it was not dangling: {old}"
    if not index.is_file_at(erratum.commit, new):
        return f"added reference is not a file at the defect commit: {new}"
    if Path(old).parent != Path(new).parent:
        return "the replacement is not a sibling of the dangling reference"
    if erratum.detail != f"{old} -> {new}":
        return "the record does not quote exactly the replaced reference"
    return None


CRITERION_LINE = re.compile(r"^- \[[ x]\] #[1-9][0-9]* ")


def _fits_criteria_appended(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    sections = error.context.get("sections") or {}
    if not sections:
        return "no section change was recorded"
    appended: list[str] = []
    for name in sorted(sections):
        old, new = sections[name]
        if name not in CRITERIA_SECTIONS:
            return f"{name} is not a criteria section"
        old_lines = old.strip().splitlines()
        new_lines = new.strip().splitlines()
        if len(old_lines) != len(new_lines):
            return f"{name}: a criterion was added or removed, not appended to"
        for old_line, new_line in zip(old_lines, new_lines):
            if new_line == old_line:
                continue
            # Only an existing criterion line can be appended to. A blank line is
            # a prefix of everything, so without this a whole new criterion could
            # be planted where a blank line stood; an appended clause must also
            # leave the line a single criterion, not open a new checkbox.
            if not old_line.strip() or not CRITERION_LINE.match(old_line):
                return f"{name}: a criterion was inserted rather than appended to"
            if not new_line.startswith(old_line):
                return f"{name}: a criterion was rewritten rather than appended to"
            clause = new_line[len(old_line):]
            if CRITERION_LINE.match(clause.strip()) or "\n" in clause:
                return f"{name}: the appended text is a new criterion, not a clause"
            appended.append(clause.strip())
    if not appended:
        return "no clause was appended"
    if erratum.detail != CLAUSE_SEPARATOR.join(appended):
        return "the record does not quote exactly the appended clauses, in order"
    return None


def _fits_predecessor_done(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    if error.context.get("predecessor_status") != "Done":
        return "the checkpoint predecessor was not Done"
    return None


def _fits_attempt_undercount(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    expected, found = error.context.get("expected"), error.context.get("found")
    if not isinstance(expected, int) or not isinstance(found, int) or found >= expected:
        return "the attempt was not an undercount"
    return None


def _fits_attempt_line_duplicated(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    if error.context.get("field") != "attempt":
        return "only a duplicated attempt line is a bookkeeping slip"
    if len(error.context.get("values") or []) != 1:
        return "the duplicated attempt lines disagree on the value"
    return None


def _fits_done_checkbox_lag(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    task = index.head_task(erratum.task)
    if task is None:
        return "task no longer exists at HEAD"
    if task.status != "Done":
        return "task is not Done at HEAD"
    for name in ("Acceptance Criteria", "Definition of Done"):
        for mark, _text in CHECKBOX_RE.findall(task.section(name)):
            if mark.casefold() != "x":
                return "the boxes are still unticked at HEAD"
    return None


def _evidence(task: Task, name: str) -> str | None:
    match = EVIDENCE_PATTERNS[name].search(task.section("Final Summary"))
    return match.group(1) if match else None


def _fits_dependency_declared_early(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    """A Done dependent whose dependency was reopened must have been re-verified since.

    Being Done again at HEAD is not enough: the reopened defect could have
    invalidated the dependent. The proof is chronological. Every task's gate runs
    the whole repository, so a later Done task whose recorded candidate descends
    from both the dependency's final integration and the dependent's integration,
    with a recorded PASS, re-executed the dependent after the dependency changed.
    """

    if error.context.get("status") != "Done":
        return "only a Done task can record an early dependency declaration"
    head = index.head()
    dependent = head.tasks.get(erratum.task)
    if dependent is None:
        return "dependent task no longer exists at HEAD"
    base = _evidence(dependent, "assigned_base")
    candidate = _evidence(dependent, "candidate")
    dependent_integration = _evidence(dependent, "integration")
    if base is None or candidate is None or dependent_integration is None:
        return "dependent has no replayable evidence at HEAD"
    touched_paths = index.changed_paths(base, candidate)
    for dependency_id in error.context.get("open_dependencies") or []:
        dependency = head.tasks.get(dependency_id)
        if dependency is None or dependency.status != "Done":
            return f"{dependency_id} is not Done at HEAD"
        dependency_integration = _evidence(dependency, "integration")
        if dependency_integration is None or not index.is_ancestor(
            dependency_integration, "HEAD"
        ):
            return f"{dependency_id}'s final integration is not in HEAD"
        touched = sorted(
            path for path in touched_paths if _under(path, dependency.modified_files)
        )
        if touched:
            return (
                f"the dependent's candidate touched {dependency_id}'s scope: "
                + ", ".join(touched[:3])
            )
        if not index.revalidated_after(
            dependency_integration,
            dependent_integration,
            exclude={erratum.task, dependency_id},
        ):
            return (
                f"no later full-repository verification descends from both "
                f"{dependency_id}'s final integration and the dependent's integration"
            )
    return None


def _front_matter_of(text: str) -> dict | None:
    """The task file's front matter as the same strict YAML the ledger loader uses."""

    front, _body = _split_front_matter(text)
    if front is None:
        return None
    try:
        loaded = yaml.load(front, Loader=StrictLoader)
    except yaml.YAMLError:
        return None
    return loaded if isinstance(loaded, dict) else None


def _labels_in(text: str) -> set[str] | None:
    """The labels a task file declares, or None when that declaration is unreadable.

    A missing key, a scalar (``labels: security``), a null or a mapping is not an
    empty label list: it is a file whose labels cannot be read. Calling it empty
    would turn the repair of a malformed declaration into "exactly the feature
    label was added", which is the one label change a record may cover.
    """

    front = _front_matter_of(text)
    if front is None:
        return None
    labels = front.get("labels")
    # The ledger's own rule for this field: a list of unique strings. Anything
    # else - a number, a null, a mapping, a nested list, a repeated value - is a
    # declaration that cannot be read, and coercing it would turn the repair of
    # a malformed one into "exactly the feature label was added".
    if not isinstance(labels, list) or any(not isinstance(item, str) for item in labels):
        return None
    if len(labels) != len(set(labels)):
        return None
    return set(labels)


def _fits_feature_label_added_later(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    task = index.head_task(erratum.task)
    if task is None:
        return "task no longer exists at HEAD"
    if FEATURE_LABEL not in task.labels:
        return "the task still lacks the feature label at HEAD"
    if "before" in error.context or "after" in error.context:
        before = set(error.context.get("before", []))
        after = set(error.context.get("after", []))
    else:
        # Raised while loading the ledger at the defect commit, with no transition
        # facts: derive them from the file's own front matter, parsed as YAML so
        # flow-style and quoted forms read the same as block style. The labels at
        # that commit and at HEAD must differ by exactly the feature label.
        historical = _labels_in(index.show(erratum.commit, task.path))
        if historical is None:
            return "the task file at the defect commit has no readable label list"
        before = historical
        after = set(task.labels)
    if not before <= after or after - before != {FEATURE_LABEL}:
        return "the label change was not exactly the addition of the feature label"
    return None


def _touches_are_plain_commits(index: "ErrataIndex", error: BacklogError) -> str | None:
    """Every commit that touched the file in the range is a plain descendant of the candidate.

    The invariant a record excuses is "one non-merge commit directly on the
    candidate". With more than one touch permitted, each of them still has to be
    a non-merge commit with exactly one parent, and each still has to descend
    from the candidate: being inside ``candidate..state_commit`` only means a
    commit is reachable from the end, which a merged side branch also is.

    The claim is exactly that and no more. A merge that leaves the task file
    alone is not a touch and is not asked about here; what such a commit brings
    into the branch is outside a Done record's subject, and is not enumerated by
    this validator at all - with or without a correction record.
    """

    for entry in error.context.get("touch_parents") or []:
        if len(entry) != 2:
            return "a commit that touched the task file in the range is a merge or has no parent"
    candidate = error.context.get("candidate")
    for touch in error.context.get("touches") or []:
        if not candidate or not index.is_ancestor(candidate, touch):
            return "a commit that touched the task file in the range does not descend from the candidate"
    return None


def _fits_done_state_commit_shape(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    parents = error.context.get("parents") or []
    candidate = error.context.get("candidate")
    if len(parents) != 2:
        return "the Done state commit is a merge or has no parent"
    merged = _touches_are_plain_commits(index, error)
    if merged is not None:
        return merged
    if not candidate or not index.is_ancestor(candidate, erratum.commit):
        return "the Done state commit does not descend from the candidate"
    evidences = error.context.get("evidences") or []
    if len(evidences) < 2 or any(item is None for item in evidences):
        return "the recorded evidence could not be read at every touch"
    if any(not item.get("candidate") for item in evidences):
        return "the recorded evidence is empty at one of the touches"
    if any(earlier != later for earlier, later in zip(evidences, evidences[1:])):
        return "a touch rewrote the recorded evidence; that is a supersession, not a shape defect"
    # The binding fields being equal is not enough. The narrative the reviewer
    # read sits in the same section, and rewriting it is a content change: a
    # shape record may not cover it, and no code does. Every commit that touched
    # the file must carry the same one, so a rewrite that is restored later is
    # not a shape defect either.
    summaries = error.context.get("summaries")
    if not summaries or any(summary is None for summary in summaries):
        return "the recorded summary could not be read at every touch"
    if len(set(summaries)) != 1:
        return "a touch rewrote the summary narrative, which is content, not commit shape"
    return None


def _fits_done_record_superseded(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    """A late Done record replaced an earlier one: prove every step, not just the ends.

    The evidence is read at every commit that touched the file after the
    candidate. Each consecutive change is a supersession in its own right and
    carries the whole chronological proof; proving only the first and the last
    record would let a fabricated record sit between two genuine ones.
    """

    parents = error.context.get("parents") or []
    if len(parents) != 2:
        return "the Done state commit is a merge or has no parent"
    merged = _touches_are_plain_commits(index, error)
    if merged is not None:
        return merged
    evidences = error.context.get("evidences") or []
    if len(evidences) < 2 or any(item is None for item in evidences):
        return "the recorded evidence could not be read at every touch"
    steps = [(earlier, later) for earlier, later in zip(evidences, evidences[1:]) if earlier != later]
    if not steps:
        return "no evidence was superseded"
    # A supersession explains the touches where the evidence changed. Every other
    # touch in the same range is still a shape defect and still has to leave the
    # recorded summary alone, narrative included.
    summaries = error.context.get("summaries") or []
    if len(summaries) != len(evidences) or any(summary is None for summary in summaries):
        return "the recorded summary could not be read at every touch"
    for index_of, (earlier, later) in enumerate(zip(evidences, evidences[1:])):
        if earlier == later and summaries[index_of] != summaries[index_of + 1]:
            return "a touch rewrote the summary narrative without superseding anything"
    for superseded, superseding in steps:
        for label, record in (("superseded", superseded), ("superseding", superseding)):
            if not (record.get("candidate") and record["candidate"] == record.get("reviewed_candidate") == record.get("integration")):
                return f"the {label} record is not itself bound: candidate, reviewed candidate and integration differ"
            if record.get("review_verdict") != "PASS" or record.get("verification_result") != "PASS":
                return f"the {label} record does not carry a PASS review verdict and verification result"
        if not (superseded.get("attempt", "").isdigit() and superseding.get("attempt", "").isdigit()):
            return "attempts are not both recorded"
        if int(superseding["attempt"]) != int(superseded["attempt"]) + 1:
            return "the superseding record is not the next attempt"
        old_candidate = superseded["candidate"]
        if not index.is_ancestor(old_candidate, "HEAD"):
            return "the superseded candidate was never integrated"
        if not index.is_ancestor(old_candidate, superseding.get("assigned_base", "")):
            return "the superseding attempt does not descend from the superseded candidate"
        # The superseded record must have been a real attempt, not an arbitrary
        # ancestor dressed as one: its candidate is replayed on its assigned base,
        # and the attempt that replay derives must be the attempt it claimed. A
        # claimed number alone would let a first attempt pose as the third and turn
        # any earlier candidate into a plausible predecessor.
        replay_error, replayed_attempt = index.replays(
            erratum.task, superseded.get("assigned_base", ""), old_candidate
        )
        if replay_error is not None:
            return f"the superseded candidate does not replay: {replay_error}"
        if replayed_attempt != int(superseded["attempt"]):
            return (
                f"the superseded record claims attempt {superseded['attempt']} but its candidate "
                f"replays as attempt {replayed_attempt}"
            )
    task = index.head_task(erratum.task)
    if task is None:
        return "task no longer exists at HEAD"
    final = evidences[-1]
    current = {name: _evidence(task, name) or "" for name in final}
    if final != current:
        return "the superseding evidence is not the evidence recorded at HEAD"
    if not index.is_ancestor(final.get("candidate", ""), erratum.commit):
        return "the Done state commit does not descend from the superseding candidate"
    return None


def _fits_done_state_sweep(index: "ErrataIndex", error: BacklogError, erratum: Erratum) -> str | None:
    changed = set(error.context.get("changed_paths") or [])
    task_path = error.context.get("task_path")
    if not task_path or task_path not in changed:
        return "the task file itself was not part of the commit"
    others = changed - {task_path}
    if not others:
        return "no other file changed, so this is not a sweep"
    stray = sorted(path for path in others if not path.startswith("backlog/tasks/"))
    if stray:
        return "the sweep changed non-ledger files: " + ", ".join(stray[:3])
    parents = error.context.get("parents") or []
    candidate = error.context.get("candidate")
    for sibling in sorted(others):
        if _tick_or_label_only(index, erratum.commit, sibling):
            continue
        if _is_own_done_commit(index, erratum.commit, parents, sibling):
            # The commit is that sibling's own Done record, validated by its own
            # replay; what makes this a sweep is that it also touched this task.
            continue
        return f"a sibling file changed beyond checkbox marks or the feature label: {sibling}"
    if candidate and parents == [erratum.commit, candidate]:
        # This is the task's own Done transition; its content is validated by
        # the Done-transition check, so only the stray sibling files are the sweep.
        return None
    if _tick_or_label_only(index, erratum.commit, task_path):
        return None
    return "the task file changed beyond checkbox marks or the feature label"


def _is_own_done_commit(index: "ErrataIndex", commit: str, parents: list[str], path: str) -> bool:
    """Whether ``commit`` is the Done record of the task whose file is ``path``.

    Being that record is what makes the sibling's content someone else's
    business: the Done transition validates it against that task's candidate.
    The transition reads one commit only — the sibling's last touch in HEAD — so
    an earlier commit that mutated the sibling and was quietly restored later is
    validated by nobody, and must not be exempt here.
    """

    task = index.task_at_path(path)
    if task is None or task.status != "Done" or len(parents) != 2:
        return False
    if _evidence(task, "candidate") != parents[1]:
        return False
    return index.last_touch(path) == commit


_FRONT_MATTER_RE = re.compile(r"^---\n(.*?)\n---\n(.*)\Z", re.S)


def _split_front_matter(text: str) -> tuple[str | None, str]:
    match = _FRONT_MATTER_RE.match(text)
    if match is None:
        return None, text
    return match.group(1) + "\n", match.group(2)


def _label_only_touch(old: str, new: str) -> bool:
    """Whether ``new`` differs from ``old`` by exactly one ``feature`` line inside ``labels:``.

    Location matters: a ``- feature`` line inserted anywhere else in the file is a
    content change, not a label addition.
    """

    _old_front, old_body = _split_front_matter(old)
    _new_front, new_body = _split_front_matter(new)
    if old_body != new_body:
        return False
    before, after = _front_matter_of(old), _front_matter_of(new)
    if before is None or after is None:
        return False
    if {key: value for key, value in before.items() if key != "labels"} != {
        key: value for key, value in after.items() if key != "labels"
    }:
        return False
    old_labels, new_labels = _labels_in(old), _labels_in(new)
    if old_labels is None or new_labels is None:
        return False
    return old_labels <= new_labels and new_labels - old_labels == {FEATURE_LABEL}


_HEADING_RE = re.compile(r"^##\s+(.+?)\s*$")


def _without_criteria_marks(text: str) -> str | None:
    """Normalise checkbox marks inside the real AC and DoD sections only.

    Sections are located by their ``## `` heading, not by marker comments, so an
    AC-marked span planted inside another section stays content. A file that
    declares either heading more than once is not a well-formed task file and
    returns None, which no tick-only comparison can satisfy.
    """

    # Headings and checkboxes are recognised on the fence-masked text, exactly as
    # the ledger's own section parser does, so a "## Acceptance Criteria" line or a
    # checkbox inside a fenced code block is content and never opens or ticks a
    # criteria section. The mask preserves line structure, so lines pair up.
    original_lines = text.splitlines(keepends=True)
    masked_lines = _mask_fenced_code(text).splitlines(keepends=True)
    if len(original_lines) != len(masked_lines):
        return None
    out: list[str] = []
    current: str | None = None
    seen: dict[str, int] = {}
    for original, masked in zip(original_lines, masked_lines):
        heading = _HEADING_RE.match(masked.rstrip("\r\n"))
        if heading is not None:
            current = heading.group(1).strip().casefold()
            if current in CRITERIA_SECTIONS:
                seen[current] = seen.get(current, 0) + 1
        if current in CRITERIA_SECTIONS and re.match(r"^- \[[ xX]\]", masked):
            out.append(re.sub(r"^(- \[)[ xX](\])", r"\1 \2", original))
        else:
            out.append(original)
    if any(count > 1 for count in seen.values()):
        return None
    return "".join(out)


def _tick_only_touch(old: str, new: str) -> bool:
    if old == new:
        return False
    old_norm, new_norm = _without_criteria_marks(old), _without_criteria_marks(new)
    return old_norm is not None and old_norm == new_norm


LEDGER_FILE_MODE = "100644"


def _tick_or_label_only(index: "ErrataIndex", commit: str, path: str) -> bool:
    """Whether a ledger task file changed only by checkbox marks or the feature label.

    The bytes are the last question, not the first. The path must be a plain
    ledger task file at both ends of the touch: a mode change, a symlink whose
    target bytes read like a task, or a stray text file under ``backlog/tasks/``
    is not "the same task with its boxes ticked".
    """

    for ref in (f"{commit}^", commit):
        if index.file_mode_at(ref, path) != LEDGER_FILE_MODE:
            return False
    try:
        old = index.show(f"{commit}^", path)
    except GitError:
        return False
    new = index.show(commit, path)
    for text in (old, new):
        front = _front_matter_of(text)
        if front is None or not isinstance(front.get("id"), str) or not front["id"]:
            return False
    # Front matter a file wrote about itself is not identity. The ledger decides
    # which paths are tasks, so the path must be one the ledger loads as a task;
    # otherwise a stray file under backlog/tasks/ could carry an invented id and
    # pass as a sibling whose boxes were ticked.
    if index.task_at_path(path) is None:
        return False
    return _tick_only_touch(old, new) or _label_only_touch(old, new)


PREDICATES: dict[str, Predicate] = {
    "CHECKPOINT_SCOPE_WIDENED": _fits_scope_widened,
    "CHECKPOINT_REFERENCE_CORRECTED": _fits_reference_corrected,
    "CHECKPOINT_CRITERIA_APPENDED": _fits_criteria_appended,
    "CHECKPOINT_PREDECESSOR_DONE": _fits_predecessor_done,
    "CHECKPOINT_ATTEMPT_UNDERCOUNT": _fits_attempt_undercount,
    "ATTEMPT_LINE_DUPLICATED": _fits_attempt_line_duplicated,
    "DONE_CHECKBOX_LAG": _fits_done_checkbox_lag,
    "DEPENDENCY_DECLARED_EARLY": _fits_dependency_declared_early,
    "FEATURE_LABEL_ADDED_LATER": _fits_feature_label_added_later,
    "DONE_STATE_COMMIT_SHAPE": _fits_done_state_commit_shape,
    "DONE_RECORD_SUPERSEDED": _fits_done_record_superseded,
    "DONE_STATE_SWEEP": _fits_done_state_sweep,
}
assert set(PREDICATES) == set(BOOKKEEPING_CODES), "every code needs a shape predicate"


class ErrataIndex:
    """Answer coded failures that fit their code, and report every misuse."""

    def __init__(self, errata: tuple[Erratum, ...], root: Path | str) -> None:
        self.root = Path(root).resolve()
        self._by_identity = {erratum.identity: erratum for erratum in errata}
        self._used: dict[tuple[str, str, str], str] = {}
        self._violations: list[str] = []
        self._head: Backlog | None = None
        self._revalidated: dict[tuple[str, str], bool] = {}
        for erratum in errata:
            self._require_real_commit(erratum)

    @classmethod
    def empty(cls) -> "ErrataIndex":
        """An index that answers nothing, which is the strict default."""

        return cls((), Path("."))

    # --- repository facts the predicates need -------------------------------

    def head(self) -> Backlog:
        if self._head is None:
            with corrections(None):
                self._head = load_backlog(self.root)
        return self._head

    def head_task(self, task_id: str) -> Task | None:
        return self.head().tasks.get(task_id)

    def task_at_path(self, path: str) -> Task | None:
        for task in self.head().tasks.values():
            if task.path == path:
                return task
        return None

    def last_touch(self, path: str) -> str | None:
        """The commit in HEAD that last changed ``path``: the state the ledger validates."""

        result = run_git(
            self.root,
            "rev-list",
            # The full history, for the same reason the range walk asks for it:
            # a simplified walk can name an older commit as the last touch when
            # the newest one sits on a merged branch.
            "--full-history",
            "--topo-order",
            "--max-count=1",
            "HEAD",
            "--",
            f":(top,literal){path}",
            check=False,
        )
        if result.returncode:
            return None
        try:
            return result.stdout.decode("ascii").strip() or None
        except UnicodeError:
            return None

    def is_file_at(self, ref: str, path: str) -> bool:
        """Whether ``path`` is a regular file at ``ref``.

        Existence alone is the wrong question: ``git cat-file -e`` succeeds for a
        directory too, so a reference "corrected" to a directory would read as
        pointing at something real. A reference names a document, so only a blob
        counts.
        """

        return self.file_mode_at(ref, path) in {"100644", "100755"}

    def file_mode_at(self, ref: str, path: str) -> str | None:
        """The Git mode of ``path`` at ``ref``, or None when it is not a single entry."""

        result = run_git(
            self.root,
            "ls-tree",
            "-z",
            "--full-tree",
            ref,
            "--",
            f":(top,literal){path}",
            check=False,
        )
        if result.returncode:
            return None
        try:
            entries = [item for item in result.stdout.decode("utf-8").split("\0") if item]
        except UnicodeError:
            return None
        if len(entries) != 1:
            return None
        try:
            mode, object_type, _rest = entries[0].split("\t", 1)[0].split(" ", 2)
        except ValueError:
            return None
        # A symlink or a gitlink is not a document, whatever its bytes read like.
        return mode if object_type == "blob" else None

    def show(self, ref: str, path: str) -> str:
        return git_bytes(self.root, "show", f"{ref}:{path}").decode("utf-8")

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        result = run_git(
            self.root, "merge-base", "--is-ancestor", ancestor, descendant, check=False
        )
        return result.returncode == 0

    def replays(self, task_id: str, base: str, candidate: str) -> tuple[str | None, int | None]:
        """Replay a historical candidate strictly and report the attempt it proves.

        A coded failure is still a failure here. The attempt returned is the one
        the checkpoint at the assigned base derives from the task's own history,
        never a number read from a summary a record's author wrote.
        """

        from verify_candidate import verify

        if not (base and candidate):
            return "no assigned base or candidate recorded", None
        try:
            with corrections(None):
                replay = verify(self.root, task_id, base, candidate, require_current_head=False)
        except BacklogError as exc:
            return str(exc), None
        return None, int(replay["attempt"])

    def revalidated_after(self, first: str, second: str, *, exclude: set[str]) -> bool:
        """Report whether a later Done task's PASS candidate descends from both commits."""

        key = (first, second)
        if key not in self._revalidated:
            found = False
            for task in self.head().tasks.values():
                if task.is_campaign or task.id in exclude or task.status != "Done":
                    continue
                later = _evidence(task, "candidate")
                if later is None or _evidence(task, "verification_result") != "PASS":
                    continue
                if self.is_ancestor(first, later) and self.is_ancestor(second, later):
                    found = True
                    break
            self._revalidated[key] = found
        return self._revalidated[key]

    def changed_paths(self, base: str, candidate: str) -> list[str]:
        raw = git_bytes(
            self.root,
            "diff-tree", "--no-commit-id", "--name-only", "-r", "-z",
            f"{base}..{candidate}",
        )
        return [item.decode("utf-8") for item in raw.split(b"\0") if item]

    def _require_real_commit(self, erratum: Erratum) -> None:
        try:
            resolved = git_bytes(
                self.root, "rev-parse", "--verify", f"{erratum.commit}^{{commit}}"
            )
        except GitError as error:
            raise BacklogError(
                f"{ERRATA_PATH}: correction for {erratum.task} names a commit that does "
                f"not exist: {erratum.commit}"
            ) from error
        if resolved.decode("ascii").strip() != erratum.commit:
            raise BacklogError(
                f"{ERRATA_PATH}: correction for {erratum.task} did not resolve to the "
                f"exact commit {erratum.commit}"
            )

    # --- the decision -------------------------------------------------------

    def observe(self, error: BacklogError) -> bool:
        """Report whether a recorded correction answers this exact coded failure.

        A failure without a code, task or commit can never be answered.  A record
        is honoured only when the failure also fits the code's shape predicate.
        The same defect may be observed again when the same ref is reloaded; a
        second observation that carries different facts is a second defect.
        """

        if error.code is None or error.task is None or error.commit is None:
            return False
        identity = (error.task, error.commit, error.code)
        erratum = self._by_identity.get(identity)
        if erratum is None:
            return False
        facts = json.dumps(error.context, sort_keys=True, default=str)
        if identity in self._used:
            if self._used[identity] == facts:
                return True
            self._violations.append(
                f"{ERRATA_PATH}: correction for {erratum.task} at {erratum.commit} was "
                f"asked to answer a second, different {erratum.code} failure; one record "
                "answers one defect"
            )
            return False
        try:
            reason = PREDICATES[error.code](self, error, erratum)
        except (GitError, OSError, ValueError, KeyError, BacklogError) as exc:
            reason = f"could not be verified: {exc}"
        if reason is not None:
            self._violations.append(
                f"{ERRATA_PATH}: correction for {erratum.task} at {erratum.commit} does "
                f"not fit {erratum.code}: {reason}"
            )
            return False
        self._used[identity] = facts
        return True

    def violations(self) -> tuple[str, ...]:
        return tuple(self._violations)

    def unused(self) -> tuple[Erratum, ...]:
        return tuple(
            erratum
            for identity, erratum in self._by_identity.items()
            if identity not in self._used
        )
