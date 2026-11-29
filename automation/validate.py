#!/usr/bin/env python3
"""Validate the lean implementation workflow and current task ledger."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from backlog_state import (
    ACTIVE_PATTERNS,
    Backlog,
    BacklogError,
    _deferred_demo_ids,
    _unchecked_human_demo_ids,
    EVIDENCE_PATTERNS,
    load_backlog,
    load_task_snapshot,
    read_task_snapshot,
    validate_task_contract_transition,
)
from current_spec import coverage, inventory
from decisions import Decision, DecisionError, load_decisions, task_blocking_decisions
from git_safe import git_text, run_git
from backlog_state import at_ref, corrections
from ledger_errata import ERRATA_PATH, ErrataIndex, assert_append_only, load as load_errata
from verify_candidate import (
    validate_active_checkpoint,
    validate_task_file_modes,
    verify as verify_candidate,
)


ROOT = Path(__file__).resolve().parents[1]
AUTOMATION = ROOT / "automation"
EXPECTED_ROLES = {"manager", "worker", "reviewer", "security-reviewer"}
EXPECTED_SKILLS = {
    "manage-campaign",
    "implement-task",
    "review-task",
    "recover-run",
    "verify-completion",
}
REMOVED_PATHS = (
    "backlog/snapshots",
    "backlog/scopes",
    "backlog/bootstrap-plans",
    "backlog/bootstrap-scopes",
    "backlog/runs",
    "backlog/records",
    "backlog/schemas",
    "automation/schemas",
    "automation/templates",
)



EVIDENCE_LABELS = {
    "attempt": re.compile(r"^Attempt:", re.MULTILINE),
    "assigned_base": re.compile(r"^Assigned base:", re.MULTILINE),
    "candidate": re.compile(r"^Candidate commit:", re.MULTILINE),
    "reviewed_candidate": re.compile(r"^Reviewed candidate:", re.MULTILINE),
    "review_verdict": re.compile(r"^Review verdict:", re.MULTILINE),
    "verification_result": re.compile(r"^Verification result:", re.MULTILINE),
    "integration": re.compile(r"^Integration commit:", re.MULTILINE),
}
EVIDENCE_FIELDS = (
    "attempt",
    "assigned_base",
    "candidate",
    "reviewed_candidate",
    "review_verdict",
    "verification_result",
    "integration",
)


def _evidence_at(root: Path, ref: str, path: str) -> dict[str, str] | None:
    """The replayable evidence fields of a task file's Final Summary at a ref.

    The summary is located by the ledger's own task parser, so a summary
    delimited by a heading alone reads the same as one wrapped in section
    markers. The file is parsed, not validated: evidence must stay legible at
    a commit whose file carries a defect, and whether that defect is answerable
    is decided elsewhere. Unparseable state yields None, which no shape record
    can answer.
    """

    try:
        task = read_task_snapshot(root, path, ref=ref)
    except (BacklogError, OSError, ValueError):
        return None
    summary = task.section("Final Summary")
    fields: dict[str, str] = {}
    for name in EVIDENCE_FIELDS:
        strict = EVIDENCE_PATTERNS[name].findall(summary)
        labelled = EVIDENCE_LABELS[name].findall(summary)
        # Evidence that is stated more than once is ambiguous, not readable: a
        # touch that adds or removes a contradictory line must not compare
        # equal on either side. The attempt field alone tolerates a narrative
        # duplicate beside one strict value, which is the recorded
        # ATTEMPT_LINE_DUPLICATED shape; every binding field is protected in
        # any form, so a second "Review verdict:" line, PASS or not, is fatal.
        if len(strict) > 1 or (name != "attempt" and len(labelled) > 1):
            return None
        fields[name] = strict[0] if strict else ""
    return fields


def _touches_after(root: Path, path: str, candidate: str, state_commit: str) -> list[str]:
    """Every commit in ``candidate..state_commit`` that changed ``path``, oldest first.

    The Done record is the first of them and the state commit the last. Each one
    left the task file in a state somebody has to answer for, so each is compared
    with the reviewed candidate.
    """

    result = run_git(
        root,
        "rev-list",
        # Without --full-history Git simplifies the walk: a commit that changed
        # the file on a merged branch can be omitted when the merge result
        # matches one parent, which is exactly the shape a plant-and-restore
        # takes. Every commit that touched the file has to be listed.
        "--full-history",
        # Ancestors before descendants: with a merged branch in the range the
        # default ordering is by date, which would make the earliest touch land
        # anywhere in the list.
        "--topo-order",
        "--reverse",
        f"{candidate}..{state_commit}",
        "--",
        f":(top,literal){path}",
        check=False,
    )
    if result.returncode:
        raise BacklogError(f"{path}: cannot read the task file's history after the candidate")
    try:
        return result.stdout.decode("ascii").split()
    except UnicodeError as exc:
        raise BacklogError(f"{path}: cannot read the task file's history after the candidate") from exc


def _summary_at(root: Path, ref: str, path: str) -> str | None:
    """The Final Summary section's own bytes at a ref, or None when unreadable.

    The raw section text, not the reading view: ``Task.section`` masks fenced
    code and strips section markers, which is right for locating fields and
    wrong for proving the section unchanged — two different fenced blocks would
    compare equal and a rewritten story would pass as an untouched one.
    """

    try:
        return read_task_snapshot(root, path, ref=ref).sections.get("final summary", "")
    except (BacklogError, OSError, ValueError):
        return None


def validate_active_history(
    root: Path,
    backlog: Backlog,
    head: str,
    errata: ErrataIndex | None = None,
) -> list[str]:
    """Validate the recoverable checkpoint A for each active/Rework task.

    A coded failure answered by ``errata`` is an observation, not an exit: the
    checks after it still run. Without an index nothing is answered.
    """

    errata = ErrataIndex.empty() if errata is None else errata
    with corrections(errata):
        return _validate_active_history(root, backlog, head, errata)


def _validate_active_history(
    root: Path, backlog: Backlog, head: str, errata: ErrataIndex
) -> list[str]:
    errors: list[str] = []
    for task in backlog.tasks.values():
        if task.is_campaign or task.status not in {"In Progress", "Rework"}:
            continue
        state_log = run_git(
            root,
            "log",
            "--format=%H",
            "--max-count=1",
            head,
            "--",
            f":(top,literal){task.path}",
            check=False,
        )
        try:
            checkpoint = state_log.stdout.decode("ascii").strip()
        except UnicodeError:
            checkpoint = ""
        if state_log.returncode or not checkpoint:
            errors.append(f"{task.path}: active-task checkpoint is missing from HEAD")
            continue
        attempts = ACTIVE_PATTERNS["attempt"].findall(
            task.section("Implementation Notes")
        )
        if len(attempts) != 1:
            errors.append(f"{task.path}: active-task checkpoint has no unique attempt")
            continue
        try:
            validate_active_checkpoint(
                root,
                checkpoint,
                task.id,
                task.path,
                int(attempts[0]),
            )
        except (BacklogError, OSError, ValueError) as exc:
            errors.append(f"{task.path}: active-task checkpoint is invalid: {exc}")
    return errors


def validate_decision_states(backlog: Backlog, decisions: dict[str, Decision]) -> list[str]:
    """Reject unresolved declared decisions on active, reviewed or final state."""

    errors: list[str] = []
    for task in backlog.tasks.values():
        try:
            unresolved = task_blocking_decisions(task, decisions)
        except DecisionError as exc:
            errors.append(str(exc))
            continue
        if unresolved and task.status in {"In Progress", "Rework", "Demo Pending", "Done"}:
            errors.append(
                f"{task.path}: {task.status} task has unresolved declared decisions: "
                + ", ".join(unresolved)
            )
    return errors


def validate_demo_matrix(rows: object, backlog: Backlog) -> list[str]:
    """Smoke-check the final walkthrough's per-AC evidence rows against the ledger."""

    if not isinstance(rows, list):
        return ["final walkthrough demo matrix must be a list"]
    keys = {
        "sequence",
        "task",
        "candidate",
        "ac_id",
        "selected_profile",
        "run_environment",
        "command",
        "observation",
    }
    expected: set[tuple[str, str, int]] = set()
    errors: list[str] = []
    for task in backlog.tasks.values():
        if task.is_campaign or task.status not in {"Demo Pending", "Done"}:
            continue
        summary = task.section("Final Summary")
        try:
            identifiers = _deferred_demo_ids(task, summary)
        except BacklogError as exc:
            errors.append(str(exc))
            continue
        candidate = EVIDENCE_PATTERNS["candidate"].search(summary)
        if identifiers and candidate is None:
            errors.append(f"{task.path}: demo matrix source has no candidate binding")
            continue
        if candidate is not None:
            expected.update((task.id, candidate.group(1), identifier) for identifier in identifiers)

    actual: list[tuple[str, str, int]] = []
    previous_sequence = 0
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != keys:
            errors.append(f"demo matrix row {index + 1} has an invalid field set")
            continue
        sequence = row["sequence"]
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence <= previous_sequence:
            errors.append(f"demo matrix row {index + 1} has a non-increasing sequence")
        elif isinstance(sequence, int):
            previous_sequence = sequence
        if any(not isinstance(row[name], str) or not row[name].strip() for name in (
            "task", "candidate", "selected_profile", "run_environment", "command", "observation"
        )):
            errors.append(f"demo matrix row {index + 1} has an empty required value")
            continue
        if not re.fullmatch(r"[0-9a-f]{40}", row["candidate"]):
            errors.append(f"demo matrix row {index + 1} has an invalid candidate SHA")
            continue
        ac_id = row["ac_id"]
        if not isinstance(ac_id, int) or isinstance(ac_id, bool) or ac_id <= 0:
            errors.append(f"demo matrix row {index + 1} has an invalid AC identifier")
            continue
        actual.append((row["task"], row["candidate"], ac_id))
    if len(actual) != len(set(actual)):
        errors.append("demo matrix contains duplicate task/candidate/AC rows")
    if set(actual) != expected:
        errors.append("demo matrix task, candidate and AC identities do not exactly match the ledger")
    return errors


def validate_done_history(
    root: Path,
    backlog: Backlog,
    head: str,
    errata: ErrataIndex | None = None,
) -> list[str]:
    """Replay each Demo Pending/Done lifecycle from its assigned base.

    A coded failure answered by ``errata`` is an observation, not an exit: the
    remaining checks for that task still run. Without an index nothing is
    answered.
    """

    errata = ErrataIndex.empty() if errata is None else errata
    with corrections(errata):
        return _validate_done_history(root, backlog, head, errata)


REBASE_MAP_PATH = Path("automation/rebase-map.tsv")


def _load_rebase_map(root: Path, head: str) -> dict[str, str]:
    """Load verified pre-rebase -> integrated-commit SHA translations.

    Each entry binds a historical pre-rebase SHA to its integrated commit in
    ``head`` by exact Git tree SHA so rebased campaign records still undergo
    full candidate, contract-transition and ancestry verification.
    """
    path = root / REBASE_MAP_PATH
    if not path.is_file():
        return {}
    mapping: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        old_sha, new_sha, expected_tree, _task_id, _role = parts
        if not (
            re.fullmatch(r"[0-9a-f]{40}", old_sha)
            and re.fullmatch(r"[0-9a-f]{40}", new_sha)
            and re.fullmatch(r"[0-9a-f]{40}", expected_tree)
        ):
            continue
        tree_proc = run_git(
            root, "rev-parse", "--verify", f"{new_sha}^{{tree}}", check=False
        )
        if tree_proc.returncode != 0:
            continue
        if tree_proc.stdout.decode("ascii", errors="replace").strip() != expected_tree:
            continue
        anc = run_git(root, "merge-base", "--is-ancestor", new_sha, head, check=False)
        if anc.returncode == 0:
            mapping[old_sha] = new_sha
    return mapping


def _validate_done_history(
    root: Path, backlog: Backlog, head: str, errata: ErrataIndex
) -> list[str]:
    errors: list[str] = []
    rebase_map = _load_rebase_map(root, head)
    for task in backlog.tasks.values():
        if task.is_campaign or task.status not in {"Demo Pending", "Done"}:
            continue
        summary = task.section("Final Summary")
        base_match = EVIDENCE_PATTERNS["assigned_base"].search(summary)
        candidate_match = EVIDENCE_PATTERNS["candidate"].search(summary)
        attempt_match = EVIDENCE_PATTERNS["attempt"].search(summary)
        base = base_match.group(1) if base_match else None
        candidate = candidate_match.group(1) if candidate_match else None
        if base in rebase_map:
            old_anc = run_git(root, "merge-base", "--is-ancestor", base, head, check=False)
            if old_anc.returncode != 0:
                base = rebase_map[base]
        if candidate in rebase_map:
            old_anc = run_git(root, "merge-base", "--is-ancestor", candidate, head, check=False)
            if old_anc.returncode != 0:
                candidate = rebase_map[candidate]
        final_attempt = int(attempt_match.group(1)) if attempt_match else None
        if base is None or candidate is None or final_attempt is None:
            errors.append(f"{task.path}: task state has no replayable attempt/base/candidate evidence")
            continue
        try:
            replay = verify_candidate(
                root,
                task.id,
                base,
                candidate,
                require_current_head=False,
            )
        except (BacklogError, OSError, ValueError) as exc:
            errors.append(f"{task.path}: candidate replay failed: {exc}")
            continue
        if replay["attempt"] != final_attempt:
            errors.append(f"{task.path}: final attempt does not match assigned-base attempt")
        try:
            candidate_backlog = load_backlog(root, ref=candidate)
            candidate_task = candidate_backlog.tasks.get(task.id)
            if candidate_task is None:
                raise BacklogError(f"{task.path}: candidate does not contain its task")
            demo_status_supported = "Demo Pending" in candidate_backlog.config.get("statuses", ())
        except (BacklogError, OSError, ValueError) as exc:
            errors.append(f"{task.path}: candidate task state cannot be read: {exc}")
            continue
        # The state commit is the newest commit in HEAD that touched the task
        # file, and the range is every touch between the candidate and it. Both
        # ask Git for the full history in topological order: the simplified walk
        # omits a merged branch's touches and can name an older commit as the
        # last one.
        state_log = run_git(
            root,
            "rev-list",
            "--full-history",
            "--topo-order",
            "--max-count=1",
            head,
            "--",
            f":(top,literal){task.path}",
            check=False,
        )
        try:
            state_commit = state_log.stdout.decode("ascii").strip()
        except UnicodeError:
            state_commit = ""
        touches: list[str] = []
        if state_commit:
            try:
                touches = _touches_after(root, task.path, candidate, state_commit)
            except (BacklogError, OSError, ValueError) as exc:
                errors.append(f"{task.path}: {exc}")
        if state_log.returncode or not state_commit:
            errors.append(f"{task.path}: task state commit is missing from HEAD")
        else:
            parent_line = run_git(
                root,
                "rev-list",
                "--parents",
                "-n",
                "1",
                state_commit,
                check=False,
            )
            try:
                state_history = parent_line.stdout.decode("ascii").split()
            except UnicodeError:
                state_history = []
            parent_by_touch: list[list[str]] = []
            for touch in touches:
                line = run_git(root, "rev-list", "--parents", "-n", "1", touch, check=False)
                try:
                    parent_by_touch.append(line.stdout.decode("ascii").split())
                except UnicodeError:
                    parent_by_touch.append([])
            first_status = _snapshot_status(root, task.path, touches[0]) if touches else None
            demo_summary = task.section("Final Summary")
            demo_lifecycle = (
                task.status == "Demo Pending"
                or first_status == "Demo Pending"
                or re.search(r"^Deferred human-demo ACs:", demo_summary, re.MULTILINE)
                is not None
                or (demo_status_supported and bool(_unchecked_human_demo_ids(candidate_task)))
            )
            expected_count = (
                1
                if task.status == "Demo Pending" or first_status != "Demo Pending"
                else 2
            )
            chain_shape = bool(touches) and touches[-1] == state_commit
            if demo_lifecycle:
                chain_shape = chain_shape and len(touches) == expected_count
                if expected_count == 2:
                    pending_parents = parent_by_touch[0] if len(parent_by_touch) == 2 else []
                    done_parents = parent_by_touch[1] if len(parent_by_touch) == 2 else []
                    chain_shape = chain_shape and pending_parents == [touches[0], candidate]
                    chain_shape = chain_shape and len(done_parents) == 2 and done_parents[0] == touches[1]
                    if len(done_parents) == 2 and done_parents[0] == touches[1]:
                        ancestry = run_git(
                            root,
                            "merge-base",
                            "--is-ancestor",
                            touches[0],
                            done_parents[1],
                            check=False,
                        )
                        chain_shape = chain_shape and ancestry.returncode == 0
                elif len(touches) == 1:
                    chain_shape = chain_shape and parent_by_touch == [[touches[0], candidate]]
            else:
                chain_shape = chain_shape and len(touches) == 1
                if len(touches) == 1:
                    chain_shape = chain_shape and parent_by_touch == [[touches[0], candidate]]
            if (
                parent_line.returncode
                or not chain_shape
                or state_history != (parent_by_touch[-1] if parent_by_touch else [])
            ):
                # A later touch that left the recorded evidence untouched is a
                # commit-shape defect; one that replaced it is a supersession and
                # must prove its chronology. Which of the two it is has to be
                # decided over the whole range of touches, not at its last step:
                # one further commit that leaves the summary alone would
                # otherwise turn a replaced Done record into a shape defect and
                # skip every chronological proof.
                range_refs = touches or [f"{state_commit}^", state_commit]
                # The pending checkpoint and final closure are the only two
                # task-file touches in this lifecycle. Unrelated campaign
                # commits may sit between them, but each task touch remains
                # subject to the same evidence and task-only checks.
                evidences = [_evidence_at(root, ref, task.path) for ref in range_refs]
                superseded = all(item is not None for item in evidences) and any(
                    earlier != later for earlier, later in zip(evidences, evidences[1:])
                )
                # The narrative around those fields is part of the reviewed
                # record too: a shape defect leaves the whole summary alone at
                # every one of those commits.
                narratives = [_summary_at(root, ref, task.path) for ref in range_refs]
                shape = BacklogError(
                    f"{task.path}: Done state must be one non-merge commit directly on candidate "
                    "or a Demo Pending checkpoint followed by a task-only closure descended from it",
                    code="DONE_RECORD_SUPERSEDED" if superseded else "DONE_STATE_COMMIT_SHAPE",
                    task=task.id,
                    commit=state_commit,
                    context={
                        "parents": list(state_history),
                        "touches": touches,
                        "touch_parents": parent_by_touch,
                        "candidate": candidate,
                        "evidences": evidences,
                        "summaries": narratives,
                    },
                )
                if not errata.observe(shape):
                    errors.append(str(shape.unanswered()))
            # Every commit that touched the task file after the candidate is asked
            # the same question, not only the last one: a commit that swept other
            # files in mid-history is the same defect wherever it sits.
            for ref in touches or [state_commit]:
                ref_parents = run_git(
                    root, "rev-list", "--parents", "-n", "1", ref, check=False
                )
                try:
                    ref_history = ref_parents.stdout.decode("ascii").split()
                except UnicodeError:
                    ref_history = []
                ref_diff = run_git(
                    root,
                    "diff-tree",
                    "--root",
                    "--no-commit-id",
                    "--name-only",
                    "-r",
                    "-z",
                    ref,
                    check=False,
                )
                changed_paths: set[str] = set()
                if ref_diff.returncode == 0:
                    try:
                        changed_paths = {
                            item.decode("utf-8")
                            for item in ref_diff.stdout.split(b"\0")
                            if item
                        }
                    except UnicodeError:
                        pass
                if ref_diff.returncode or changed_paths != {task.path}:
                    sweep = BacklogError(
                        f"{task.path}: Done state commit must change only the task file",
                        code="DONE_STATE_SWEEP",
                        task=task.id,
                        commit=ref,
                        context={
                            "changed_paths": sorted(changed_paths),
                            "task_path": task.path,
                            "candidate": candidate,
                            "parents": list(ref_history),
                        },
                    )
                    if not errata.observe(sweep):
                        errors.append(str(sweep.unanswered()))
            if not parent_line.returncode:
                # Run the Done transition even when the commit shape was answered:
                # an answered failure must never reduce coverage of what follows.
                # It runs on every commit that touched the task file after the
                # candidate, not only on the last one. While one touch was
                # mandatory, the endpoint was the whole history; once a record
                # can legitimise a second touch, content planted at any commit
                # in between and restored before HEAD would be validated by
                # nobody.
                try:
                    touches = _touches_after(root, task.path, candidate, state_commit)
                    if state_commit not in touches:
                        raise BacklogError(
                            f"{task.path}: Done state commit is not among the task file's own touches"
                        )
                except (BacklogError, OSError, ValueError) as exc:
                    errors.append(
                        f"{task.path}: Done state rewrites the reviewed planning "
                        f"contract: {exc}"
                    )
                    touches = []
                previous_task = candidate_task
                if demo_lifecycle and len(touches) != expected_count:
                    errors.append(
                        f"{task.path}: expected {expected_count} state checkpoint(s) after the candidate"
                    )
                for touch in (touches if previous_task is not None else []):
                    # One touch at a time: a defect at an early one must not hide
                    # what the later ones did. The state commit keeps being read
                    # through the whole ledger, as it always was; the touches
                    # before it are a question about this task's own file, so
                    # they are read as that file alone.
                    try:
                        validate_task_file_modes(root, task.path, candidate, touch)
                        with at_ref(touch):
                            if demo_lifecycle or touch == state_commit:
                                touched_task = load_backlog(root, ref=touch).tasks.get(task.id)
                            else:
                                touched_task = load_task_snapshot(root, task.path, ref=touch)
                            if touched_task is None:
                                raise BacklogError(
                                    f"{task.path}: task-state transition cannot resolve both states"
                                )
                            if demo_lifecycle and previous_task.status in {"In Progress", "Rework"} and touched_task.status == "Demo Pending":
                                phase = "demo_pending"
                            elif demo_lifecycle and previous_task.status == "Demo Pending" and touched_task.status == "Done":
                                phase = "demo_done"
                            elif not demo_lifecycle and not demo_status_supported:
                                phase = "done_legacy"
                            else:
                                phase = "done"
                            validate_task_contract_transition(
                                previous_task if demo_lifecycle else candidate_task,
                                touched_task,
                                phase=phase,
                            )
                            if demo_lifecycle:
                                previous_task = touched_task
                    except (BacklogError, OSError, ValueError) as exc:
                        errors.append(
                            f"{task.path}: Done state rewrites the reviewed planning "
                            f"contract: {exc}"
                        )
        ancestor = run_git(
            root, "merge-base", "--is-ancestor", candidate, head, check=False
        )
        if ancestor.returncode:
            errors.append(f"{task.path}: reviewed candidate is not integrated in HEAD")
    return errors


def _snapshot_status(root: Path, path: str, ref: str) -> str | None:
    try:
        return read_task_snapshot(root, path, ref=ref).status
    except (BacklogError, OSError, ValueError):
        return None


def validate_record_state(root: Path, backlog: Backlog, head: str) -> list[str]:
    """Replay the ledger under its correction record and report the record's own health.

    Three properties travel together and are wired here rather than inside the
    replay, so they can be exercised as one: the record is append-only over its
    whole history, a row that does not fit its code is a violation, and a row
    that answers nothing is an error rather than a tolerated leftover.
    """

    errors: list[str] = []
    assert_append_only(root)
    errata = ErrataIndex(load_errata(root), root)
    if head:
        errors.extend(validate_active_history(root, backlog, head, errata))
    errors.extend(validate_done_history(root, backlog, head, errata))
    errors.extend(errata.violations())
    errors.extend(
        f"{ERRATA_PATH}: correction for {erratum.task} at {erratum.commit} "
        f"answers no {erratum.code} failure"
        for erratum in errata.unused()
    )
    return errors


def validate() -> list[str]:
    errors: list[str] = []
    try:
        backlog = load_backlog(ROOT)
    except (BacklogError, OSError, UnicodeError) as exc:
        errors.append(str(exc))
        backlog = None
    try:
        spec = inventory(ROOT)
    except (OSError, UnicodeError, ValueError) as exc:
        errors.append(str(exc))
        spec = None
    try:
        decisions = load_decisions(ROOT)
    except (DecisionError, OSError, UnicodeError, ValueError) as exc:
        errors.append(str(exc))
        decisions = None

    roles = {path.stem for path in (AUTOMATION / "roles").glob("*.md") if path.name != "README.md"}
    if roles != EXPECTED_ROLES:
        errors.append(f"role set differs: expected {sorted(EXPECTED_ROLES)}, found {sorted(roles)}")
    skills = {
        path.parent.name
        for path in (AUTOMATION / "skills").glob("*/SKILL.md")
    }
    if skills != EXPECTED_SKILLS:
        errors.append(f"skill set differs: expected {sorted(EXPECTED_SKILLS)}, found {sorted(skills)}")

    package = json.loads((AUTOMATION / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((AUTOMATION / "package-lock.json").read_text(encoding="utf-8"))
    pinned = package.get("devDependencies", {}).get("backlog.md")
    locked = lock.get("packages", {}).get("node_modules/backlog.md", {}).get("version")
    if pinned != "1.48.0" or locked != pinned:
        errors.append("Backlog.md must be exactly pinned and locked at 1.48.0")
    for path in REMOVED_PATHS:
        target = ROOT / path
        meaningful = target.is_file() or any(
            item.is_file()
            and "__pycache__" not in item.parts
            and item.suffix != ".pyc"
            for item in target.rglob("*")
        ) if target.exists() else False
        if meaningful:
            errors.append(f"obsolete workflow path still contains files: {path}")

    generated = subprocess.run(
        [sys.executable, str(AUTOMATION / "generators/render_agent_definitions.py"), "--check"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if generated.returncode:
        errors.extend(line for line in generated.stderr.splitlines() if line)
    if backlog is not None and backlog.tasks:
        if decisions is not None:
            errors.extend(validate_decision_states(backlog, decisions))
        report = coverage(ROOT, backlog)
        if not report["complete"]:
            errors.append(
                f"implementation plan misses {report['missing_count']} current-doc obligations"
            )
        try:
            head = git_text(ROOT, "rev-parse", "--verify", "HEAD^{commit}")
        except ValueError as exc:
            errors.append(str(exc))
            head = ""
        errors.extend(validate_record_state(ROOT, backlog, head))
    if spec is not None and not spec.identifiers:
        errors.append("current specification inventory is empty")
    return errors


def main() -> int:
    try:
        errors = validate()
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
        errors = [str(exc)]
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    backlog = load_backlog(ROOT)
    counts = {name: len(values) for name, values in inventory(ROOT).categories.items()}
    print(
        "Validated lean automation: "
        f"{len(EXPECTED_ROLES)} roles, {len(EXPECTED_SKILLS)} skills, "
        f"{len(backlog.tasks)} Backlog.md tasks, current-doc inventory {counts}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
