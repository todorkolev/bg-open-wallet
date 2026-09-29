#!/usr/bin/env python3
"""Check prerequisites for planning, dispatching or one exact task attempt.

The plan and dispatch phases check repository state only. The task-bound
pre-work and pre-candidate phases bind one committed checkpoint A to the
campaign HEAD, its registered worker worktree and external evidence; pre-work
then runs the devcontainer and agent-toolchain doctor from that worktree. No
phase assesses provider access, credentials, product toolchains, resource
limits or network policy, and none starts generation, builds or commits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from backlog_state import (
    ACTIVE_PATTERNS,
    SHA_RE,
    TASK_ID_RE,
    BacklogError,
    Task,
    load_backlog,
)
from current_spec import coverage
from decisions import (
    DecisionError,
    load_decisions,
    runnable_task_ids,
    task_blocking_decisions,
    unresolved_p0,
)
from git_safe import git_env, run_git
from verify_candidate import _contains, validate_active_checkpoint


EXPECTED_BACKLOG_VERSION = "1.48.0"
PINNED_SOURCE_PATHS = (
    "upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications",
    "upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog",
)
PINNED_SOURCE_DOCUMENTS = {
    PINNED_SOURCE_PATHS[0]: "docs/technical-specifications/ts3-wallet-unit-attestation.md",
    PINNED_SOURCE_PATHS[1]: "rulebooks/pid/pid-rulebook.md",
}
TASK_BOUND_PHASES = ("pre-work", "pre-candidate")
DEV_DOCTOR = ("make", "dev-doctor")
CRCP_NONE = "NONE; no known open or recurrent findings"
PHASE_B = "CRCP-PHASE-B.json"
PHASE_B_SCHEMA = "bgow.crcp-phase-b.v1"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _run(repo: Path, command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=git_env(),
    )


def _open_p0_questions(repo: Path) -> list[str]:
    """Compatibility helper retained for focused tests and callers."""

    return unresolved_p0(load_decisions(repo))


def check(repo: Path | str, phase: str) -> dict[str, object]:
    root = Path(repo).resolve()
    blockers: list[str] = []
    git_top = run_git(root, "rev-parse", "--show-toplevel", check=False)
    try:
        observed_top = Path(git_top.stdout.decode("utf-8").strip()).resolve()
    except UnicodeError:
        observed_top = Path()
    if git_top.returncode or observed_top != root:
        blockers.append("NOT_GIT_ROOT")
        branch = None
        head = None
        dirty = None
    else:
        branch_result = run_git(root, "symbolic-ref", "--quiet", "--short", "HEAD", check=False)
        branch = branch_result.stdout.decode("utf-8").strip() if branch_result.returncode == 0 else None
        head_result = run_git(root, "rev-parse", "--verify", "HEAD^{commit}", check=False)
        head = head_result.stdout.decode("ascii").strip() if head_result.returncode == 0 else None
        dirty_result = run_git(
            root, "status", "--porcelain=v1", "--untracked-files=all", check=False
        )
        dirty = bool(dirty_result.stdout) if dirty_result.returncode == 0 else None
        if branch is None:
            blockers.append("DETACHED_HEAD")
        if head is None:
            blockers.append("HEAD_NOT_COMMITTED")
        if dirty is None:
            blockers.append("WORKTREE_STATUS_UNAVAILABLE")
        if dirty:
            blockers.append("DIRTY_WORKTREE")

    docs = _run(root, [str(root / "scripts/check-docs")])
    if docs.returncode:
        blockers.append("DOCUMENTATION_INVALID")
    backlog_cli = _run(root, [str(root / "automation/bin/backlog"), "--version"])
    observed_version = backlog_cli.stdout.strip() if backlog_cli.returncode == 0 else None
    if observed_version != EXPECTED_BACKLOG_VERSION:
        blockers.append("BACKLOG_CLI_MISSING_OR_WRONG_VERSION")

    decisions = load_decisions(root)
    unresolved = unresolved_p0(decisions)
    backlog = load_backlog(root, ref=head) if head else load_backlog(root)
    coverage_report = coverage(root, backlog) if backlog.tasks else None
    task_decision_blockers: dict[str, list[str]] = {}
    for task in backlog.tasks.values():
        blocked = list(task_blocking_decisions(task, decisions))
        if blocked:
            task_decision_blockers[task.id] = blocked
    runnable = runnable_task_ids(backlog, decisions) if backlog.tasks else []
    if phase == "dispatch":
        if branch in {"main", "master"}:
            blockers.append("CAMPAIGN_BRANCH_REQUIRED")
        if not backlog.tasks:
            blockers.append("IMPLEMENTATION_PLAN_MISSING")
        elif coverage_report and not coverage_report["complete"]:
            blockers.append("IMPLEMENTATION_PLAN_INCOMPLETE")
        if backlog.campaign and backlog.campaign.id in task_decision_blockers:
            blockers.append("UNRESOLVED_CAMPAIGN_DECISIONS")
        pending = [
            task
            for task in backlog.tasks.values()
            if not task.is_campaign and task.status == "To Do"
        ]
        if pending and not runnable:
            blockers.append("NO_REPOSITORY_RUNNABLE_TASKS")

    return {
        "phase": phase,
        "ready": not blockers,
        "branch": branch,
        "commit": head,
        "working_tree_dirty": dirty,
        "backlog_version": observed_version,
        "unresolved_p0_questions": unresolved,
        "coverage": coverage_report,
        "runnable_task_ids": runnable,
        "task_decision_blockers": task_decision_blockers,
        "blockers": sorted(set(blockers)),
        "repository_checks_only": True,
        "provider_toolchain_credentials_environment_checked": False,
        "does_not_start_or_dispatch": True,
    }


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _pre_work_inputs(root: Path, base: str) -> list[str]:
    """Read the two A gitlinks and local Backlog CLI without provisioning either."""

    blockers: list[str] = []
    for relative in PINNED_SOURCE_PATHS:
        entry = run_git(root, "ls-tree", base, "--", relative, check=False)
        match = re.fullmatch(
            rf"160000 commit ([0-9a-f]{{40}})\t{re.escape(relative)}\n?",
            entry.stdout.decode("ascii", "replace"),
        )
        if entry.returncode or match is None:
            blockers.append(f"SOURCE_GITLINK_INVALID:{relative}")
            continue
        checkout = root / relative
        if not checkout.is_dir() or checkout.is_symlink():
            blockers.append(f"SOURCE_CHECKOUT_UNAVAILABLE:{relative}")
            continue
        top = run_git(checkout, "rev-parse", "--show-toplevel", check=False)
        head = run_git(checkout, "rev-parse", "--verify", "HEAD^{commit}", check=False)
        if top.returncode or Path(top.stdout.decode("utf-8", "replace").strip()).resolve() != checkout:
            blockers.append(f"SOURCE_CHECKOUT_UNAVAILABLE:{relative}")
        elif head.returncode or head.stdout.decode("ascii", "replace").strip() != match[1]:
            blockers.append(f"SOURCE_PIN_MISMATCH:{relative}")
        else:
            document = checkout / PINNED_SOURCE_DOCUMENTS[relative]
            try:
                document.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                blockers.append(f"SOURCE_DOCUMENT_UNAVAILABLE:{relative}/{PINNED_SOURCE_DOCUMENTS[relative]}")

    wrapper = root / "automation/bin/backlog"
    binary = root / "automation/node_modules/.bin/backlog"
    try:
        local = binary.resolve(strict=True).is_relative_to(root / "automation/node_modules")
        usable = (
            wrapper.is_file() and not wrapper.is_symlink() and os.access(wrapper, os.X_OK)
            and binary.is_file() and os.access(binary, os.X_OK) and local
        )
        version = _run(root, [str(wrapper), "--version"]) if usable else None
    except (OSError, UnicodeError):
        version = None
    if version is None or version.returncode or version.stdout.strip() != EXPECTED_BACKLOG_VERSION:
        blockers.append("LOCAL_BACKLOG_CLI_MISSING_OR_WRONG_VERSION")
    return blockers


def _notes(notes: str, label: str) -> list[str]:
    return re.findall(rf"^{re.escape(label)}:[ \t]*(.*?)[ \t]*$", notes, re.MULTILINE)


def _texts(value: object) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def _crcp(root: Path, task: Task, attempt: int, base: str) -> list[str]:
    """Check the committed Phase A marker, its bytes and its task/P/attempt binding."""

    notes = task.section("Implementation Notes")
    marker = _notes(notes, "CRCP Phase A")
    locator = _notes(notes, "CRCP Phase A locator")
    digest = _notes(notes, "CRCP Phase A SHA-256")
    if marker == [CRCP_NONE] and not locator and not digest:
        # Only a clean ordinary first attempt may skip the receipt.
        return ["CRCP_TRIGGER_REQUIRED"] if attempt != 1 or task.status == "Rework" else []
    if (
        marker != ["TRIGGERED"]
        or len(locator) != 1
        or len(digest) != 1
        or not Path(locator[0]).is_absolute()
    ):
        return ["CRCP_MARKER_INVALID"]
    try:
        data = Path(locator[0]).read_bytes()
    except OSError:
        return ["PHASE_A_MISSING"]
    if hashlib.sha256(data).hexdigest() != digest[0]:
        return ["PHASE_A_DIGEST_MISMATCH"]
    text = data.decode("utf-8", "replace")
    # P is the task path's last commit before A: the reviewed plan, or the
    # previous checkpoint for a rework.
    plan = run_git(
        root, "rev-list", "-n", "1", "--full-history", "--topo-order", f"{base}^",
        "--", f":(top,literal){task.path}", check=False,
    ).stdout.decode("ascii", "replace").strip()
    # ponytail: text binding only (the receipt names task, P and attempt); a
    # structured Phase A header would make it exact if receipts ever need parsing.
    bound = (
        re.search(rf"(?<![\w.]){re.escape(task.id)}(?!\w|\.\d)", text)
        and plan
        and plan in text
        and set(re.findall(r"Next attempt\W+([1-9][0-9]*)", text)) == {str(attempt)}
    )
    return [] if bound else ["PHASE_A_BINDING_MISMATCH"]


def _phase_b(
    packet: dict, task: Task, base: str, attempt: int, directory: Path,
    paths: list[str], digest: str,
) -> list[str]:
    """Check declared identity, coverage and control outcomes, never semantic closure."""

    notes = task.section("Implementation Notes")
    phase_a = (
        {
            "locator": _notes(notes, "CRCP Phase A locator")[0],
            "sha256": _notes(notes, "CRCP Phase A SHA-256")[0],
        }
        if _notes(notes, "CRCP Phase A") == ["TRIGGERED"]
        else "NONE"
    )
    findings = packet["findings"]
    ids = [finding["id"] for finding in findings]
    if not (
        _texts(ids)
        and len(set(ids)) == len(ids)
        and _texts([finding["disposition"] for finding in findings])
        and all(_texts(packet[key]) for key in ("actors", "journeys", "gate_plan"))
    ):
        raise ValueError("Phase B lacks findings, actors, journeys or gate plan")
    blockers: list[str] = []
    identity = [packet["schema"], packet["task"], packet["base"], packet["attempt"]]
    if identity + [packet["phase_a"]] != [PHASE_B_SCHEMA, task.id, base, attempt, phase_a]:
        blockers.append("PHASE_B_IDENTITY_MISMATCH")
    if not all(_texts(finding["consumers"]) for finding in findings):
        blockers.append("PHASE_B_FINDING_WITHOUT_CONSUMER")
    if not all(_texts(packet["consumers"].get(path)) for path in paths):
        blockers.append("PHASE_B_CONSUMER_INVENTORY_INCOMPLETE")
    if any(
        not Path(item["locator"]).is_absolute() or _sha256(Path(item["locator"])) != item["sha256"]
        for item in packet["evidence"]
    ):
        blockers.append("PHASE_B_EVIDENCE_MISMATCH")
    declared: dict[str, set[str]] = {}
    for control in packet["controls"]:
        log = (directory / control["log"]).resolve()
        if not (
            control["finding"] in ids
            and control["kind"] in ("positive", "negative")
            and _texts(control["argv"])
            and control["inputs"]
            and all(SHA256_RE.fullmatch(value) for value in control["inputs"].values())
            and _texts([control["environment"]])
            and type(control["exit"]) is int
            and directory in log.parents
        ):
            raise ValueError("Phase B control record is incomplete")
        declared.setdefault(control["finding"], set()).add(control["kind"])
        if _sha256(log) != control["log_sha256"]:
            blockers.append("PHASE_B_CONTROL_LOG_MISMATCH")
        elif control["kind"] == "positive":
            if control["exit"] != 0:
                blockers.append("PHASE_B_CONTROL_OUTCOME_INVALID")
        else:
            try:
                refusal = json.loads(log.read_bytes())
            except ValueError:
                refusal = None
            # A negative counts only when its own unedited preflight JSON report
            # refused with exactly its intended rule: text that merely names the
            # rule, an earlier refusal or a second blocker is not causal.
            if not (
                control["exit"] != 0
                and _texts([control["rule"]])
                and isinstance(refusal, dict)
                and refusal.get("ready") is False
                and refusal.get("blockers") == [control["rule"]]
            ):
                blockers.append("PHASE_B_CONTROL_OUTCOME_INVALID")
    if any(declared.get(identifier) != {"positive", "negative"} for identifier in ids):
        blockers.append("PHASE_B_FAMILY_CONTROL_MISSING")
    if [packet["changed_paths"], packet["staged_diff_sha256"]] != [paths, digest]:
        blockers.append("STAGED_DIFF_MISMATCH")
    return blockers


def _candidate(
    root: Path, task: Task, base: str, attempt: int, directory: Path,
    report: dict[str, object],
) -> list[str]:
    """Bind the fully staged diff and, when triggered or present, frozen Phase B."""

    blockers: list[str] = []
    status = run_git(
        root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames"
    ).stdout
    if any(entry[1:2] != b" " for entry in status.split(b"\0") if entry):
        blockers.append("UNSTAGED_OR_UNTRACKED_CHANGES")
    # Plumbing raw output is config-independent and byte-identical to
    # `git diff-tree -r -z --no-renames A C`, so the reviewer can reproduce it.
    raw = run_git(root, "diff-index", "--cached", "-r", "-z", "--no-renames", base).stdout
    paths = sorted(item.decode("utf-8") for item in raw.split(b"\0")[1::2])
    digest = hashlib.sha256(raw).hexdigest()
    report.update(changed_paths=paths, staged_diff_sha256=digest)
    if any(not any(_contains(scope, path) for scope in task.modified_files) for path in paths):
        blockers.append("STAGED_PATH_OUT_OF_SCOPE")
    packet = directory / PHASE_B
    triggered = _notes(task.section("Implementation Notes"), "CRCP Phase A") == ["TRIGGERED"]
    if not triggered and not packet.exists():
        return blockers
    try:
        data = packet.read_bytes()
        recorded = (directory / f"{PHASE_B}.sha256").read_text(encoding="utf-8").split()[0]
    except (OSError, UnicodeError, IndexError):
        return blockers + ["PHASE_B_MISSING"]
    if hashlib.sha256(data).hexdigest() != recorded:
        return blockers + ["PHASE_B_DIGEST_MISMATCH"]
    try:
        return blockers + _phase_b(json.loads(data), task, base, attempt, directory, paths, digest)
    except (ValueError, KeyError, TypeError, AttributeError):
        return blockers + ["PHASE_B_INVALID"]


def check_task(
    repo: Path | str, phase: str, task_id: str, base: str, evidence: Path | str
) -> dict[str, object]:
    """Bind one exact committed checkpoint A to this checkout before work or C."""

    if (
        phase not in TASK_BOUND_PHASES
        or TASK_ID_RE.fullmatch(task_id) is None
        or SHA_RE.fullmatch(base) is None
    ):
        raise BacklogError("task-bound preflight needs a task id and the full A commit SHA")
    root = Path(repo).resolve()
    directory = Path(evidence).resolve()
    blockers: list[str] = []
    details: list[str] = []
    report: dict[str, object] = {
        "phase": phase,
        "task": task_id,
        "base": base,
        "evidence": str(directory),
        "details": details,
        "dev_doctor": None,
        "provider_access_or_credentials_checked": False,
        "does_not_start_or_dispatch": True,
    }

    def git(*args: str) -> str | None:
        result = run_git(root, *args, check=False)
        return None if result.returncode else result.stdout.decode("utf-8", "replace").strip()

    def finish(*codes: str, detail: object = None) -> dict[str, object]:
        blockers.extend(codes)
        if detail is not None:
            details.append(str(detail))
        report["blockers"] = sorted(set(blockers))
        report["ready"] = not blockers
        return report

    top = git("rev-parse", "--show-toplevel")
    if top is None or Path(top).resolve() != root:
        return finish("NOT_GIT_ROOT")
    try:
        # The loader already enforces serial state and dependency eligibility,
        # including which tasks may start on Demo Pending predecessors.
        task = load_backlog(root, ref=base).tasks.get(task_id)
    except BacklogError as exc:
        return finish("LEDGER_INVALID", detail=exc)
    if task is None or task.is_campaign or task.status not in {"In Progress", "Rework"}:
        return finish("TASK_NOT_ACTIVE")
    notes = task.section("Implementation Notes")
    attempt = int(ACTIVE_PATTERNS["attempt"].search(notes).group(1))
    report["attempt"] = attempt
    try:
        # The same rule verify-candidate applies, before any expensive work.
        validate_active_checkpoint(root, base, task.id, task.path, attempt)
    except BacklogError as exc:
        return finish(exc.code or "CHECKPOINT_INVALID", detail=exc)
    if git("rev-parse", "--verify", "HEAD^{commit}") != base:
        blockers.append("HEAD_NOT_BASE")
    branch = ACTIVE_PATTERNS["worker_branch"].search(notes).group(1)
    if git("symbolic-ref", "--quiet", "--short", "HEAD") != branch:
        blockers.append("BRANCH_MISMATCH")
    later = git(
        "rev-list", "--full-history", "--ancestry-path", "--branches", f"^{base}",
        "--", f":(top,literal){task.path}",
    )
    if later != "":
        blockers.append("CHECKPOINT_STALE")
    # ponytail: cooperative identity read from this checkout's own Git metadata,
    # not a fence. It refuses an independent clone, the campaign root and a
    # campaign moved past A, but a deliberately built repository (say, a clone
    # with its own linked worktree) passes; refusing that needs a campaign
    # identity supplied from outside the checkout.
    worktrees = [
        dict(field.partition(" ")[::2] for field in record.split("\0"))
        for record in (git("worktree", "list", "--porcelain", "-z") or "").split("\0\0")
        if record
    ]
    linked = {Path(item["worktree"]).resolve() for item in worktrees[1:] if "worktree" in item}
    if root not in linked:
        blockers.append("WORKTREE_NOT_REGISTERED")
    # The main worktree is the campaign checkout: verify-candidate's HEAD == A
    # rule, applied before the work instead of after it.
    if not worktrees or worktrees[0].get("HEAD") != base:
        blockers.append("CAMPAIGN_HEAD_NOT_BASE")
    expected = Path.home() / "bgow-scratch/evidence" / task_id / str(attempt)
    if (
        directory.parent != expected.resolve()
        or not directory.is_dir()
        or not os.access(directory, os.R_OK | os.W_OK | os.X_OK)
    ):
        blockers.append("EVIDENCE_DIRECTORY_INVALID")
    blockers.extend(_crcp(root, task, attempt, base))
    if phase == "pre-candidate":
        if not blockers:
            blockers.extend(_candidate(root, task, base, attempt, directory, report))
        return finish()
    if not blockers:
        blockers.extend(_pre_work_inputs(root, base))
    if blockers:
        return finish()
    if git("status", "--porcelain=v1", "--untracked-files=all") != "":
        blockers.append("DIRTY_WORKTREE")
    if not blockers:
        doctor = _run(root, list(DEV_DOCTOR))
        report["dev_doctor"] = {
            "argv": list(DEV_DOCTOR),
            "cwd": str(root),
            "exit": doctor.returncode,
            "output": doctor.stdout + doctor.stderr,
        }
        if doctor.returncode:
            blockers.append("DEV_DOCTOR_FAILED")
    return finish()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phase", choices=("plan", "dispatch", *TASK_BOUND_PHASES), default="plan"
    )
    parser.add_argument("--repo", default=".")
    parser.add_argument("--task", help="task-bound phases: exact task id")
    parser.add_argument("--base", help="task-bound phases: committed checkpoint A SHA")
    parser.add_argument(
        "--evidence",
        help="task-bound phases: $HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>",
    )
    args = parser.parse_args(argv)
    bound = args.phase in TASK_BOUND_PHASES
    given = (args.task, args.base, args.evidence)
    if bound != all(given) or bound != any(given):
        parser.error("--task, --base and --evidence are required for, and only for, "
                     "pre-work and pre-candidate")
    try:
        if bound:
            report = check_task(args.repo, args.phase, args.task, args.base, args.evidence)
        else:
            report = check(args.repo, args.phase)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        return 0 if report["ready"] else 1
    except (BacklogError, DecisionError, OSError, UnicodeError, ValueError) as exc:
        print(f"preflight: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
