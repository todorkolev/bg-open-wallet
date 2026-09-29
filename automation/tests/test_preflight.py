from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))
sys.path.insert(0, str(ROOT / "automation/tests"))

from backlog_state import Backlog, Task  # noqa: E402
from decisions import Decision, load_decisions  # noqa: E402
from preflight import _open_p0_questions, check, main  # noqa: E402
from support import (  # noqa: E402
    active_notes,
    commit_all,
    done_summary,
    git,
    init_repo,
    write_task,
)


class PreflightTests(unittest.TestCase):
    def test_report_is_explicitly_repository_only(self) -> None:
        with patch("preflight.load_backlog", return_value=Backlog(config={}, tasks={})):
            report = check(ROOT, "plan")
        self.assertTrue(report["repository_checks_only"])
        self.assertFalse(report["provider_toolchain_credentials_environment_checked"])
        self.assertTrue(report["does_not_start_or_dispatch"])

    def test_current_decision_register_has_no_unresolved_p0(self) -> None:
        unresolved = _open_p0_questions(ROOT)
        decisions = load_decisions(ROOT)
        self.assertEqual(unresolved, [])
        self.assertEqual(
            unresolved,
            sorted(
                identifier
                for identifier, decision in decisions.items()
                if decision.priority == "P0" and not decision.resolved
            ),
        )

    def test_open_p0_decisions_are_reported_but_do_not_block_planning(self) -> None:
        controlled_decisions = {
            "Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—"),
        }
        with patch(
            "preflight.load_backlog", return_value=Backlog(config={}, tasks={})
        ), patch("preflight.load_decisions", return_value=controlled_decisions):
            report = check(ROOT, "plan")
        self.assertEqual(report["unresolved_p0_questions"], ["Q-01"])
        self.assertNotIn("UNRESOLVED_P0_DECISIONS", report["blockers"])

    def test_campaign_declared_decision_blocks_dispatch_and_runnable_tasks(self) -> None:
        campaign = Task(
            path="backlog/tasks/bgow-001 - campaign.md",
            metadata={
                "id": "BGOW-001",
                "title": "Campaign",
                "status": "To Do",
                "labels": ["campaign"],
                "dependencies": [],
            },
            body="",
            sections={"description": "Blocking decisions: Q-01"},
        )
        work = Task(
            path="backlog/tasks/bgow-001.01 - task.md",
            metadata={
                "id": "BGOW-001.01",
                "title": "Work",
                "status": "To Do",
                "labels": [],
                "dependencies": [],
            },
            body="",
            sections={"description": "Blocking decisions: none"},
        )
        decisions = {"Q-01": Decision("Q-01", "P0", "OPEN", "UNASSIGNED", "—")}
        with patch(
            "preflight.load_backlog",
            return_value=Backlog(config={}, tasks={campaign.id: campaign, work.id: work}),
        ), patch("preflight.load_decisions", return_value=decisions), patch(
            "preflight.coverage", return_value={"complete": True}
        ):
            report = check(ROOT, "dispatch")
        self.assertIn("UNRESOLVED_CAMPAIGN_DECISIONS", report["blockers"])
        self.assertEqual(report["runnable_task_ids"], [])

    def test_decided_question_with_owner_and_record_is_not_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "docs/governance"
            target.mkdir(parents=True)
            (target / "decision-register.md").write_text(
                "## Q-01 — Test\n\n"
                "- **Приоритет:** P0\n"
                "- **Статус:** DECIDED\n"
                "- **Отговорник:** Owner\n"
                "- **Decision record:** DEC-001\n",
                encoding="utf-8",
            )
            self.assertEqual(_open_p0_questions(root), [])


TASK = "BGOW-001.02"
BRANCH = "worker/BGOW-001.02/attempt-1"
NONE = "CRCP Phase A: NONE; no known open or recurrent findings"
RULE = "CHECKPOINT_ATTEMPT_UNDERCOUNT"
SOURCES = (
    "upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications",
    "upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog",
)
DOCUMENTS = {
    SOURCES[0]: "docs/technical-specifications/ts3-wallet-unit-attestation.md",
    SOURCES[1]: "rulebooks/pid/pid-rulebook.md",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def refusal(*blockers: str, ready: bool = False, **fields: object) -> str:
    """A preflight JSON report as main() prints it."""

    return json.dumps({"blockers": list(blockers), "ready": ready, **fields},
                      indent=2, sort_keys=True) + "\n"


class Fixture(ExitStack):
    """A campaign checkout at exact A, its worker worktree and external evidence."""

    def __init__(self, non_gitlink: str | None = None) -> None:
        super().__init__()
        self.non_gitlink = non_gitlink

    def __enter__(self) -> "Fixture":
        super().__enter__()
        self.root = Path(self.enter_context(tempfile.TemporaryDirectory()))
        self.repo, self.worker = self.root / "campaign", self.root / "worker"
        self.target = self.worker
        # The doctor stub is the expensive probe inside pre-work; the sentinel is
        # the generation, build or commit a caller chains after a zero exit.
        self.doctor, self.sentinel = self.root / "doctor-ran", self.root / "sentinel-ran"
        self.enter_context(patch.dict(os.environ, {
            "HOME": str(self.root / "home"),
            "DOCTOR_LOG": str(self.doctor),
            "DOCTOR_EXIT": "0",
        }))
        self.repo.mkdir()
        init_repo(self.repo)
        (self.repo / "Makefile").write_text(
            'dev-doctor:\n\t@touch "$$DOCTOR_LOG"; exit "$$DOCTOR_EXIT"\n', encoding="utf-8"
        )
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / ".gitignore").write_text("automation/node_modules/\n", encoding="utf-8")
        wrapper = self.repo / "automation/bin/backlog"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(
            '#!/bin/sh\nexec "$(dirname "$0")/../node_modules/.bin/backlog" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        self.sources = {}
        for relative in SOURCES:
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if relative == self.non_gitlink:
                target.write_text("not a gitlink\n", encoding="utf-8")
                continue
            source = self.root / "sources" / Path(relative).name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.mkdir()
            init_repo(source)
            (source / "pin.txt").write_text(relative + "\n", encoding="utf-8")
            document = source / DOCUMENTS[relative]
            document.parent.mkdir(parents=True)
            document.write_text(
                "| `1.5.2` |\n" if relative == SOURCES[0] else "| 1.6 |\n",
                encoding="utf-8",
            )
            commit_all(source, "pin")
            subprocess.run(["git", "clone", "-q", str(source), str(target)], check=True)
            self.sources[relative] = source
        write_task(self.repo, "BGOW-001", campaign=True)
        self.dependency("Done")
        self.task("To Do")
        self.plan = commit_all(self.repo, "plan")
        self.evidence = self.directory(1)
        self.phase_a = self.receipt(f"Task {TASK}, P {self.plan}\nNext attempt: 1\n")
        self.activate()
        git(self.repo, "worktree", "add", "-q", "-b", BRANCH, str(self.worker), self.base)
        for relative, source in self.sources.items():
            target = self.worker / relative
            subprocess.run(["git", "clone", "-q", str(source), str(target)], check=True)
        self.cli_script('printf "1.48.0\\n"')
        return self

    def cli_script(self, command: str) -> None:
        binary = self.worker / "automation/node_modules/.bin/backlog"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
        binary.chmod(0o755)

    def directory(self, attempt: int, agent: str = "worker") -> Path:
        path = self.root / "home/bgow-scratch/evidence" / TASK / str(attempt) / agent
        path.mkdir(parents=True, exist_ok=True)
        return path

    def receipt(self, text: str, name: str = "CRCP-PHASE-A.md") -> Path:
        path = self.directory(1, "coordinator") / name
        path.write_text(text, encoding="utf-8")
        return path

    def append(self, path: Path) -> None:
        path.write_text(path.read_text(encoding="utf-8") + "changed\n", encoding="utf-8")

    def dependency(self, status: str) -> None:
        summary = "" if status == "To Do" else done_summary("1" * 40)
        if status == "Demo Pending":
            summary += "\nDeferred human-demo ACs: #1"
        path = write_task(
            self.repo, "BGOW-001.01", status=status, checked=bool(summary), summary=summary
        )
        if status == "Demo Pending":
            path.write_text(path.read_text(encoding="utf-8").replace(
                "- [x] #1 Observable result",
                "- [ ] #1 A human demonstrates the result in the demo environment.",
            ), encoding="utf-8")

    def task(self, status: str, notes: str = "") -> None:
        write_task(self.repo, TASK, status=status, dependencies=("BGOW-001.01",), notes=notes)

    def notes(self, attempt: int = 1, crcp: str | None = None, receipt: Path | None = None) -> str:
        receipt = receipt or self.phase_a
        if crcp is None:
            crcp = (
                f"CRCP Phase A: TRIGGERED\nCRCP Phase A locator: {receipt}\n"
                f"CRCP Phase A SHA-256: {sha256(receipt)}"
            )
        return f"{active_notes(attempt, BRANCH)}\n{crcp}"

    def activate(
        self,
        notes: str | None = None,
        *,
        status: str = "In Progress",
        dependency: str | None = None,
        keep: bool = False,
    ) -> None:
        if not keep:
            git(self.repo, "reset", "-q", "--hard", self.plan)
        if dependency:
            self.dependency(dependency)
            commit_all(self.repo, "dependency state")
        self.task(status, self.notes() if notes is None else notes)
        self.base = commit_all(self.repo, "activate")
        if self.worker.exists():
            git(self.worker, "reset", "-q", "--hard", self.base)

    def rebind(self, text: str) -> None:
        """Commit A whose Notes digest matches a receipt bound to other facts."""

        self.activate(self.notes(receipt=self.receipt(text, "rebound.md")))

    def supersede(self) -> None:
        """Move the campaign to a later checkpoint while the worker stays on A."""

        self.task("Rework", self.notes(2))
        commit_all(self.repo, "later checkpoint")

    def advance(self) -> None:
        """Commit unrelated campaign work while the task file and worker stay on A."""

        (self.repo / "campaign-advance.txt").write_text("new campaign state\n", encoding="utf-8")
        commit_all(self.repo, "advance campaign without task change")

    def clone(self) -> None:
        """Run from an independent clone of the worker, at A on the Notes branch."""

        self.target = self.root / "clone"
        git(self.root, "clone", "-q", "--shared", str(self.worker), str(self.target))

    def stage(self, path: str = "packages/example/change.txt", text: str = "candidate\n") -> None:
        target = self.target / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        git(self.target, "add", path)

    def freeze(
        self, edit=lambda packet: None, *, sidecar: bool = True, negative: str | None = None
    ) -> None:
        logs = self.evidence / "logs"
        logs.mkdir(exist_ok=True)
        (logs / "positive.log").write_text("ready\n", encoding="utf-8")
        (logs / "negative.log").write_text(
            refusal(RULE) if negative is None else negative, encoding="utf-8"
        )
        self.transferred = self.receipt("transferred evidence\n", "transferred.log")
        # Computed the way a reviewer does from A..C, not by the code under test.
        raw = subprocess.run(
            ["git", "-C", str(self.target), "diff-tree", "-r", "-z", "--no-renames",
             self.base, git(self.target, "write-tree")],
            check=True, capture_output=True,
        ).stdout
        paths = git(self.target, "diff", "--cached", "--name-only").splitlines()
        control = {"argv": ["swarm", "preflight"], "inputs": {"a": "0" * 64}, "environment": "fixture"}
        packet = {
            "schema": "bgow.crcp-phase-b.v1",
            "task": TASK,
            "base": self.base,
            "attempt": 1,
            "phase_a": {"locator": str(self.phase_a), "sha256": sha256(self.phase_a)},
            "findings": [
                {"id": "F3", "consumers": ["pre-work"], "disposition": "closed before generation"}
            ],
            "consumers": {path: ["focused tests"] for path in paths},
            "actors": ["worker"],
            "journeys": ["no product journey changes"],
            "evidence": [{"locator": str(self.transferred), "sha256": sha256(self.transferred)}],
            "controls": [
                {**control, "id": "P1", "finding": "F3", "kind": "positive", "exit": 0,
                 "log": "logs/positive.log", "log_sha256": sha256(logs / "positive.log")},
                {**control, "id": "N1", "finding": "F3", "kind": "negative", "rule": RULE,
                 "exit": 1, "log": "logs/negative.log", "log_sha256": sha256(logs / "negative.log")},
            ],
            "changed_paths": paths,
            "staged_diff_sha256": hashlib.sha256(raw).hexdigest(),
            "gate_plan": ["make verify-automation"],
        }
        edit(packet)
        path = self.evidence / "CRCP-PHASE-B.json"
        path.write_text(json.dumps(packet), encoding="utf-8")
        if sidecar:
            (self.evidence / "CRCP-PHASE-B.json.sha256").write_text(
                f"{sha256(path)}  CRCP-PHASE-B.json\n", encoding="utf-8"
            )

    def run(self, phase: str) -> tuple[int, dict]:
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            code = main([
                "--phase", phase, "--repo", str(self.target), "--task", TASK,
                "--base", self.base, "--evidence", str(self.evidence),
            ])
        if code == 0:
            self.sentinel.touch()
        return code, json.loads(stdout.getvalue() or "{}")


# Each case: name, AC #6 categories or DoD #4 finding families it discharges,
# the exact blockers (empty when ready), a required detail and the arrangement.
PRE_WORK = (
    ("triggered receipt", {"triggered receipt"}, [], "", lambda f: None),
    ("no-finding receipt", {"no-finding receipt"}, [], "",
     lambda f: f.activate(f.notes(crcp=NONE))),
    ("Demo Pending dependency", {"dependency"}, [], "",
     lambda f: f.activate(dependency="Demo Pending")),
    ("C10 same attempt after rework", {"under-counted attempt", "C10"},
     ["CHECKPOINT_ATTEMPT_UNDERCOUNT"], "exactly 2; found 1",
     lambda f: f.activate(f.notes(1), status="Rework", keep=True)),
    ("first attempt over-counted", {"under-counted attempt", "C10"},
     ["CHECKPOINT_ATTEMPT_UNDERCOUNT"], "exactly 1; found 2",
     lambda f: f.activate(f.notes(2))),
    ("later checkpoint exists", {"stale attempt", "B-01 campaign HEAD"},
     ["CAMPAIGN_HEAD_NOT_BASE", "CHECKPOINT_STALE"], "",
     lambda f: f.supersede()),
    ("campaign advanced past A", {"stale attempt", "B-01 campaign HEAD"},
     ["CAMPAIGN_HEAD_NOT_BASE"], "",
     lambda f: f.advance()),
    ("checkout moved past A", {"stale attempt"}, ["HEAD_NOT_BASE"], "",
     lambda f: (f.stage("packages/example/wip.txt"), git(f.worker, "commit", "-qm", "wip"))),
    ("task not active at A", {"task state"}, ["TASK_NOT_ACTIVE"], "",
     lambda f: f.activate(status="To Do")),
    ("unfinished dependency", {"dependency"}, ["LEDGER_INVALID"], "unfinished dependencies",
     lambda f: f.activate(dependency="To Do")),
    ("other branch", {"branch"}, ["BRANCH_MISMATCH"], "",
     lambda f: git(f.worker, "checkout", "-q", "-b", "other")),
    ("detached checkout", {"branch"}, ["BRANCH_MISMATCH"], "",
     lambda f: git(f.worker, "checkout", "-q", "--detach")),
    ("campaign root", {"workdir", "B-01 registered worktree"},
     ["BRANCH_MISMATCH", "WORKTREE_NOT_REGISTERED"], "",
     lambda f: setattr(f, "target", f.repo)),
    ("independent clone at A", {"workdir", "B-01 registered worktree"},
     ["WORKTREE_NOT_REGISTERED"], "",
     lambda f: f.clone()),
    ("checkout subdirectory", {"workdir"}, ["NOT_GIT_ROOT"], "",
     lambda f: setattr(f, "target", f.worker / "packages")),
    ("tracked edit", {"clean tree"}, ["DIRTY_WORKTREE"], "",
     lambda f: f.append(f.worker / "packages/example/original.txt")),
    ("untracked file", {"clean tree"}, ["DIRTY_WORKTREE"], "",
     lambda f: (f.worker / "untracked.txt").write_text("new\n", encoding="utf-8")),
    ("evidence directory missing", {"environment"}, ["EVIDENCE_DIRECTORY_INVALID"], "",
     lambda f: f.evidence.rmdir()),
    ("evidence of another attempt", {"environment"}, ["EVIDENCE_DIRECTORY_INVALID"], "",
     lambda f: setattr(f, "evidence", f.directory(2))),
    ("evidence inside checkout", {"environment"}, ["EVIDENCE_DIRECTORY_INVALID"], "",
     lambda f: setattr(f, "evidence", f.worker / "packages")),
    ("devcontainer doctor fails", {"environment"}, ["DEV_DOCTOR_FAILED"], "",
     lambda f: os.environ.update(DOCTOR_EXIT="1")),
    ("receipt locator missing", {"missing Phase A"}, ["CRCP_MARKER_INVALID"], "",
     lambda f: f.activate(f.notes(crcp="CRCP Phase A: TRIGGERED"))),
    ("Phase A file missing", {"missing Phase A"}, ["PHASE_A_MISSING"], "",
     lambda f: f.phase_a.unlink()),
    ("Phase A bytes changed", {"changed Phase A"}, ["PHASE_A_DIGEST_MISMATCH"], "",
     lambda f: f.append(f.phase_a)),
    ("Phase A re-hashed for another task", {"changed Phase A", "C9/C11"},
     ["PHASE_A_BINDING_MISMATCH"], "",
     lambda f: f.rebind(f"Task BGOW-001.01, P {f.plan}\nNext attempt: 1\n")),
    ("Phase A re-hashed for another P", {"changed Phase A", "C9/C11"},
     ["PHASE_A_BINDING_MISMATCH"], "",
     lambda f: f.rebind(f"Task {TASK}, P {'0' * 40}\nNext attempt: 1\n")),
    ("Phase A re-hashed for another attempt", {"changed Phase A", "C9/C11"},
     ["PHASE_A_BINDING_MISMATCH"], "",
     lambda f: f.rebind(f"Task {TASK}, P {f.plan}\nNext attempt: 2\n")),
    ("no-finding marker after rework", {"no-finding receipt"}, ["CRCP_TRIGGER_REQUIRED"], "",
     lambda f: (f.activate(f.notes(2, crcp=NONE), status="Rework", keep=True),
                setattr(f, "evidence", f.directory(2)))),
)

PRE_CANDIDATE = (
    ("complete triggered Phase B", {"triggered receipt", ".144 A3-A6", "C9/C11"}, [], "",
     lambda f: (f.stage(), f.freeze())),
    ("no-finding candidate needs no Phase B", {"no-finding receipt"}, [], "",
     lambda f: (f.activate(f.notes(crcp=NONE)), f.stage())),
    ("Phase B missing", {"missing Phase B"}, ["PHASE_B_MISSING"], "",
     lambda f: f.stage()),
    ("Phase B sidecar missing", {"missing Phase B"}, ["PHASE_B_MISSING"], "",
     lambda f: (f.stage(), f.freeze(sidecar=False))),
    ("Phase B bytes changed", {"changed Phase B"}, ["PHASE_B_DIGEST_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(), f.append(f.evidence / "CRCP-PHASE-B.json"))),
    ("Phase B structurally incomplete", {"changed Phase B"}, ["PHASE_B_INVALID"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p.pop("gate_plan")))),
    ("Phase B re-hashed for another attempt", {"changed Phase B", "C9/C11"},
     ["PHASE_B_IDENTITY_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p.update(attempt=2)))),
    ("Phase B re-hashed for another Phase A", {"changed Phase B", "C9/C11"},
     ["PHASE_B_IDENTITY_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p["phase_a"].update(sha256="0" * 64)))),
    ("Phase A changed after freeze", {"changed Phase A"}, ["PHASE_A_DIGEST_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(), f.append(f.phase_a))),
    ("transferred evidence changed", {"changed Phase B", "C9/C11"},
     ["PHASE_B_EVIDENCE_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(), f.append(f.transferred))),
    ("finding without consumer link", {"finding without consumer", ".144 A3-A6"},
     ["PHASE_B_FINDING_WITHOUT_CONSUMER"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p["findings"][0].update(consumers=[])))),
    ("changed path without consumers", {"finding without consumer", ".144 A3-A6"},
     ["PHASE_B_CONSUMER_INVENTORY_INCOMPLETE"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p.update(consumers={})))),
    ("log digest of another valid log", {"non-causal negative control", "C9/C11"},
     ["PHASE_B_CONTROL_LOG_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(
         lambda p: p["controls"][1].update(log_sha256=p["controls"][0]["log_sha256"])))),
    ("negative fails on another rule", {"non-causal negative control", "C9/C11"},
     ["PHASE_B_CONTROL_OUTCOME_INVALID"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p["controls"][1].update(rule="DEV_DOCTOR_FAILED")))),
    ("negative log is text naming the rule", {"non-causal negative control", "C9/C11",
                                              "B-02 actual refusal"},
     ["PHASE_B_CONTROL_OUTCOME_INVALID"], "",
     lambda f: (f.stage(), f.freeze(negative=(
         f"blockers: PHASE_A_MISSING\nannotation: intended {RULE} but not reached\n")))),
    ("negative report refused on an earlier rule", {"non-causal negative control", "C9/C11",
                                                    "B-02 actual refusal"},
     ["PHASE_B_CONTROL_OUTCOME_INVALID"], "",
     lambda f: (f.stage(), f.freeze(negative=refusal(
         "PHASE_A_MISSING", details=[f"intended {RULE} but not reached"])))),
    ("negative report claims ready", {"non-causal negative control", "C9/C11",
                                      "B-02 actual refusal"},
     ["PHASE_B_CONTROL_OUTCOME_INVALID"], "",
     lambda f: (f.stage(), f.freeze(negative=refusal(RULE, ready=True)))),
    ("negative report has a second blocker", {"non-causal negative control", "C9/C11",
                                              "B-02 single blocker"},
     ["PHASE_B_CONTROL_OUTCOME_INVALID"], "",
     lambda f: (f.stage(), f.freeze(negative=refusal(RULE, "DIRTY_WORKTREE")))),
    ("negative control absent", {"absent negative control"},
     ["PHASE_B_FAMILY_CONTROL_MISSING"], "",
     lambda f: (f.stage(), f.freeze(lambda p: p["controls"].pop()))),
    ("staged bytes changed after freeze", {"changed staged bytes"}, ["STAGED_DIFF_MISMATCH"], "",
     lambda f: (f.stage(), f.freeze(), f.stage(text="changed\n"))),
    ("unstaged change", {"clean tree"}, ["UNSTAGED_OR_UNTRACKED_CHANGES"], "",
     lambda f: (f.stage(), f.freeze(), f.append(f.worker / "packages/example/change.txt"))),
    ("untracked file", {"clean tree"}, ["UNSTAGED_OR_UNTRACKED_CHANGES"], "",
     lambda f: (f.stage(), f.freeze(),
                (f.worker / "untracked.txt").write_text("new\n", encoding="utf-8"))),
    ("staged path outside scope", {"changed staged bytes"}, ["STAGED_PATH_OUT_OF_SCOPE"], "",
     lambda f: (f.stage(), f.stage("services/other.txt"), f.freeze())),
    ("campaign advanced before candidate", {"stale attempt", "B-01 campaign HEAD"},
     ["CAMPAIGN_HEAD_NOT_BASE"], "",
     lambda f: (f.stage(), f.freeze(), f.advance())),
    ("independent clone candidate", {"workdir", "B-01 registered worktree"},
     ["WORKTREE_NOT_REGISTERED"], "",
     lambda f: (f.clone(), f.stage(), f.freeze())),
)

AC6_AND_DOD4 = frozenset({
    "no-finding receipt", "triggered receipt", "stale attempt", "under-counted attempt",
    "dependency", "branch", "workdir", "clean tree", "environment",
    "missing Phase A", "changed Phase A", "missing Phase B", "changed Phase B",
    "finding without consumer", "changed staged bytes",
    "absent negative control", "non-causal negative control",
    ".144 A3-A6", "C9/C11", "C10",
    # Attempt-1 review findings, one label per guard: B-01 (F3 identity) and
    # B-02 (F2 causal outcome).
    "B-01 campaign HEAD", "B-01 registered worktree",
    "B-02 actual refusal", "B-02 single blocker",
})


class TaskBoundPreflightTests(unittest.TestCase):
    def check_cases(self, phase: str, cases: tuple) -> None:
        for name, _covers, expected, detail, arrange in cases:
            with self.subTest(case=name), Fixture() as fixture:
                arrange(fixture)
                code, report = fixture.run(phase)
                self.assertEqual(report.get("blockers"), expected, report)
                self.assertIn(detail, "\n".join(report["details"]))
                self.assertEqual(code, 1 if expected else 0)
                self.assertEqual(fixture.sentinel.exists(), not expected)
                if phase == "pre-work":
                    # Cheap failures stop before the devcontainer doctor runs.
                    self.assertEqual(
                        fixture.doctor.exists(), expected in ([], ["DEV_DOCTOR_FAILED"])
                    )

    def test_pre_work_accepts_receipts_and_stops_cheap_failures_first(self) -> None:
        self.check_cases("pre-work", PRE_WORK)

    def test_pre_work_requires_exact_pinned_sources_and_local_cli(self) -> None:
        with Fixture() as fixture:
            code, report = fixture.run("pre-work")
            self.assertEqual((code, report["blockers"]), (0, []))
            self.assertTrue(fixture.doctor.exists())
            self.assertTrue(fixture.sentinel.exists())

        for relative in SOURCES:
            for name, change, rule in (
                ("missing", lambda path: shutil.rmtree(path),
                 f"SOURCE_CHECKOUT_UNAVAILABLE:{relative}"),
                ("uninitialized", lambda path: (shutil.rmtree(path), path.mkdir()),
                 f"SOURCE_CHECKOUT_UNAVAILABLE:{relative}"),
                ("wrong pin", self._move_source_head,
                 f"SOURCE_PIN_MISMATCH:{relative}"),
            ):
                with self.subTest(source=relative, case=name), Fixture() as fixture:
                    change(fixture.worker / relative)
                    self.assert_input_refusal(fixture, rule)
            with self.subTest(source=relative, case="not a gitlink"), Fixture(
                non_gitlink=relative
            ) as fixture:
                self.assert_input_refusal(fixture, f"SOURCE_GITLINK_INVALID:{relative}")

        for name, change in (
            ("wrapper missing", lambda f: (f.worker / "automation/bin/backlog").unlink()),
            ("binary missing", lambda f: (f.worker / "automation/node_modules/.bin/backlog").unlink()),
            ("invocation fails", lambda f: f.cli_script("exit 7")),
            ("wrong version", lambda f: f.cli_script('printf "1.47.0\\n"')),
            ("global binary", self._point_cli_outside_checkout),
        ):
            with self.subTest(cli=name), Fixture() as fixture:
                change(fixture)
                self.assert_input_refusal(fixture, "LOCAL_BACKLOG_CLI_MISSING_OR_WRONG_VERSION")

    def test_pre_work_rejects_missing_docs_consumed_by_pinned_sources(self) -> None:
        for relative in SOURCES:
            for case in ("sparse", "partial", "invalid UTF-8"):
                with self.subTest(source=relative, case=case), Fixture() as fixture:
                    checkout = fixture.worker / relative
                    document = checkout / DOCUMENTS[relative]
                    pinned_head = git(checkout, "rev-parse", "HEAD")
                    if case == "sparse":
                        git(checkout, "sparse-checkout", "set", "--cone", "unrelated")
                    else:
                        git(checkout, "update-index", "--skip-worktree", DOCUMENTS[relative])
                        if case == "partial":
                            document.unlink()
                        else:
                            document.write_bytes(b"\xff")
                    self.assertEqual(document.exists(), case == "invalid UTF-8")
                    self.assertEqual(git(checkout, "rev-parse", "HEAD"), pinned_head)
                    self.assertIn(pinned_head, git(fixture.worker, "ls-tree", fixture.base,
                                                    "--", relative))
                    self.assertEqual(git(fixture.worker, "status", "--porcelain=v1"), "")
                    self.assert_input_refusal(
                        fixture, f"SOURCE_DOCUMENT_UNAVAILABLE:{relative}/{DOCUMENTS[relative]}"
                    )

    def test_pre_work_rejects_undecodable_local_cli_version(self) -> None:
        with Fixture() as fixture:
            code, report = fixture.run("pre-work")
            self.assertEqual((code, report["blockers"]), (0, []), report)
            self.assertTrue(fixture.doctor.exists())
            self.assertTrue(fixture.sentinel.exists())

            fixture.doctor.unlink()
            fixture.sentinel.unlink()
            fixture.cli_script(r"printf '\377'")
            version = subprocess.run(
                [str(fixture.worker / "automation/bin/backlog"), "--version"],
                capture_output=True, check=False,
            )
            self.assertEqual((version.returncode, version.stdout), (0, b"\xff"))
            self.assert_input_refusal(fixture, "LOCAL_BACKLOG_CLI_MISSING_OR_WRONG_VERSION")

    def assert_input_refusal(self, fixture: Fixture, rule: str) -> None:
        code, report = fixture.run("pre-work")
        self.assertEqual((code, report["ready"], report["blockers"]),
                         (1, False, [rule]), report)
        self.assertFalse(fixture.doctor.exists())
        self.assertFalse(fixture.sentinel.exists())

    @staticmethod
    def _move_source_head(path: Path) -> None:
        git(path, "config", "user.name", "Automation Test")
        git(path, "config", "user.email", "automation@example.invalid")
        (path / "later.txt").write_text("later\n", encoding="utf-8")
        commit_all(path, "later")

    @staticmethod
    def _point_cli_outside_checkout(fixture: Fixture) -> None:
        binary = fixture.worker / "automation/node_modules/.bin/backlog"
        global_binary = fixture.root / "global-backlog"
        global_binary.write_text('#!/bin/sh\nprintf "1.48.0\\n"\n', encoding="utf-8")
        global_binary.chmod(0o755)
        binary.unlink()
        binary.symlink_to(global_binary)

    def test_pre_candidate_binds_staged_bytes_and_phase_b(self) -> None:
        self.check_cases("pre-candidate", PRE_CANDIDATE)

    def test_pre_candidate_does_not_recheck_local_cli(self) -> None:
        with Fixture() as fixture:
            fixture.stage()
            fixture.freeze()
            (fixture.worker / "automation/node_modules/.bin/backlog").unlink()
            code, report = fixture.run("pre-candidate")
            self.assertEqual((code, report["blockers"]), (0, []), report)

    def test_reviewer_reproduces_the_staged_digest_from_a_to_c(self) -> None:
        with Fixture() as fixture:
            fixture.stage()
            fixture.freeze()
            code, report = fixture.run("pre-candidate")
            self.assertEqual(code, 0, report)
            git(fixture.worker, "commit", "-qm", "feat: candidate")
            raw = subprocess.run(
                ["git", "-C", str(fixture.worker), "diff-tree", "-r", "-z", "--no-renames",
                 fixture.base, "HEAD"],
                check=True, capture_output=True,
            ).stdout
            self.assertEqual(report["staged_diff_sha256"], hashlib.sha256(raw).hexdigest())

    def test_every_ac6_category_and_dod4_family_has_a_case(self) -> None:
        covered = set().union(*(case[1] for case in PRE_WORK + PRE_CANDIDATE))
        self.assertEqual(AC6_AND_DOD4 - covered, set())

    def test_task_bound_arguments_stay_out_of_generic_phases(self) -> None:
        for argv in (["--phase", "pre-work"], ["--phase", "plan", "--task", TASK]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()), self.assertRaises(
                SystemExit
            ) as raised:
                main(argv)
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
