from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation"))

from backlog_state import (  # noqa: E402
    BOOKKEEPING_CODES,
    _listed,
    EXPECTED_DEFINITION_OF_DONE,
    EXPECTED_STATUSES,
    BacklogError,
    Task,
    _validate_task,
    corrections,
    record_or_raise,
    validate_task_contract_transition,
)
from ledger_errata import (  # noqa: E402
    CLAUSE_SEPARATOR,
    ERRATA_PATH,
    NO_DETAIL,
    PREDICATES,
    Erratum,
    ErrataIndex,
    assert_append_only,
    load as load_errata,
)
from backlog_state import Backlog  # noqa: E402
from support import active_notes, commit_all, done_summary, git, init_repo, write_task  # noqa: E402
from validate import _touches_after, validate_done_history, validate_record_state  # noqa: E402
import verify_candidate  # noqa: E402

HEADER = "task_id\tdefect_commit\treason_code\tdetail\trationale\n"
RATIONALE = "A recorded bookkeeping slip with a checkable explanation."
SHA = "0" * 40
OTHER = "1" * 40
TASK = "BGOW-001.01"


def _write(root: Path, body: str) -> None:
    path = root / ERRATA_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HEADER + body, encoding="utf-8")


class Sink:
    """Records every observation and answers as told, without judging shape."""

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.seen: list[BacklogError] = []

    def observe(self, error: BacklogError) -> bool:
        self.seen.append(error)
        return self.answer


def _index(root: Path | str, *errata: Erratum) -> ErrataIndex:
    """An index over fake commits; the repository-facing helpers are stubbed per test."""

    index = ErrataIndex.__new__(ErrataIndex)
    index.root = Path(root)
    index._by_identity = {erratum.identity for erratum in ()} and {} or {
        erratum.identity: erratum for erratum in errata
    }
    index._used = {}
    index._violations = []
    index._head = None
    index._revalidated = {}
    return index


def _task(
    task_id: str = TASK,
    status: str = "Done",
    *,
    labels: tuple[str, ...] = (),
    sections: dict[str, str] | None = None,
    metadata: dict[str, object] | None = None,
) -> Task:
    meta: dict[str, object] = {
        "id": task_id,
        "title": "task",
        "status": status,
        "assignee": [],
        "labels": list(labels),
        "dependencies": [],
        "references": ["docs/delivery/quality-gates.md"],
        "modified_files": ["services/trust-publication"],
    }
    if metadata:
        meta.update(metadata)
    secs = {
        "description": "Work package: WP-10\nBlocking decisions: none",
        "acceptance criteria": "- [x] #1 done",
        "definition of done": "\n".join(
            f"- [x] #{index} {text}"
            for index, text in enumerate(EXPECTED_DEFINITION_OF_DONE, start=1)
        ),
        "implementation plan": "plan",
        "implementation notes": "",
        "final summary": done_summary("a" * 40, assigned_base="b" * 40),
    }
    if sections:
        secs.update(sections)
    return Task(
        path=f"backlog/tasks/{task_id.lower()} - task.md",
        metadata=meta,
        body="",
        sections=secs,
    )


def _coded(code: str, **context: object) -> BacklogError:
    return BacklogError("coded", code=code, task=TASK, commit=SHA, context=context)


class SuppressibilityIsOptInTests(unittest.TestCase):
    """A failure is answerable only when its own raise site opted in."""

    def test_an_uncoded_failure_raises_even_when_the_sink_answers(self) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            with self.assertRaises(BacklogError):
                record_or_raise(BacklogError("reviewer did not bind the candidate commit"))
        self.assertEqual(sink.seen, [])

    def test_a_coded_failure_returns_when_answered(self) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            record_or_raise(_coded("DONE_CHECKBOX_LAG"))
        self.assertEqual([error.code for error in sink.seen], ["DONE_CHECKBOX_LAG"])

    def test_a_coded_failure_raises_when_not_answered_naming_task_code_and_commit(self) -> None:
        with corrections(Sink(answer=False)):
            with self.assertRaises(BacklogError) as caught:
                record_or_raise(_coded("DONE_CHECKBOX_LAG"))
        message = str(caught.exception)
        self.assertIn("unanswered DONE_CHECKBOX_LAG", message)
        self.assertIn(TASK, message)
        self.assertIn(SHA, message)
        self.assertEqual(caught.exception.code, "DONE_CHECKBOX_LAG")

    def test_a_coded_failure_raises_without_a_sink(self) -> None:
        with self.assertRaises(BacklogError):
            record_or_raise(_coded("DONE_CHECKBOX_LAG"))

    def test_minting_an_unknown_code_at_a_raise_site_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown bookkeeping code"):
            BacklogError("substantive", code="CANDIDATE_BINDING")

    def test_every_code_has_a_shape_predicate(self) -> None:
        self.assertEqual(set(PREDICATES), set(BOOKKEEPING_CODES))

    def test_no_code_names_candidate_review_or_integration_binding(self) -> None:
        for code in BOOKKEEPING_CODES:
            for word in ("CANDIDATE", "REVIEW", "INTEGRATION", "EVIDENCE", "MODE"):
                with self.subTest(code=code, word=word):
                    self.assertNotIn(word, code)


class AnsweredFailureIsNotAnExitTests(unittest.TestCase):
    """An answered failure returns to its caller; later checks still run."""

    def test_validate_task_keeps_checking_after_an_answered_checkbox_lag(self) -> None:
        lagging_and_unbound = _task(
            sections={
                "acceptance criteria": "- [ ] #1 done",
                "final summary": done_summary(
                    "a" * 40, assigned_base="b" * 40, reviewed_candidate="c" * 40
                ),
            }
        )
        sink = Sink(answer=True)
        with corrections(sink):
            with self.assertRaises(BacklogError) as caught:
                _validate_task(lagging_and_unbound, set(EXPECTED_STATUSES))
        self.assertIn("reviewer did not bind the candidate commit", str(caught.exception))
        self.assertIsNone(caught.exception.code)
        self.assertEqual([error.code for error in sink.seen], ["DONE_CHECKBOX_LAG"])

    def test_transition_keeps_checking_after_an_answered_predecessor(self) -> None:
        before = _task(status="Done", sections={"acceptance criteria": "- [ ] #1 alpha"})
        after = _task(
            status="In Progress",
            sections={
                "acceptance criteria": "- [ ] #1 alpha plus an appended clause",
                "implementation notes": "Attempt: 1",
            },
        )
        sink = Sink(answer=True)
        with corrections(sink):
            validate_task_contract_transition(before, after, phase="active")
        self.assertEqual(
            [error.code for error in sink.seen],
            ["CHECKPOINT_PREDECESSOR_DONE", "CHECKPOINT_CRITERIA_APPENDED"],
        )
        with corrections(Sink(answer=False)):
            with self.assertRaisesRegex(BacklogError, "predecessor"):
                validate_task_contract_transition(before, after, phase="active")


class SubstantiveChecksCannotBeLaunderedTests(unittest.TestCase):
    """The checks that bind evidence to a candidate raise no code at all."""

    def _raises_uncoded(self, task_obj: Task, expected: str) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            with self.assertRaises(BacklogError) as caught:
                _validate_task(task_obj, set(EXPECTED_STATUSES))
        self.assertIn(expected, str(caught.exception))
        self.assertIsNone(caught.exception.code)
        self.assertEqual(sink.seen, [])

    def test_an_unbound_reviewed_candidate_is_uncoded(self) -> None:
        summary = done_summary("a" * 40, assigned_base="b" * 40, reviewed_candidate="c" * 40)
        self._raises_uncoded(
            _task(sections={"final summary": summary}),
            "reviewer did not bind the candidate commit",
        )

    def test_a_mismatched_integration_commit_is_uncoded(self) -> None:
        summary = done_summary("a" * 40, assigned_base="b" * 40, integration="d" * 40)
        self._raises_uncoded(
            _task(sections={"final summary": summary}),
            "integrated commit differs from the reviewed candidate",
        )

    def test_a_duplicated_binding_field_is_uncoded(self) -> None:
        summary = done_summary("a" * 40, assigned_base="b" * 40) + "\nCandidate commit: " + "c" * 40
        self._raises_uncoded(_task(sections={"final summary": summary}), "duplicate")

    def test_missing_evidence_is_uncoded(self) -> None:
        self._raises_uncoded(_task(sections={"final summary": "Attempt: 1"}), "section lacks")

    def _transition_is_uncoded(self, before: Task, after: Task, phase: str, expected: str) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            with self.assertRaises(BacklogError) as caught:
                validate_task_contract_transition(before, after, phase=phase)
        self.assertIn(expected, str(caught.exception))
        self.assertIsNone(caught.exception.code)
        self.assertEqual(sink.seen, [])

    def test_a_rewritten_plan_carries_no_code(self) -> None:
        self._transition_is_uncoded(
            _task(status="To Do", sections={"implementation plan": "plan"}),
            _task(status="In Progress", sections={"implementation plan": "other plan", "implementation notes": "Attempt: 1"}),
            "active",
            "implementation plan",
        )

    def test_a_changed_dependency_list_carries_no_code(self) -> None:
        self._transition_is_uncoded(
            _task(status="To Do"),
            _task(status="In Progress", metadata={"dependencies": ["BGOW-001.02"]}, sections={"implementation notes": "Attempt: 1"}),
            "active",
            "dependencies",
        )

    def test_a_criteria_change_in_the_done_transition_carries_no_code(self) -> None:
        self._transition_is_uncoded(
            _task(status="In Progress", sections={"acceptance criteria": "- [ ] #1 alpha"}),
            _task(status="Done", sections={"acceptance criteria": "- [x] #1 alpha plus more"}),
            "done",
            "acceptance criteria",
        )

    def test_a_label_change_other_than_adding_feature_carries_no_code(self) -> None:
        self._transition_is_uncoded(
            _task(status="In Progress", labels=("implementation",)),
            _task(status="Done", labels=("implementation", "security")),
            "done",
            "labels",
        )
        self._transition_is_uncoded(
            _task(status="To Do", labels=("implementation", "feature")),
            _task(status="In Progress", labels=("feature",), sections={"implementation notes": "Attempt: 1"}),
            "active",
            "labels",
        )

    def test_adding_exactly_the_feature_label_is_coded(self) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            validate_task_contract_transition(
                _task(status="In Progress", labels=("implementation",)),
                _task(status="Done", labels=("implementation", "feature")),
                phase="done",
            )
        self.assertEqual([error.code for error in sink.seen], ["FEATURE_LABEL_ADDED_LATER"])

    def test_a_scope_widening_in_the_done_transition_carries_no_code(self) -> None:
        self._transition_is_uncoded(
            _task(status="In Progress"),
            _task(status="Done", metadata={"modified_files": ["services/trust-publication", "apps/x"]}),
            "done",
            "modified_files",
        )

    def test_the_no_changes_guard_executes_and_is_uncoded(self) -> None:
        """A real repository, a real guard: candidate == base is fatal."""

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            init_repo(root)
            (root / "file.txt").write_text("one\n", encoding="utf-8")
            base = commit_all(root, "chore: base")
            with corrections(Sink(answer=True)):
                with self.assertRaises(BacklogError) as caught:
                    verify_candidate.verify(root, TASK, base, base, require_current_head=False)
        self.assertIn("candidate has no changes", str(caught.exception))
        self.assertIsNone(caught.exception.code)

    def test_a_record_naming_a_substantive_code_is_refused_at_load(self) -> None:
        for code in ("CANDIDATE_BINDING", "REVIEWER_BINDING", "EVIDENCE_MISSING"):
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as raw:
                    root = Path(raw)
                    _write(root, f"{TASK}\t{SHA}\t{code}\t-\t{RATIONALE}\n")
                    with self.assertRaisesRegex(BacklogError, "not a recorded"):
                        load_errata(root)


class ShapePredicatesTests(unittest.TestCase):
    """A record is honoured only when the failure is the narrow form its code names."""

    def _fit(self, code: str, index: ErrataIndex | None = None, detail: str = NO_DETAIL, **context: object) -> str | None:
        index = index or _index(".")
        return PREDICATES[code](index, _coded(code, **context), Erratum(TASK, SHA, code, detail, RATIONALE))

    def _reason(self, code: str, index: ErrataIndex | None = None, detail: str = NO_DETAIL, **context: object) -> str:
        """The refusal reason, with acceptance read as an empty reason.

        A predicate that wrongly accepts must fail the assertion for the reason
        the test names, not raise a type error on ``None``.
        """

        return self._fit(code, index, detail, **context) or ""

    def test_scope_widened_accepts_only_additive_non_forbidden_scope(self) -> None:
        before = ["services/a"]
        self.assertIsNone(self._fit("CHECKPOINT_SCOPE_WIDENED", detail="services/b", before=before, after=["services/a", "services/b"]))
        self.assertIn("quote exactly", self._reason("CHECKPOINT_SCOPE_WIDENED", detail="services/c", before=before, after=["services/a", "services/b"]))
        self.assertIn("narrowed", self._reason("CHECKPOINT_SCOPE_WIDENED", before=before, after=["services/b"]))
        self.assertIn("no path", self._reason("CHECKPOINT_SCOPE_WIDENED", before=before, after=before))
        self.assertIn("may not change", self._reason("CHECKPOINT_SCOPE_WIDENED", before=before, after=before + ["docs/x.md"]))
        self.assertIsNone(self._fit("CHECKPOINT_SCOPE_WIDENED", detail="automation/x.py", before=before, after=before + ["automation/x.py"], controlled=True))
        # The same widening for a worker task admits a scope only a controlled change may touch.
        self.assertIn("may not change", self._reason("CHECKPOINT_SCOPE_WIDENED", detail="automation/x.py", before=before, after=before + ["automation/x.py"]))
        self.assertIn("may not change", self._reason("CHECKPOINT_SCOPE_WIDENED", before=before, after=before + ["backlog/tasks/x.md"], controlled=True))
        self.assertIn("may not change", self._reason("CHECKPOINT_SCOPE_WIDENED", before=["automation"], after=["automation", "docs/requirements/x.md"], controlled=True))
        self.assertIn("may not change", self._reason("CHECKPOINT_SCOPE_WIDENED", before=["automation"], after=["automation", "baseline/x.yaml"], controlled=True))

    def test_criteria_appended_accepts_only_line_wise_appends(self) -> None:
        ok = {"acceptance criteria": ("- [ ] #1 alpha", "- [ ] #1 alpha plus")}
        self.assertIsNone(self._fit("CHECKPOINT_CRITERIA_APPENDED", detail="plus", sections=ok))
        self.assertIn("quote exactly", self._reason("CHECKPOINT_CRITERIA_APPENDED", detail="minus", sections=ok))
        two = {"acceptance criteria": ("- [ ] #1 alpha\n- [ ] #2 beta", "- [ ] #1 alpha one\n- [ ] #2 beta two")}
        self.assertIsNone(self._fit("CHECKPOINT_CRITERIA_APPENDED", detail=CLAUSE_SEPARATOR.join(["one", "two"]), sections=two))
        self.assertIn("quote exactly", self._reason("CHECKPOINT_CRITERIA_APPENDED", detail=CLAUSE_SEPARATOR.join(["two", "one"]), sections=two))
        rewritten = {"acceptance criteria": ("- [ ] #1 alpha", "- [ ] #1 beta")}
        self.assertIn("rewritten", self._reason("CHECKPOINT_CRITERIA_APPENDED", sections=rewritten))
        added = {"acceptance criteria": ("- [ ] #1 alpha", "- [ ] #1 alpha\n- [ ] #2 beta")}
        self.assertIn("added or removed", self._reason("CHECKPOINT_CRITERIA_APPENDED", sections=added))
        plan = {"implementation plan": ("plan", "plan more")}
        self.assertIn("not a criteria section", self._reason("CHECKPOINT_CRITERIA_APPENDED", sections=plan))
        planted = {"acceptance criteria": ("<!-- AC:BEGIN -->\n\n- [ ] #1 alpha\n<!-- AC:END -->", "<!-- AC:BEGIN -->\n- [ ] #0 A BRAND NEW CRITERION\n- [ ] #1 alpha\n<!-- AC:END -->")}
        self.assertIn("inserted", self._reason("CHECKPOINT_CRITERIA_APPENDED", detail="- [ ] #0 A BRAND NEW CRITERION", sections=planted))
        marker = {"acceptance criteria": ("<!-- AC:BEGIN -->\n- [ ] #1 alpha\n<!-- AC:END -->", "<!-- AC:BEGIN -->\n- [ ] #1 alpha\n<!-- AC:END --> - [ ] #2 beta")}
        self.assertIn("inserted", self._reason("CHECKPOINT_CRITERIA_APPENDED", detail="- [ ] #2 beta", sections=marker))
        nested = {"acceptance criteria": ("- [ ] #1 alpha", "- [ ] #1 alpha - [ ] #2 beta")}
        self.assertIn("new criterion", self._reason("CHECKPOINT_CRITERIA_APPENDED", detail="- [ ] #2 beta", sections=nested))

    def test_predecessor_done_accepts_only_done(self) -> None:
        self.assertIsNone(self._fit("CHECKPOINT_PREDECESSOR_DONE", predecessor_status="Done"))
        self.assertIsNotNone(self._fit("CHECKPOINT_PREDECESSOR_DONE", predecessor_status="Blocked"))

    def test_attempt_undercount_accepts_only_undercounts(self) -> None:
        self.assertIsNone(self._fit("CHECKPOINT_ATTEMPT_UNDERCOUNT", expected=2, found=1))
        self.assertIsNotNone(self._fit("CHECKPOINT_ATTEMPT_UNDERCOUNT", expected=1, found=2))
        self.assertIsNotNone(self._fit("CHECKPOINT_ATTEMPT_UNDERCOUNT", expected=2, found=2))

    def test_duplicated_attempt_line_accepts_only_one_agreed_value(self) -> None:
        self.assertIsNone(self._fit("ATTEMPT_LINE_DUPLICATED", field="attempt", values=["4"]))
        self.assertIn("disagree", self._reason("ATTEMPT_LINE_DUPLICATED", field="attempt", values=["3", "4"]))
        self.assertIn("only", self._reason("ATTEMPT_LINE_DUPLICATED", field="candidate", values=["a" * 40]))

    def test_reference_corrected_accepts_only_dangling_to_real(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "docs").mkdir()
            (root / "docs/real.md").write_text("x\n", encoding="utf-8")
            (root / "other").mkdir()
            (root / "other/real.md").write_text("x\n", encoding="utf-8")
            index = _index(root)
            present_at_defect = {"docs/real.md", "docs/other.md", "other/real.md"}
            # The same question answered at HEAD says something else: the file that
            # dangled when the checkpoint was made was created later, and the file
            # that existed then was later removed. A predicate that asked HEAD
            # instead of the defect commit therefore reads the opposite facts.
            present_at_head = {"docs/gone.md", "docs/missing.md", "other/real.md"}
            index.is_file_at = lambda ref, p: p in (present_at_defect if ref == SHA else present_at_head)  # type: ignore[method-assign]
            pair = "docs/gone.md -> docs/real.md"
            self.assertIsNone(self._fit("CHECKPOINT_REFERENCE_CORRECTED", index, detail=pair, before=["docs/gone.md"], after=["docs/real.md"]))
            self.assertIn("quote exactly", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail="docs/gone.md -> docs/other.md", before=["docs/gone.md"], after=["docs/real.md"]))
            self.assertIn("existed at the defect commit", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail="docs/real.md -> docs/other.md", before=["docs/real.md"], after=["docs/other.md"]))
            self.assertIn("is not a file at the defect commit", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail="docs/gone.md -> docs/missing.md", before=["docs/gone.md"], after=["docs/missing.md"]))
            # Deleting the old file later must not retroactively make the correction fit.
            present_at_defect.add("docs/gone.md")
            self.assertIn("existed at the defect commit", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail=pair, before=["docs/gone.md"], after=["docs/real.md"]))
            present_at_defect.discard("docs/gone.md")
            self.assertIn("sibling", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail="docs/gone.md -> other/real.md", before=["docs/gone.md"], after=["other/real.md"]))
            for old_ref, new_ref in (("docs/real.md#x", "docs/other.md"), ("docs/gone.md", "docs/real.md#x"), ("https://x/docs/gone.md", "docs/real.md"), ("/docs/gone.md", "docs/real.md"), ("docs/../docs/gone.md", "docs/real.md")):
                self.assertIn("plain repository paths only", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail=f"{old_ref} -> {new_ref}", before=[old_ref], after=[new_ref]), (old_ref, new_ref))
            self.assertIn("exactly one", self._reason("CHECKPOINT_REFERENCE_CORRECTED", index, detail=pair, before=["docs/gone.md", "docs/gone2.md"], after=["docs/real.md"]))

    def test_dependency_declared_early_requires_a_later_full_verification(self) -> None:
        dep_integration, dependent_integration, later_candidate = "5" * 40, "6" * 40, "7" * 40
        dependent = _task(sections={"final summary": done_summary("a" * 40, assigned_base="b" * 40, integration=dependent_integration)})
        dependency = _task("BGOW-001.30", metadata={"modified_files": ["apps/android-wallet"]},
                           sections={"final summary": done_summary("c" * 40, assigned_base="d" * 40, integration=dep_integration)})
        later = _task("BGOW-001.43", sections={"final summary": done_summary(later_candidate, assigned_base="e" * 40)})

        def index_with(tasks: dict[str, Task], ancestors: set[tuple[str, str]]) -> ErrataIndex:
            index = _index(".")
            index.head = lambda: Backlog(config={}, tasks=tasks)  # type: ignore[method-assign]
            index.is_ancestor = lambda a, b: (a, b) in ancestors  # type: ignore[method-assign]
            index.changed_paths = lambda base, candidate: ["services/trust-publication/x.kt"]  # type: ignore[method-assign]
            return index

        proven = {(dep_integration, "HEAD"), (dep_integration, later_candidate), (dependent_integration, later_candidate)}
        full = {TASK: dependent, "BGOW-001.30": dependency, "BGOW-001.43": later}
        ctx = dict(status="Done", open_dependencies=["BGOW-001.30"])
        self.assertIsNone(self._fit("DEPENDENCY_DECLARED_EARLY", index_with(full, proven), **ctx))
        self.assertIn("no later full-repository verification",
                      self._fit("DEPENDENCY_DECLARED_EARLY", index_with({TASK: dependent, "BGOW-001.30": dependency}, proven), **ctx))
        self.assertIn("not in HEAD", self._reason("DEPENDENCY_DECLARED_EARLY", index_with(full, proven - {(dep_integration, "HEAD")}), **ctx))
        not_done = dict(full); not_done["BGOW-001.30"] = _task("BGOW-001.30", status="In Progress", sections={"implementation notes": "Attempt: 1"})
        self.assertIn("not Done", self._reason("DEPENDENCY_DECLARED_EARLY", index_with(not_done, proven), **ctx))
        touching = index_with(full, proven)
        touching.changed_paths = lambda base, candidate: ["apps/android-wallet/x.kt"]  # type: ignore[method-assign]
        self.assertIn("touched", self._reason("DEPENDENCY_DECLARED_EARLY", touching, **ctx))
        self.assertIn("only a Done task", self._reason("DEPENDENCY_DECLARED_EARLY", index_with(full, proven), status="In Progress", open_dependencies=["BGOW-001.30"]))

    def test_feature_label_added_later_accepts_only_that_addition(self) -> None:
        def show_at(defect: str, head: str) -> object:
            """Answer the file question differently at the defect commit and at HEAD.

            The historical labels must be read at the defect commit. A predicate
            that asked HEAD would find the very label it has to prove was added
            afterwards, so every graph-site case below can tell the two apart.
            """

            return lambda ref, p: defect if ref == SHA else head

        head_feature_only = "---\nid: x\nlabels:\n  - feature\n---\n"
        head_implementation_feature = "---\nid: x\nlabels:\n  - implementation\n  - feature\n---\n"
        index = _index(".")
        index.head_task = lambda task_id: _task(labels=("feature",))  # type: ignore[method-assign]
        index.show = show_at("---\nid: x\nlabels: []\n---\n", head_feature_only)  # type: ignore[method-assign]
        self.assertIsNone(self._fit("FEATURE_LABEL_ADDED_LATER", index))
        self.assertIsNone(self._fit("FEATURE_LABEL_ADDED_LATER", index, before=["x"], after=["x", "feature"]))
        self.assertIn("not exactly", self._reason("FEATURE_LABEL_ADDED_LATER", index, before=["x"], after=["feature"]))
        self.assertIn("not exactly", self._reason("FEATURE_LABEL_ADDED_LATER", index, before=["x"], after=["x", "feature", "security"]))
        index.head_task = lambda task_id: _task(labels=())  # type: ignore[method-assign]
        self.assertIn("still lacks", self._reason("FEATURE_LABEL_ADDED_LATER", index))
        # The graph-site form carries no transition facts: the labels at the defect commit are derived from the file.
        index.head_task = lambda task_id: _task(labels=("implementation", "feature"))  # type: ignore[method-assign]
        index.show = show_at("---\nid: x\nlabels:\n  - implementation\n---\n", head_implementation_feature)  # type: ignore[method-assign]
        self.assertIsNone(self._fit("FEATURE_LABEL_ADDED_LATER", index))
        index.show = show_at("---\nid: x\nlabels:\n  - security\n---\n", head_implementation_feature)  # type: ignore[method-assign]
        self.assertIn("not exactly", self._reason("FEATURE_LABEL_ADDED_LATER", index))
        # Flow-style YAML must read the same as block style: [security] -> {feature} is not feature-only.
        index.head_task = lambda task_id: _task(labels=("feature",))  # type: ignore[method-assign]
        index.show = show_at("---\nid: x\nlabels: [security]\n---\n", head_feature_only)  # type: ignore[method-assign]
        self.assertIn("not exactly", self._reason("FEATURE_LABEL_ADDED_LATER", index))
        index.show = show_at("---\nid: x\nlabels: []\n---\n", head_feature_only)  # type: ignore[method-assign]
        self.assertIsNone(self._fit("FEATURE_LABEL_ADDED_LATER", index))
        index.show = show_at("no front matter at all\n", head_feature_only)  # type: ignore[method-assign]
        self.assertIn("no readable label list", self._reason("FEATURE_LABEL_ADDED_LATER", index))
        # A scalar, a null or a missing key is a declaration that cannot be read,
        # never an empty list: otherwise repairing it would read as adding the label.
        for malformed in ("labels: security", "labels:", "labels: {a: b}", "title: x",
                          "labels:\n  - 7", "labels:\n  - true", "labels:\n  - [a]",
                          "labels:\n  - a\n  - a"):
            index.show = show_at(f"---\nid: x\n{malformed}\n---\n", head_feature_only)  # type: ignore[method-assign]
            self.assertIn("no readable label list", self._reason("FEATURE_LABEL_ADDED_LATER", index), malformed)

    def test_checkbox_lag_accepts_only_boxes_ticked_at_head(self) -> None:
        index = _index(".")
        index.head_task = lambda task_id: _task()  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_CHECKBOX_LAG", index))
        index.head_task = lambda task_id: _task(sections={"acceptance criteria": "- [ ] #1 done"})  # type: ignore[method-assign]
        self.assertIn("unticked", self._reason("DONE_CHECKBOX_LAG", index))

    def test_done_state_shape_accepts_only_a_descendant_touch_that_kept_the_evidence(self) -> None:
        index = _index(".")
        index.is_ancestor = lambda a, b: True  # type: ignore[method-assign]
        kept = dict(attempt="1", assigned_base="b" * 40, candidate=OTHER, reviewed_candidate=OTHER, integration=OTHER)
        told = "Attempt: 1\nThe reviewed story, unchanged by the later touch."
        self.assertIsNone(self._fit("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        self.assertIn("merge", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER, "2" * 40], candidate=OTHER, evidences=[kept, dict(kept)]))
        rewritten = dict(kept, candidate="3" * 40, reviewed_candidate="3" * 40, integration="3" * 40)
        self.assertIn("supersession", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, rewritten]))
        empty = {name: "" for name in kept}
        self.assertIn("empty", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[empty, dict(empty)]))
        verdict_rewritten = dict(kept, review_verdict="PASS")
        failed_before = dict(kept, review_verdict="")
        self.assertIn("supersession", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[failed_before, verdict_rewritten]))
        # The binding fields alone are not the record: rewriting the prose around them is content.
        self.assertIn("rewrote the summary narrative", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told + " Rewritten later."], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        self.assertIn("could not be read at every touch", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[None, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        # A touch inside the range still has to descend from the candidate: a merged
        # side branch is reachable from the end without descending from the start.
        index.is_ancestor = lambda a, b: not (a == OTHER and b == "5" * 40)  # type: ignore[method-assign]
        self.assertIn("does not descend from the candidate", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], touches=[SHA, "5" * 40], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        index.is_ancestor = lambda a, b: True  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], touches=[SHA, "5" * 40], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        # Every commit that touched the file in the range must be a plain commit.
        self.assertIn("is a merge or has no parent", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], touch_parents=[[SHA, OTHER], [OTHER, SHA, "2" * 40]], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        self.assertIsNone(self._fit("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], touch_parents=[[SHA, OTHER], [OTHER, SHA]], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        # Restored at the end is still a rewrite: every touch must carry the same story.
        self.assertIn("rewrote the summary narrative", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told + " Transient.", told], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))
        index.is_ancestor = lambda a, b: False  # type: ignore[method-assign]
        self.assertIn("descend", self._reason("DONE_STATE_COMMIT_SHAPE", index, summaries=[told, told], parents=[SHA, OTHER], candidate=OTHER, evidences=[kept, dict(kept)]))

    def test_done_evidence_superseded_requires_a_next_attempt_over_an_integrated_one(self) -> None:
        old_candidate, new_base, new_candidate = "3" * 40, "4" * 40, "5" * 40
        before = dict(attempt="3", assigned_base="2" * 40, candidate=old_candidate, reviewed_candidate=old_candidate, review_verdict="PASS", verification_result="PASS", integration=old_candidate)
        after = dict(attempt="4", assigned_base=new_base, candidate=new_candidate, reviewed_candidate=new_candidate, review_verdict="PASS", verification_result="PASS", integration=new_candidate)
        head_task = _task(sections={"final summary": done_summary(new_candidate, assigned_base=new_base, attempt=4)})

        def index_with(ancestors: set[tuple[str, str]], task: Task = head_task) -> ErrataIndex:
            index = _index(".")
            index.head_task = lambda task_id: task  # type: ignore[method-assign]
            index.is_ancestor = lambda a, b: (a, b) in ancestors  # type: ignore[method-assign]
            index.replays = lambda task_id, base, candidate: (None, 3)  # type: ignore[method-assign]
            return index

        proven = {(old_candidate, "HEAD"), (old_candidate, new_base), (new_candidate, SHA)}
        ok = dict(parents=[SHA, OTHER], evidences=[before, after], summaries=["one", "two"])
        self.assertIsNone(self._fit("DONE_RECORD_SUPERSEDED", index_with(proven), **ok))
        unreplayable = index_with(proven)
        unreplayable.replays = lambda task_id, base, candidate: ("candidate is not one non-merge commit on base", None)  # type: ignore[method-assign]
        self.assertIn("does not replay", self._reason("DONE_RECORD_SUPERSEDED", unreplayable, **ok))
        # The superseded record claims attempt 3; its candidate really replays as attempt 1.
        miscounted = index_with(proven)
        miscounted.replays = lambda task_id, base, candidate: (None, 1)  # type: ignore[method-assign]
        self.assertIn("replays as attempt 1", self._reason("DONE_RECORD_SUPERSEDED", miscounted, **ok))
        self.assertIn("never integrated", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven - {(old_candidate, "HEAD")}), **ok))
        self.assertIn("does not descend from the superseded", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven - {(old_candidate, new_base)}), **ok))
        self.assertIn("not the next attempt", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[dict(before, attempt="1"), after], summaries=["one", "two"]))
        self.assertIn("not the evidence recorded at HEAD", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven, _task()), **ok))
        self.assertIn("does not descend from the superseding", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven - {(new_candidate, SHA)}), **ok))
        # A fabricated record between two genuine ones: every step is proved, not just the ends.
        middle_base, middle_candidate = "6" * 40, "7" * 40
        middle = dict(attempt="5", assigned_base=middle_base, candidate=middle_candidate, reviewed_candidate=middle_candidate, review_verdict="PASS", verification_result="PASS", integration=middle_candidate)
        last = dict(after, attempt="6", assigned_base="8" * 40, candidate="9" * 40, reviewed_candidate="9" * 40, integration="9" * 40)
        head_last = _task(sections={"final summary": done_summary("9" * 40, assigned_base="8" * 40, attempt=6)})
        chain = {(old_candidate, "HEAD"), (old_candidate, new_base), ("9" * 40, SHA), (new_candidate, "HEAD"), (new_candidate, middle_base), (middle_candidate, "HEAD"), (middle_candidate, "8" * 40)}
        index = index_with(chain, head_last)
        index.replays = lambda task_id, base, candidate: (None, {old_candidate: 3, new_candidate: 4, middle_candidate: 5}.get(candidate, 0))  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_RECORD_SUPERSEDED", index, parents=[SHA, OTHER], evidences=[before, after, middle, last], summaries=["a", "b", "c", "d"]))
        index = index_with(chain, head_last)
        index.replays = lambda task_id, base, candidate: ("candidate is not one non-merge commit on base", None) if candidate == middle_candidate else (None, {old_candidate: 3, new_candidate: 4}.get(candidate, 0))  # type: ignore[method-assign]
        self.assertIn("does not replay", self._reason("DONE_RECORD_SUPERSEDED", index, parents=[SHA, OTHER], evidences=[before, after, middle, last], summaries=["a", "b", "c", "d"]))
        self.assertIn("is a merge or has no parent", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], touch_parents=[[SHA, OTHER, "2" * 40]], evidences=[before, after], summaries=["one", "two"]))
        # A supersession explains the touches that changed the evidence; the others
        # are still shape defects and must leave the recorded summary alone.
        self.assertIn("without superseding anything", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[before, before, after], summaries=["one", "rewritten", "two"]))
        self.assertIn("could not be read at every touch", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[before, after], summaries=["one"]))
        unbound_before = dict(before, reviewed_candidate="8" * 40)
        self.assertIn("superseded record is not itself bound", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[unbound_before, after], summaries=["one", "two"]))
        unbound_after = dict(after, integration="8" * 40)
        self.assertIn("superseding record is not itself bound", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[before, unbound_after], summaries=["one", "two"]))
        failed_before = dict(before, review_verdict="")
        self.assertIn("does not carry a PASS", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[failed_before, after], summaries=["one", "two"]))
        self.assertIn("no evidence was superseded", self._reason("DONE_RECORD_SUPERSEDED", index_with(proven), parents=[SHA, OTHER], evidences=[before, dict(before)], summaries=["one", "one"]))

    def test_done_state_sweep_accepts_only_ledger_only_tick_or_label_sweeps(self) -> None:
        index = _index(".")
        path = "backlog/tasks/bgow-001.01 - task.md"
        sibling = "backlog/tasks/bgow-001.02 - task.md"
        # Answer the sibling-ownership question here; unstubbed it would load the
        # real repository's ledger and make these cases depend on it.
        # These cases are about the file's text; that the object is a plain ledger
        # file the ledger knows is covered by the real-repository tests.
        index.task_at_path = lambda p: _task() if p in {path, sibling} else None  # type: ignore[method-assign]
        index.file_mode_at = lambda ref, p: "100644"  # type: ignore[method-assign]
        index.show = lambda ref, p: "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [x] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n"  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # An AC-marked span planted inside the Implementation Plan is content, not criteria.
        planted = lambda mark: f"---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [x] #1 x\n<!-- AC:END -->\n## Implementation Plan\n<!-- AC:BEGIN -->\n- [{mark}] planted\n<!-- AC:END -->\n"
        index.show = lambda ref, p: planted(" ") if ref.endswith("^") else planted("x")  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # A criteria heading and checkbox inside a fenced code block are content, not a section.
        fenced = lambda mark: f"---\nid: x\nlabels:\n  - a\n---\n## Implementation Plan\n```\n## Acceptance Criteria\n- [{mark}] #1 fenced\n```\n## Acceptance Criteria\n- [x] #1 real\n"
        index.show = lambda ref, p: fenced(" ") if ref.endswith("^") else fenced("x")  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # ...while a real criteria tick beneath a fenced block in the plan is still a tick sweep.
        real = lambda mark: f"---\nid: x\nlabels:\n  - a\n---\n## Implementation Plan\n```\n## Acceptance Criteria\n- [ ] #1 fenced\n```\n## Acceptance Criteria\n- [{mark}] #1 real\n"
        index.show = lambda ref, p: real(" ") if ref.endswith("^") else real("x")  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # A file declaring the criteria heading twice is not a well-formed tick sweep.
        twice = lambda mark: f"---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n- [{mark}] #1 x\n## Acceptance Criteria\n- [ ] #2 y\n"
        index.show = lambda ref, p: twice(" ") if ref.endswith("^") else twice("x")  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # A checkbox toggled outside the AC/DoD sections is content, not a tick sweep.
        index.show = lambda ref, p: "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [x] note\n"  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        index.show = lambda ref, p: ("---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [x] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n") if p == path else ("plan\n" if ref.endswith("^") else "rewritten plan\n")  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        self.assertIn("non-ledger", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, "services/x.kt"], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        self.assertIn("not a sweep", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        index.show = lambda ref, p: "---\nid: x\nlabels:\n  - a\n---\nbody\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n  - feature\n---\nbody\n"  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # A sibling whose label declaration is malformed is not a feature-label touch:
        # repairing "labels: security" to "[feature]" is a substantive label change.
        for malformed in ("labels: security", "labels:", "labels: {a: b}",
                          "labels:\n  - 7", "labels:\n  - a\n  - a"):
            index.show = lambda ref, p, m=malformed: f"---\nid: x\n{m}\n---\nbody\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - feature\n---\nbody\n"  # type: ignore[method-assign]
            self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER), malformed)
        # Adding the label while editing the body is a content change, not a label touch.
        index.show = lambda ref, p: "---\nid: x\nlabels:\n  - a\n---\nbody\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n  - feature\n---\nedited body\n"  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # Adding the label while changing another front-matter field is not one either.
        index.show = lambda ref, p: "---\nid: x\nstatus: In Progress\nlabels:\n  - a\n---\nbody\n" if ref.endswith("^") else "---\nid: x\nstatus: Done\nlabels:\n  - a\n  - feature\n---\nbody\n"  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # A "- feature" line inserted in the body is content, not a label.
        index.show = lambda ref, p: "---\nid: x\nlabels:\n  - a\n---\nbody\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\nbody\n  - feature\n"  # type: ignore[method-assign]
        self.assertIn("beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        index.show = lambda ref, p: "plan\n" if ref.endswith("^") else "other plan\n"  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # With every sibling clean, the task file's own change is what must be refused, and
        # by its own message: the sibling refusal also contains the word "beyond".
        ticked = lambda mark: f"---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [{mark}] #1 x\n<!-- AC:END -->\n"
        index.show = lambda ref, p: (("plan\n" if ref.endswith("^") else "other plan\n") if p == path else (ticked(" ") if ref.endswith("^") else ticked("x")))  # type: ignore[method-assign]
        self.assertIn("the task file changed beyond", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, "9" * 40], candidate=OTHER))
        # The task's own Done transition is validated elsewhere, but its siblings must still be clean.
        index.show = lambda ref, p: ("plan\n" if ref.endswith("^") else "other plan\n") if p == path else ("---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [x] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n")  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate=OTHER))
        index.show = lambda ref, p: "plan\n" if ref.endswith("^") else "other plan\n"  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate=OTHER))
        # A sibling whose own Done record this commit is (its candidate is the parent) is not a stray edit.
        index.show = lambda ref, p: ("---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [ ] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n" if ref.endswith("^") else "---\nid: x\nlabels:\n  - a\n---\n## Acceptance Criteria\n<!-- AC:BEGIN -->\n- [x] #1 x\n<!-- AC:END -->\n## Implementation Notes\n- [ ] note\n") if p == path else ("plan\n" if ref.endswith("^") else "done plan\n")  # type: ignore[method-assign]
        sibling_task = _task("BGOW-001.02", sections={"final summary": done_summary(OTHER, assigned_base="b" * 40)})
        index.task_at_path = lambda p: sibling_task if p == sibling else _task()  # type: ignore[method-assign]
        # The exemption holds only for the commit the sibling's own Done transition reads.
        index.last_touch = lambda p: SHA  # type: ignore[method-assign]
        self.assertIsNone(self._fit("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate="8" * 40))
        # An earlier commit that mutated the sibling and was restored later is validated by nobody.
        index.last_touch = lambda p: "6" * 40  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate="8" * 40))
        index.last_touch = lambda p: SHA  # type: ignore[method-assign]
        # A Done sibling whose own recorded candidate is not this commit's parent is a stray edit.
        other_candidate = _task("BGOW-001.02", sections={"final summary": done_summary("7" * 40, assigned_base="b" * 40)})
        index.task_at_path = lambda p: other_candidate if p == sibling else _task()  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate="8" * 40))
        # So is a sibling that is not Done at HEAD.
        open_sibling = _task("BGOW-001.02", status="In Progress", sections={"final summary": done_summary(OTHER, assigned_base="b" * 40)})
        index.task_at_path = lambda p: open_sibling if p == sibling else _task()  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate="8" * 40))
        index.task_at_path = lambda p: _task() if p == path else None  # type: ignore[method-assign]
        self.assertIn("sibling file changed", self._reason("DONE_STATE_SWEEP", index, changed_paths=[path, sibling], task_path=path, parents=[SHA, OTHER], candidate="8" * 40))


class ObserveIsExactTests(unittest.TestCase):
    def _fitting(self) -> ErrataIndex:
        return _index(".", Erratum(TASK, SHA, "CHECKPOINT_PREDECESSOR_DONE", NO_DETAIL, RATIONALE))

    def test_exact_identity_with_a_fitting_shape_is_answered(self) -> None:
        index = self._fitting()
        self.assertTrue(index.observe(_coded("CHECKPOINT_PREDECESSOR_DONE", predecessor_status="Done")))
        self.assertEqual(index.unused(), ())
        self.assertEqual(index.violations(), ())

    def test_a_different_task_commit_or_code_is_not_answered(self) -> None:
        index = self._fitting()
        other_task = BacklogError("x", code="CHECKPOINT_PREDECESSOR_DONE", task="BGOW-001.02", commit=SHA, context={"predecessor_status": "Done"})
        other_commit = BacklogError("x", code="CHECKPOINT_PREDECESSOR_DONE", task=TASK, commit=OTHER, context={"predecessor_status": "Done"})
        other_code = _coded("DONE_CHECKBOX_LAG")
        for error in (other_task, other_commit, other_code):
            with self.subTest(error=str(error)):
                self.assertFalse(index.observe(error))
        self.assertEqual(len(index.unused()), 1)

    def test_an_uncoded_failure_is_never_answered(self) -> None:
        self.assertFalse(self._fitting().observe(BacklogError("reviewer did not bind the candidate commit")))

    def test_a_record_that_does_not_fit_its_code_is_refused_and_reported(self) -> None:
        index = self._fitting()
        self.assertFalse(index.observe(_coded("CHECKPOINT_PREDECESSOR_DONE", predecessor_status="Blocked")))
        self.assertEqual(len(index.violations()), 1)
        self.assertIn("does not fit", index.violations()[0])
        self.assertEqual(len(index.unused()), 1)

    def test_the_same_defect_observed_again_is_still_answered(self) -> None:
        index = self._fitting()
        error = _coded("CHECKPOINT_PREDECESSOR_DONE", predecessor_status="Done")
        self.assertTrue(index.observe(error))
        self.assertTrue(index.observe(error))
        self.assertEqual(index.violations(), ())

    def test_a_second_different_failure_with_the_same_identity_is_refused(self) -> None:
        index = _index(".", Erratum(TASK, SHA, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE))
        self.assertTrue(index.observe(_coded("CHECKPOINT_ATTEMPT_UNDERCOUNT", expected=2, found=1)))
        self.assertFalse(index.observe(_coded("CHECKPOINT_ATTEMPT_UNDERCOUNT", expected=3, found=1)))
        self.assertEqual(len(index.violations()), 1)
        self.assertIn("second, different", index.violations()[0])


class RecordIsAppendOnlyTests(unittest.TestCase):
    """A committed row is immutable: the file may only grow."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        self.row = f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\t{RATIONALE}\n"
        _write(self.repo, self.row)
        commit_all(self.repo, "chore: record one correction")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_appending_a_row_is_allowed(self) -> None:
        _write(self.repo, self.row + f"BGOW-001.02\t{OTHER}\tDONE_CHECKBOX_LAG\t-\t{RATIONALE}\n")
        commit_all(self.repo, "chore: append")
        assert_append_only(self.repo)

    def test_rewriting_a_committed_rationale_is_refused(self) -> None:
        _write(self.repo, f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\tA deliberately different, length-compliant rationale.\n")
        commit_all(self.repo, "chore: rewrite")
        with self.assertRaisesRegex(BacklogError, "rewritten or removed at"):
            assert_append_only(self.repo)

    def test_removing_a_committed_row_is_refused(self) -> None:
        _write(self.repo, "")
        commit_all(self.repo, "chore: drop")
        with self.assertRaisesRegex(BacklogError, "rewritten or removed at"):
            assert_append_only(self.repo)

    def test_a_removed_row_is_named_by_task_commit_and_full_code(self) -> None:
        row = f"BGOW-001.79\t{'4' * 40}\tCHECKPOINT_REFERENCE_CORRECTED\tdocs/a.md -> docs/b.md\t{RATIONALE}\n"
        existing = (self.repo / ERRATA_PATH).read_text(encoding="utf-8")
        (self.repo / ERRATA_PATH).write_text(existing + row, encoding="utf-8")
        commit_all(self.repo, "chore: record a correction")
        (self.repo / ERRATA_PATH).write_text(existing, encoding="utf-8")
        with self.assertRaisesRegex(BacklogError, "BGOW-001.79 " + "4" * 40 + " CHECKPOINT_REFERENCE_CORRECTED"):
            assert_append_only(self.repo)

    def test_a_rewrite_restored_before_a_merge_is_still_refused(self) -> None:
        """The walk is over the whole history, so a discarded rewrite is still seen."""

        branch = git(self.repo, "rev-parse", "--abbrev-ref", "HEAD")
        git(self.repo, "checkout", "-q", "-b", "side")
        _write(self.repo, self.row.replace(RATIONALE, "A rewritten rationale nobody reviewed."))
        commit_all(self.repo, "chore: rewrite the rationale on a side branch")
        _write(self.repo, self.row)
        commit_all(self.repo, "chore: restore it on the side branch")
        git(self.repo, "checkout", "-q", branch)
        git(self.repo, "merge", "-q", "--no-ff", "-m", "chore: merge the side branch", "side")
        with self.assertRaises(BacklogError) as caught:
            assert_append_only(self.repo)
        self.assertIn("rewritten or removed", str(caught.exception))

    def test_an_uncommitted_row_is_not_a_grant(self) -> None:
        _write(self.repo, self.row + f"{TASK}\t{OTHER}\tDONE_CHECKBOX_LAG\t{NO_DETAIL}\t{RATIONALE}\n")
        with self.assertRaises(BacklogError) as caught:
            assert_append_only(self.repo)
        self.assertIn("not committed", str(caught.exception))

    def test_an_uncommitted_rewrite_is_refused_against_head(self) -> None:
        _write(self.repo, f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\tA deliberately different, length-compliant rationale.\n")
        with self.assertRaisesRegex(BacklogError, "working tree"):
            assert_append_only(self.repo)


class RecordIsExactTests(unittest.TestCase):
    def _refused(self, body: str, pattern: str) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            _write(root, body)
            with self.assertRaisesRegex(BacklogError, pattern):
                load_errata(root)

    def test_header_must_be_exact(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / ERRATA_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ERRATA_PATH).write_text("task\tcommit\tcode\twhy\n", encoding="utf-8")
            with self.assertRaisesRegex(BacklogError, "header"):
                load_errata(root)

    def test_every_column_must_be_filled(self) -> None:
        self._refused(f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\t\n", "fill every column")

    def test_a_short_rationale_is_refused(self) -> None:
        self._refused(f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\ttypo\n", "rationale")

    def test_an_abbreviated_commit_is_refused(self) -> None:
        self._refused(f"{TASK}\t0000000\tDONE_CHECKBOX_LAG\t-\t{RATIONALE}\n", "full lowercase commit SHA")

    def test_a_duplicate_record_is_refused(self) -> None:
        row = f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\t-\t{RATIONALE}\n"
        self._refused(row + row, "duplicates")

    def test_a_content_bearing_code_must_quote_its_content(self) -> None:
        for code in ("CHECKPOINT_CRITERIA_APPENDED", "CHECKPOINT_SCOPE_WIDENED", "CHECKPOINT_REFERENCE_CORRECTED"):
            with self.subTest(code=code):
                self._refused(f"{TASK}\t{SHA}\t{code}\t-\t{RATIONALE}\n", "quote the exact content")

    def test_a_shape_only_code_must_carry_no_detail(self) -> None:
        self._refused(f"{TASK}\t{SHA}\tDONE_CHECKBOX_LAG\tsomething\t{RATIONALE}\n", "carry no detail")

    def test_the_committed_record_parses_and_covers_only_known_codes(self) -> None:
        errata = load_errata(ROOT)
        self.assertTrue(errata)
        for erratum in errata:
            with self.subTest(task=erratum.task, code=erratum.code):
                self.assertIn(erratum.code, BOOKKEEPING_CODES)
                self.assertGreaterEqual(len(erratum.rationale), 24)


class EvidenceIsReadThroughTheLedgerParserTests(unittest.TestCase):
    """A Final Summary delimited by its heading alone reads exactly like a marker-wrapped one."""

    def test_heading_only_summary_yields_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            init_repo(root)
            write_task(root, "BGOW-001", campaign=True)
            write_task(root, TASK, status="Done", checked=False, summary=done_summary("a" * 40, assigned_base="b" * 40))
            commit = commit_all(root, "chore: done")
            from validate import _evidence_at
            from verify_candidate import load_task_snapshot
            path = f"backlog/tasks/{TASK.lower()} - task.md"
            fields = _evidence_at(root, commit, path)
            with self.assertRaises(BacklogError):
                load_task_snapshot(root, path, ref=commit)
        self.assertIsNotNone(fields)
        assert fields is not None
        self.assertEqual(fields["candidate"], "a" * 40)
        self.assertEqual(fields["review_verdict"], "PASS")


class DuplicatedEvidenceIsUnreadableTests(unittest.TestCase):
    """A field stated twice cannot be compared, so no shape record can answer its removal."""

    def _read(self, summary: str) -> dict[str, str] | None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            init_repo(root)
            write_task(root, "BGOW-001", campaign=True)
            write_task(root, TASK, status="Done", checked=True, summary=summary)
            commit = commit_all(root, "chore: done")
            from validate import _evidence_at
            return _evidence_at(root, commit, f"backlog/tasks/{TASK.lower()} - task.md")

    def test_a_contradictory_duplicate_candidate_is_unreadable(self) -> None:
        summary = done_summary("a" * 40, assigned_base="b" * 40) + "\nCandidate commit: " + "c" * 40 + "\n"
        self.assertIsNone(self._read(summary))

    def test_a_second_verdict_line_is_unreadable_even_when_it_does_not_parse(self) -> None:
        summary = done_summary("a" * 40, assigned_base="b" * 40) + "\nReview verdict: FAIL\n"
        self.assertIsNone(self._read(summary))

    def test_a_narrative_attempt_line_beside_one_strict_value_still_reads(self) -> None:
        summary = "Attempt: 4 (serial-width re-fix, see notes)\n" + done_summary("a" * 40, assigned_base="b" * 40, attempt=3)
        fields = self._read(summary)
        self.assertIsNotNone(fields)
        assert fields is not None
        self.assertEqual(fields["attempt"], "3")
        self.assertEqual(fields["candidate"], "a" * 40)

    def test_two_strict_attempt_values_are_unreadable(self) -> None:
        summary = "Attempt: 4\n" + done_summary("a" * 40, assigned_base="b" * 40, attempt=3)
        self.assertIsNone(self._read(summary))


class CandidateShapeChecksFailClosedTests(unittest.TestCase):
    """In a real repository: the candidate's own checks refuse even while a sink answers everything.

    Criterion 3 asks that no substantive check became suppressible. These four run
    inside ``verify_candidate.verify``, so a record cannot reach them; the proof is
    that with a sink that answers every observation they still raise, uncoded, and
    the sink is never even consulted.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1))
        self.base = commit_all(self.repo, "chore: activate task attempt 1")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _refuses(self, candidate: str, expected: str) -> None:
        sink = Sink(answer=True)
        with corrections(sink):
            with self.assertRaises(BacklogError) as caught:
                verify_candidate.verify(self.repo, TASK, self.base, candidate, require_current_head=False)
        self.assertIn(expected, str(caught.exception))
        self.assertIsNone(caught.exception.code)
        self.assertEqual(sink.seen, [])

    def test_a_candidate_of_two_commits_is_refused(self) -> None:
        (self.repo / "packages/example/original.txt").write_text("one\n", encoding="utf-8")
        commit_all(self.repo, "feat: first half")
        (self.repo / "packages/example/original.txt").write_text("two\n", encoding="utf-8")
        self._refuses(commit_all(self.repo, "feat: second half"), "directly after the assigned base")

    def test_a_candidate_touching_paths_outside_the_declared_scope_is_refused(self) -> None:
        (self.repo / "packages/example/original.txt").write_text("changed\n", encoding="utf-8")
        (self.repo / "packages/other").mkdir(parents=True)
        (self.repo / "packages/other/x.txt").write_text("stray\n", encoding="utf-8")
        self._refuses(commit_all(self.repo, "feat: implement"), "outside task scope")

    def test_a_candidate_introducing_a_symlink_is_refused(self) -> None:
        (self.repo / "packages/example/link.txt").symlink_to("original.txt")
        self._refuses(commit_all(self.repo, "feat: implement"), "unsupported")


class ReferenceTargetsMustBeFilesTests(unittest.TestCase):
    """A corrected reference must name a document, not merely something that exists."""

    def test_only_a_regular_file_counts_as_present(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            init_repo(repo)
            write_task(repo, "BGOW-001", campaign=True)
            (repo / "docs/delivery").mkdir(parents=True)
            (repo / "docs/delivery/quality-gates.md").write_text("gates\n", encoding="utf-8")
            (repo / "docs/real.md").write_text("real\n", encoding="utf-8")
            (repo / "docs/link.md").symlink_to("real.md")
            head = commit_all(repo, "chore: add documents")
            index = ErrataIndex((), repo)
            self.assertTrue(index.is_file_at(head, "docs/real.md"))
            self.assertTrue(index.is_file_at(head, "docs/delivery/quality-gates.md"))
            # A directory exists in the object store, and is not a document.
            self.assertFalse(index.is_file_at(head, "docs/delivery"))
            self.assertFalse(index.is_file_at(head, "docs/link.md"))
            self.assertFalse(index.is_file_at(head, "docs/absent.md"))


class HistoricalReadsBindToTheirOwnCommitTests(unittest.TestCase):
    """A coded defect found while reading an earlier attempt belongs to that commit.

    The attempt history is walked commit by commit. If those reads were not bound
    to the commit being read, every coded failure they raise would be attributed
    to whatever ref the validator happens to be working on, so a record written
    for the ref under validation would answer a defect that lives in the past.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        # The first attempt's checkpoint carries the bookkeeping defect: the attempt
        # line was written twice, with the same value.
        duplicated = active_notes(attempt=1).replace("Attempt: 1\n", "Attempt: 1\nAttempt: 1\n")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=duplicated)
        self.historical = commit_all(self.repo, "chore: activate attempt 1 with a duplicated line")
        (self.repo / "packages/example/original.txt").write_text("first\n", encoding="utf-8")
        commit_all(self.repo, "feat: implement attempt 1")
        # The task is put back to rest with its notes cleared, so the state the
        # checkpoint sits on is clean and only the walk through history reaches
        # the defective commit.
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        self.reopened = commit_all(self.repo, "chore: return the task to rest")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.",
                   notes=active_notes(attempt=2, branch=f"worker/{TASK}/attempt-2"))
        self.base = commit_all(self.repo, "chore: activate attempt 2")
        (self.repo / "packages/example/original.txt").write_text("second\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: implement attempt 2")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _verify_with(self, commit: str) -> tuple[BacklogError | None, ErrataIndex]:
        index = ErrataIndex((Erratum(TASK, commit, "ATTEMPT_LINE_DUPLICATED", NO_DETAIL, RATIONALE),), self.repo)
        with corrections(index):
            try:
                verify_candidate.verify(self.repo, TASK, self.base, self.candidate, require_current_head=False)
            except BacklogError as exc:
                return exc, index
        return None, index

    def test_a_record_naming_the_historical_commit_answers_it(self) -> None:
        failure, index = self._verify_with(self.historical)
        self.assertIsNone(failure)
        self.assertEqual(index.violations(), ())
        self.assertEqual(index.unused(), ())

    def test_a_record_naming_the_state_the_walk_started_from_does_not(self) -> None:
        failure, index = self._verify_with(self.reopened)
        self.assertIsNotNone(failure)
        self.assertIn("duplicate attempt", str(failure))
        self.assertIn(f"unanswered ATTEMPT_LINE_DUPLICATED for {TASK} at {self.historical}", str(failure))
        self.assertEqual([erratum.identity for erratum in index.unused()], [(TASK, self.reopened, "ATTEMPT_LINE_DUPLICATED")])


class RecordHealthIsWiredIntoValidationTests(unittest.TestCase):
    """The three record controls are reported by the validator, not only implemented.

    Each of them has its own unit tests; what these cover is that validation
    actually calls them, which is where a control quietly stops running.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1))
        self.checkpoint = commit_all(self.repo, "chore: activate task attempt 1")
        (self.repo / "packages/example/original.txt").write_text("changed\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: implement")
        self.summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1),
                   summary=self.summary, checked=True)
        self.head = commit_all(self.repo, "docs(backlog): record the task as Done")
        self.ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run(self, body: str) -> list[str]:
        _write(self.repo, body)
        head = commit_all(self.repo, "docs(automation): update the correction record")
        return validate_record_state(self.repo, self.ledger, head)

    def test_a_clean_history_reports_nothing(self) -> None:
        self.assertEqual(self._run(""), [])

    def test_a_record_that_answers_nothing_is_reported(self) -> None:
        errors = self._run(f"{TASK}\t{self.head}\tDONE_CHECKBOX_LAG\t{NO_DETAIL}\t{RATIONALE}\n")
        self.assertTrue(any("answers no DONE_CHECKBOX_LAG failure" in e for e in errors), errors)

    def test_a_record_that_does_not_fit_its_code_is_reported(self) -> None:
        # The boxes are unticked again and stay unticked at HEAD, so the lag code
        # is raised there and its predicate refuses the record.
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1),
                   summary=self.summary, checked=False)
        touched = commit_all(self.repo, "docs(backlog): untick the boxes again")
        errors = self._run(f"{TASK}\t{touched}\tDONE_CHECKBOX_LAG\t{NO_DETAIL}\t{RATIONALE}\n")
        self.assertTrue(any("does not fit DONE_CHECKBOX_LAG" in e for e in errors), errors)

    def test_a_rewritten_committed_row_is_refused(self) -> None:
        row = f"{TASK}\t{self.head}\tDONE_CHECKBOX_LAG\t{NO_DETAIL}\t{RATIONALE}"
        self._run(row + "\n")
        with self.assertRaises(BacklogError) as caught:
            self._run(row + " Rewritten.\n")
        self.assertIn("rewritten or removed", str(caught.exception))


class AConcealedSiblingRepairIsNotALabelSweepTests(unittest.TestCase):
    """End to end: a sibling's malformed label declaration repaired inside a sweep.

    The sibling is valid at the candidate and valid at HEAD; only an intermediate
    commit leaves its ``labels`` as a scalar. If a malformed declaration read as
    "no labels", the sweep would see exactly the feature label being added and a
    shape-only record would cover a substantive repair.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        gate = done_summary("0" * 40, assigned_base="0" * 40)
        write_task(self.repo, "BGOW-001.90", modified_files=("packages/gate",), plan="Implement and test.",
                   foundation_gate="G1", status="Done", checked=True, summary=gate)
        write_task(self.repo, "BGOW-001.91", modified_files=("packages/gate",), plan="Implement and test.",
                   foundation_gate="B10", dependencies=("BGOW-001.90",), status="Done", checked=True, summary=gate)
        write_task(self.repo, "BGOW-001.92", modified_files=("packages/gate",), plan="Implement and test.",
                   foundation_gate="G2", dependencies=("BGOW-001.91",), status="Done", checked=True, summary=gate)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.",
                   dependencies=("BGOW-001.91",))
        self.sibling = write_task(self.repo, "BGOW-001.02", modified_files=("packages/other",),
                                  plan="Implement and test.", feature=True, dependencies=("BGOW-001.92",))
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plans")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1), dependencies=("BGOW-001.91",))
        self.checkpoint = commit_all(self.repo, "chore: activate the task")
        (self.repo / "packages/example/original.txt").write_text("changed\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: implement")
        self.summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        self._write_task_state(checked=False)
        self.done = commit_all(self.repo, "docs(backlog): record the task as Done with unticked boxes")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_task_state(self, *, checked: bool) -> None:
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1), summary=self.summary,
                   checked=checked, dependencies=("BGOW-001.91",))

    def _sweep_repairing_the_sibling(self) -> str:
        text = self.sibling.read_text(encoding="utf-8")
        self.sibling.write_text(text.replace("labels: [feature]", "labels: security"), encoding="utf-8")
        commit_all(self.repo, "docs(backlog): break the sibling out of sight")
        self._write_task_state(checked=True)
        text = self.sibling.read_text(encoding="utf-8")
        self.sibling.write_text(text.replace("labels: security", "labels: [feature]"), encoding="utf-8")
        return commit_all(self.repo, "docs(backlog): tick the boxes and repair the sibling")

    def _sweep_ticking_the_sibling(self) -> str:
        self._write_task_state(checked=True)
        write_task(self.repo, "BGOW-001.02", modified_files=("packages/other",), plan="Implement and test.",
                   feature=True, dependencies=("BGOW-001.92",), checked=True)
        return commit_all(self.repo, "docs(backlog): tick the boxes of both tasks")

    def _run(self, sweep: str) -> tuple[list[str], ErrataIndex]:
        index = ErrataIndex((
            Erratum(TASK, self.done, "DONE_CHECKBOX_LAG", NO_DETAIL, RATIONALE),
            Erratum(TASK, sweep, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            Erratum(TASK, sweep, "DONE_STATE_SWEEP", NO_DETAIL, RATIONALE),
        ), self.repo)
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})
        return validate_done_history(self.repo, ledger, sweep, index), index

    def test_a_sweep_at_a_middle_touch_is_reported_at_that_commit(self) -> None:
        """The sweep question is asked at every touch, not only at the last one.

        The Done record itself ticks a sibling's boxes; a later touch ticks this
        task's own. Asking only the last commit would leave the middle sweep
        unobserved and its record unused.
        """

        import subprocess

        # Rebuild the history so the Done record itself is the sweep: it records
        # this task and ticks a sibling's boxes in one commit.
        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        self._write_task_state(checked=False)
        write_task(self.repo, "BGOW-001.02", modified_files=("packages/other",), plan="Implement and test.",
                   feature=True, dependencies=("BGOW-001.92",), checked=True)
        swept = commit_all(self.repo, "docs(backlog): record Done and tick the sibling")
        self._write_task_state(checked=True)
        state = commit_all(self.repo, "docs(backlog): tick this task's own boxes")
        index = ErrataIndex((
            Erratum(TASK, swept, "DONE_CHECKBOX_LAG", NO_DETAIL, RATIONALE),
            Erratum(TASK, swept, "DONE_STATE_SWEEP", NO_DETAIL, RATIONALE),
            Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
        ), self.repo)
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})
        errors = validate_done_history(self.repo, ledger, state, index)
        self.assertEqual(errors, [])
        self.assertEqual(index.violations(), ())
        self.assertEqual([erratum.identity for erratum in index.unused()], [])

    def test_repairing_a_scalar_label_declaration_is_not_a_feature_label_touch(self) -> None:
        errors, index = self._run(self._sweep_repairing_the_sibling())
        self.assertTrue(any("unanswered DONE_STATE_SWEEP" in e for e in errors), errors)
        self.assertTrue(
            any("sibling file changed beyond" in violation for violation in index.violations()),
            index.violations(),
        )

    def test_a_sibling_that_is_not_a_plain_task_file_is_not_a_tick(self) -> None:
        """The object comes first: a mode change, a symlink or a stray file is not a tick."""

        # The sibling's boxes are ticked and its mode changed in the same commit.
        self._write_task_state(checked=True)
        write_task(self.repo, "BGOW-001.02", modified_files=("packages/other",), plan="Implement and test.",
                   feature=True, dependencies=("BGOW-001.92",), checked=True)
        self.sibling.chmod(0o755)
        state = commit_all(self.repo, "docs(backlog): tick the boxes and change the sibling's mode")
        errors, index = self._run(state)
        self.assertTrue(any("sibling file changed beyond" in violation for violation in index.violations()),
                        index.violations())

    def test_a_stray_file_under_the_task_directory_is_not_a_sibling_task(self) -> None:
        # The stray file exists on both sides of the touch, carries front matter
        # claiming a real task id, and its diff is a tick. Only the ledger's own
        # answer - it never loads this path as a task - can refuse it.
        stray = self.repo / "backlog/tasks/not-a-task.txt"
        stray.write_text("---\nid: BGOW-001.02\n---\n\n## Acceptance Criteria\n\n- [ ] #1 looks like a criterion\n", encoding="utf-8")
        commit_all(self.repo, "docs(backlog): add a stray file under the task directory")
        self._write_task_state(checked=True)
        stray.write_text("---\nid: BGOW-001.02\n---\n\n## Acceptance Criteria\n\n- [x] #1 looks like a criterion\n", encoding="utf-8")
        state = commit_all(self.repo, "docs(backlog): tick the boxes and the stray file")
        errors, index = self._run(state)
        self.assertTrue(any("sibling file changed beyond" in violation for violation in index.violations()),
                        index.violations())

    def test_a_tick_only_sibling_touch_is_still_a_sweep(self) -> None:
        errors, index = self._run(self._sweep_ticking_the_sibling())
        self.assertEqual(errors, [])
        self.assertEqual(index.violations(), ())
        self.assertEqual(index.unused(), ())


class TheRangeWalkSeesMergedBranchTouchesTests(unittest.TestCase):
    """A touch hidden on a merged branch is still a touch.

    Git's default path history is simplified: when a merge result matches one
    parent, the commits that changed the file on the merged side can be omitted
    entirely. That is exactly the shape of a plant-and-restore, so the walk that
    feeds every range check has to ask for the full history.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        self.path = write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1))
        self.checkpoint = commit_all(self.repo, "chore: activate the task")
        (self.repo / "packages/example/original.txt").write_text("changed\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: implement")
        self.summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        self._write_done(plan="Implement and test.")
        self.done = commit_all(self.repo, "docs(backlog): record the task as Done")
        branch = git(self.repo, "rev-parse", "--abbrev-ref", "HEAD")
        git(self.repo, "checkout", "-q", "-b", "side")
        self._write_done(plan="A plan nobody reviewed.")
        self.planted = commit_all(self.repo, "docs(backlog): plant on the side branch")
        self._write_done(plan="Implement and test.")
        commit_all(self.repo, "docs(backlog): restore on the side branch")
        git(self.repo, "checkout", "-q", branch)
        git(self.repo, "merge", "-q", "--no-ff", "-m", "chore: merge the side branch", "side")
        self.head = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_done(self, *, plan: str) -> None:
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan=plan, notes=active_notes(attempt=1), summary=self.summary, checked=True)

    def test_a_merge_that_touches_the_file_is_refused(self) -> None:
        """A merge in the middle of the range is not a plain commit, and is asked about."""

        git(self.repo, "checkout", "-q", "-B", "merge-case", self.candidate)
        self._write_done(plan="Implement and test.")
        commit_all(self.repo, "docs(backlog): record the task as Done")
        git(self.repo, "checkout", "-q", "-b", "renaming")
        write_task(self.repo, TASK, title="Task renamed on a branch", status="Done",
                   modified_files=("packages/example",), plan="Implement and test.",
                   notes=active_notes(attempt=1), summary=self.summary, checked=True)
        commit_all(self.repo, "docs(backlog): rename the task on a branch")
        git(self.repo, "checkout", "-q", "merge-case")
        (self.repo / "packages/example/original.txt").write_text("moved on\n", encoding="utf-8")
        commit_all(self.repo, "chore: unrelated change")
        git(self.repo, "merge", "-q", "--no-ff", "-m", "chore: merge the renaming branch", "renaming")
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="A plan nobody reviewed.", notes=active_notes(attempt=1), summary=self.summary, checked=True)
        state = commit_all(self.repo, "docs(backlog): touch the file once more")
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})
        index = ErrataIndex((Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),), self.repo)
        validate_done_history(self.repo, ledger, state, index)
        self.assertTrue(
            any("is a merge or has no parent" in violation for violation in index.violations()),
            index.violations(),
        )

    def test_a_mode_change_at_a_middle_touch_is_reported(self) -> None:
        """The object mode is checked at every touch, not only at the last one."""

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        self._write_done(plan="Implement and test.")
        commit_all(self.repo, "docs(backlog): record the task as Done")
        self.path.chmod(0o755)
        commit_all(self.repo, "docs(backlog): make the task file executable")
        self.path.chmod(0o644)
        state = commit_all(self.repo, "docs(backlog): restore the mode")
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})
        index = ErrataIndex((Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),), self.repo)
        errors = validate_done_history(self.repo, ledger, state, index)
        self.assertTrue(any("100644" in error for error in errors), errors)

    def test_the_planted_commit_is_walked_and_reported(self) -> None:
        relative = str(self.path.relative_to(self.repo))
        self.assertIn(self.planted, _touches_after(self.repo, relative, self.candidate, self.head))
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.summary})})
        index = ErrataIndex((Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),), self.repo)
        errors = validate_done_history(self.repo, ledger, self.head, index)
        self.assertTrue(
            any("rewrites the reviewed planning contract" in error and "implementation plan" in error for error in errors),
            errors,
        )


class DeclaredSequencesAreListsOfUniqueStringsTests(unittest.TestCase):
    """The transition compares declared sequences; a malformed one is not an empty one.

    `modified_files`, `references` and `labels` all reach the comparison through
    the same helper. Coercing a scalar, a null or a list with non-string or
    repeated entries to an empty list would turn the repair of a malformed
    declaration into an addition to an empty one, which is the shape a record
    may cover.
    """

    def test_a_well_formed_sequence_is_returned_unchanged(self) -> None:
        self.assertEqual(_listed(["services/a", "services/b"]), ["services/a", "services/b"])
        self.assertEqual(_listed([]), [])

    def test_anything_else_is_refused(self) -> None:
        for malformed in ("services/a", None, True, 7, {"a": 1}, ["a", 7], ["a", ["b"]], ["a", "a"]):
            with self.assertRaises(BacklogError, msg=repr(malformed)):
                _listed(malformed)


class LastTouchIsReadFromHeadTests(unittest.TestCase):
    """The commit the ledger validates a task file at is its last change in HEAD."""

    def test_it_names_the_commit_that_last_changed_each_path(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            init_repo(repo)
            write_task(repo, "BGOW-001", campaign=True)
            first = write_task(repo, TASK, modified_files=("packages/example",))
            second = write_task(repo, "BGOW-001.02", modified_files=("packages/other",))
            commit_all(repo, "chore: commit both tasks")
            write_task(repo, "BGOW-001.02", status="In Progress", modified_files=("packages/other",),
                       notes=active_notes(attempt=1))
            second_touch = commit_all(repo, "chore: activate the sibling")
            write_task(repo, TASK, status="In Progress", modified_files=("packages/example",),
                       notes=active_notes(attempt=1))
            first_touch = commit_all(repo, "chore: activate the task")
            index = ErrataIndex((), repo)
            # Task paths carry spaces; the lookup must be literal, not a pattern.
            self.assertIn(" ", first.name)
            self.assertEqual(index.last_touch(str(first.relative_to(repo))), first_touch)
            self.assertEqual(index.last_touch(str(second.relative_to(repo))), second_touch)
            self.assertIsNone(index.last_touch("backlog/tasks/bgow-001.99 - absent.md"))


class SupersessionCannotClaimAnAttemptItNeverWasTests(unittest.TestCase):
    """End to end, in a real repository: a superseded record must be the attempt it says it was.

    Three genuine attempts exist. The Done record first written names attempt 1's
    candidate while claiming to have been attempt 2, and is then replaced by the
    genuine attempt-3 record. Every chronological fact fits; only the replay of
    the superseded candidate can tell that its claimed number is false, which is
    what conceals which record was really superseded.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        self.bases: dict[int, str] = {}
        self.candidates: dict[int, str] = {}
        for attempt in (1, 2, 3):
            write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                       plan="Implement and test.",
                       notes=active_notes(attempt=attempt, branch=f"worker/{TASK}/attempt-{attempt}"))
            self.bases[attempt] = commit_all(self.repo, f"chore: activate attempt {attempt}")
            (self.repo / "packages/example/original.txt").write_text(f"attempt {attempt}\n", encoding="utf-8")
            self.candidates[attempt] = commit_all(self.repo, f"feat: implement attempt {attempt}")
        self.notes = active_notes(attempt=3, branch=f"worker/{TASK}/attempt-3")
        self.recorded = done_summary(self.candidates[3], assigned_base=self.bases[3], attempt=3)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _supersede(self, superseded: str) -> str:
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=self.notes, summary=superseded, checked=True)
        commit_all(self.repo, "docs(backlog): record the task as Done")
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=self.notes, summary=self.recorded, checked=True)
        return commit_all(self.repo, "docs(backlog): replace the Done record")

    def _run(self, state: str) -> tuple[list[str], ErrataIndex]:
        index = ErrataIndex((Erratum(TASK, state, "DONE_RECORD_SUPERSEDED", NO_DETAIL, RATIONALE),), self.repo)
        ledger = Backlog(config={}, tasks={TASK: _task(sections={"final summary": self.recorded})})
        return validate_done_history(self.repo, ledger, state, index), index

    def test_a_fabricated_predecessor_is_refused_naming_the_replayed_attempt(self) -> None:
        false_record = done_summary(self.candidates[1], assigned_base=self.bases[1], attempt=2)
        errors, index = self._run(self._supersede(false_record))
        self.assertTrue(any("unanswered DONE_RECORD_SUPERSEDED" in e for e in errors), errors)
        self.assertTrue(
            any("claims attempt 2 but its candidate replays as attempt 1" in v for v in index.violations()),
            index.violations(),
        )

    def test_the_true_predecessor_is_answered(self) -> None:
        true_record = done_summary(self.candidates[2], assigned_base=self.bases[2], attempt=2)
        errors, index = self._run(self._supersede(true_record))
        self.assertEqual(errors, [])
        self.assertEqual(index.violations(), ())
        self.assertEqual(index.unused(), ())


class ReplayDerivesTheAttemptTests(unittest.TestCase):
    """In a real repository: the attempt a replay proves is read from the checkpoint chain.

    A record that says which attempt it was is a claim; only the checkpoint the
    candidate sits on can settle it. If ``replays`` returned a constant, or the
    number its caller passed in, a first attempt could pose as a third one.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1))
        self.first_base = commit_all(self.repo, "chore: activate task attempt 1")
        (self.repo / "packages/example/original.txt").write_text("first\n", encoding="utf-8")
        self.first_candidate = commit_all(self.repo, "feat: implement attempt 1")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.",
                   notes=active_notes(attempt=2, branch="worker/BGOW-001.01/attempt-2"))
        self.second_base = commit_all(self.repo, "chore: activate task attempt 2")
        (self.repo / "packages/example/original.txt").write_text("second\n", encoding="utf-8")
        self.second_candidate = commit_all(self.repo, "feat: implement attempt 2")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _index(self) -> ErrataIndex:
        return ErrataIndex((), self.repo)

    def test_the_attempt_follows_the_checkpoint_the_candidate_sits_on(self) -> None:
        self.assertEqual(self._index().replays(TASK, self.first_base, self.first_candidate), (None, 1))
        self.assertEqual(self._index().replays(TASK, self.second_base, self.second_candidate), (None, 2))

    def test_a_candidate_that_does_not_replay_proves_no_attempt(self) -> None:
        error, attempt = self._index().replays(TASK, self.first_base, self.second_candidate)
        self.assertIsNotNone(error)
        self.assertIsNone(attempt)
        error, attempt = self._index().replays(TASK, "", self.first_candidate)
        self.assertEqual(error, "no assigned base or candidate recorded")
        self.assertIsNone(attempt)


class LaterChecksStillRunAfterAnAnsweredFailureTests(unittest.TestCase):
    """End to end, in a real repository: answering one replay defect does not skip the rest."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        init_repo(self.repo)
        write_task(self.repo, "BGOW-001", campaign=True)
        write_task(self.repo, TASK, modified_files=("packages/example",), plan="Implement and test.")
        (self.repo / "packages/example").mkdir(parents=True)
        (self.repo / "packages/example/original.txt").write_text("base\n", encoding="utf-8")
        (self.repo / "docs/governance").mkdir(parents=True)
        (self.repo / "docs/governance/decision-register.md").write_text(
            "## Q-01 — Fixture\n\n- **Приоритет:** P0\n- **Статус:** DECIDED\n"
            "- **Отговорник:** Test owner\n- **Decision record:** DEC-001\n",
            encoding="utf-8",
        )
        commit_all(self.repo, "chore: commit implementation plan")
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.", notes=active_notes(attempt=1))
        commit_all(self.repo, "chore: activate task attempt 1")
        # A second checkpoint that repeats attempt 1: history already holds attempt 1,
        # so the validator expects 2. That is the bookkeeping defect under test.
        write_task(self.repo, TASK, status="In Progress", modified_files=("packages/example",),
                   plan="Implement and test.",
                   notes=active_notes(attempt=1, branch="worker/BGOW-001.01/attempt-1b"))
        self.checkpoint = commit_all(self.repo, "chore: re-activate task with an undercounted attempt")
        (self.repo / "packages/example/original.txt").write_text("changed\n", encoding="utf-8")
        self.candidate = commit_all(self.repo, "feat: implement")
        # HEAD stays at the checkpoint, so the candidate is deliberately NOT integrated:
        # that is a later check the replay must still reach.
        import subprocess
        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.checkpoint], check=True)

    def tearDown(self) -> None:
        self.temp.cleanup()

    notes_after = active_notes(attempt=1, branch="worker/BGOW-001.01/attempt-1b")

    def _ledger(self) -> Backlog:
        summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        return Backlog(config={}, tasks={TASK: _task(sections={"final summary": summary})})

    def test_without_a_record_the_replay_fails_closed(self) -> None:
        errors = validate_done_history(self.repo, self._ledger(), self.checkpoint, ErrataIndex.empty())
        self.assertTrue(any("attempt must be exactly 2; found 1" in e for e in errors), errors)

    def test_the_done_transition_runs_even_when_the_state_commit_shape_is_answered(self) -> None:
        """An answered shape defect must not hide a rewritten planning contract."""

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=summary, checked=True)
        commit_all(self.repo, "docs(backlog): record the task as Done")
        # A later touch that keeps the evidence but rewrites the reviewed plan.
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="A plan nobody reviewed.", summary=summary, checked=True)
        state = commit_all(self.repo, "docs(backlog): touch the Done task again")
        index = ErrataIndex(
            (
                Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),
                Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            ),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), state, index)
        self.assertFalse(any("unanswered DONE_STATE_COMMIT_SHAPE" in e for e in errors), errors)
        self.assertTrue(any("rewrites the reviewed planning contract" in e for e in errors), errors)
        self.assertEqual(index.violations(), ())
        self.assertEqual(index.unused(), ())

    def test_a_plant_restored_before_head_is_still_reported(self) -> None:
        """Every touch after the candidate is compared with the reviewed contract.

        One touch used to be mandatory, so the last state was the whole history.
        Once a record can legitimise a second touch, a plan planted in the Done
        record and restored by that second touch would otherwise be validated by
        nobody: the shape record covers the touch, and the transition check only
        ever looked at the end of the chain.
        """

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="A plan nobody reviewed.", summary=summary, checked=True)
        planted = commit_all(self.repo, "docs(backlog): record the task as Done")
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=summary, checked=True)
        state = commit_all(self.repo, "docs(backlog): restore the reviewed plan")
        index = ErrataIndex(
            (
                Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),
                Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            ),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), state, index)
        self.assertFalse(any("unanswered DONE_STATE_COMMIT_SHAPE" in e for e in errors), errors)
        self.assertTrue(
            any("rewrites the reviewed planning contract" in e and "implementation plan" in e for e in errors),
            errors,
        )
        self.assertEqual(index.violations(), ())
        self.assertEqual(index.unused(), ())

    def test_a_narrative_rewrite_is_not_a_shape_defect(self) -> None:
        """The binding fields survive the touch, but the story around them does not."""

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=summary + "\n\nSealed gate green, 144 of 144.", checked=True)
        commit_all(self.repo, "docs(backlog): record the task as Done")
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=summary + "\n\nSealed gate never run; story rewritten later.", checked=True)
        state = commit_all(self.repo, "docs(backlog): rewrite the recorded story")
        self._refuses_narrative_rewrite(state)

    def test_an_extra_touch_cannot_turn_a_replaced_record_into_a_shape_defect(self) -> None:
        """The routing is decided over the whole range, not by the last step.

        A fabricated predecessor is refused by the supersession predicate. If the
        code were chosen from the last two states alone, appending one commit
        that leaves the summary untouched would relabel the same history as a
        commit-shape defect and skip every chronological proof.
        """

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        first = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=self.notes_after, summary=first, checked=True)
        commit_all(self.repo, "docs(backlog): record the task as Done")
        replaced = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1) + "\n\nRewritten evidence."
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=self.notes_after, summary=replaced, checked=True)
        commit_all(self.repo, "docs(backlog): replace the record")
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", notes=self.notes_after, summary=replaced, checked=True,
                   title="Task renamed later")
        state = commit_all(self.repo, "docs(backlog): touch the file once more")
        index = ErrataIndex(
            (
                Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),
                Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            ),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), state, index)
        self.assertTrue(any("unanswered DONE_STATE_COMMIT_SHAPE" in e for e in errors), errors)
        self.assertTrue(
            any("rewrote the summary narrative" in v or "not a shape defect" in v for v in index.violations()),
            index.violations(),
        )

    def test_evidence_replaced_and_restored_is_a_supersession_not_a_shape_defect(self) -> None:
        """Which code is raised is decided over the range, not by the two ends.

        Binding fields are replaced at a middle touch and restored at the last
        one, so the two ends are identical. Deciding from the ends alone would
        name this a commit-shape defect; over the range it is a supersession,
        and the chronology it cannot prove is what refuses it.
        """

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        genuine = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        replaced = done_summary("e" * 40, assigned_base="f" * 40, attempt=9)
        for summary, message in ((genuine, "record the task as Done"), (replaced, "replace the record"), (genuine, "restore the record")):
            write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                       plan="Implement and test.", notes=self.notes_after, summary=summary, checked=True)
            state = commit_all(self.repo, f"docs(backlog): {message}")
        index = ErrataIndex(
            (
                Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),
                Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            ),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), state, index)
        # The failure carries the supersession code, so the shape record answers nothing.
        self.assertTrue(any("unanswered DONE_RECORD_SUPERSEDED" in error for error in errors), errors)
        self.assertEqual([erratum.identity for erratum in index.unused()],
                         [(TASK, state, "DONE_STATE_COMMIT_SHAPE")])

    def test_a_narrative_rewrite_inside_a_fenced_block_is_not_a_shape_defect(self) -> None:
        """Fenced text is masked for reading fields; it is still part of the record."""

        import subprocess

        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", self.candidate], check=True)
        summary = done_summary(self.candidate, assigned_base=self.checkpoint, attempt=1)
        story = summary + "\n\nSuperseded evidence:\n\n```\nCandidate commit: " + "c" * 40 + "\n```"
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=story, checked=True)
        commit_all(self.repo, "docs(backlog): record the task as Done")
        rewritten = story.replace("c" * 40, "d" * 40)
        write_task(self.repo, TASK, status="Done", modified_files=("packages/example",),
                   plan="Implement and test.", summary=rewritten, checked=True)
        self._refuses_narrative_rewrite(commit_all(self.repo, "docs(backlog): rewrite the fenced story"))

    def _refuses_narrative_rewrite(self, state: str) -> None:
        index = ErrataIndex(
            (
                Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),
                Erratum(TASK, state, "DONE_STATE_COMMIT_SHAPE", NO_DETAIL, RATIONALE),
            ),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), state, index)
        self.assertTrue(any("unanswered DONE_STATE_COMMIT_SHAPE" in e for e in errors), errors)
        self.assertTrue(
            any("rewrote the summary narrative" in v for v in index.violations()),
            index.violations(),
        )

    def test_with_a_record_the_later_checks_still_report(self) -> None:
        index = ErrataIndex(
            (Erratum(TASK, self.checkpoint, "CHECKPOINT_ATTEMPT_UNDERCOUNT", NO_DETAIL, RATIONALE),),
            self.repo,
        )
        errors = validate_done_history(self.repo, self._ledger(), self.checkpoint, index)
        self.assertFalse(any("candidate replay failed" in e for e in errors), errors)
        self.assertTrue(any("directly on candidate" in e for e in errors), errors)
        self.assertTrue(
            any("unanswered DONE_STATE_COMMIT_SHAPE for BGOW-001.01 at " in e for e in errors),
            errors,
        )
        self.assertTrue(any("not integrated in HEAD" in e for e in errors), errors)
        self.assertEqual(index.unused(), ())
        self.assertEqual(index.violations(), ())


if __name__ == "__main__":
    unittest.main()
