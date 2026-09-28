#!/usr/bin/env python3
"""Regressions for the shared SYNTHETIC_FULL_V1 control-execution kit.

Every test here names one property the kit is supposed to hold and breaks
exactly that property, because a kit whose failure paths are never taken is
indistinguishable from one that has none.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path, PurePosixPath

# This kit lives inside a root the generator walks exhaustively, so a
# stray __pycache__ directory here is reported as generated-output drift.
# Setting this before the imports below keeps a direct `python3 -m unittest`
# run from writing one for the modules it pulls in. Run the module itself
# with `python3 -B` so its own bytecode is not cached either.
sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))

import full_control_execution as kit  # noqa: E402

REPO = kit.repository_root()
sys.path.insert(0, str(REPO / "scripts" / "contracts"))

from control_selftest import build_definition_self_test_sources  # noqa: E402

RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
CANDIDATE = "b" * 64
EXECUTOR_MANIFEST = "c" * 64
PRODUCER_MANIFEST = "d" * 64
CONTEXT = kit.ExecutionContext(
    run_id=RUN_ID,
    candidate_build_sha256=CANDIDATE,
    executor_manifest_sha256=EXECUTOR_MANIFEST,
    producer_manifest_sha256=PRODUCER_MANIFEST,
)
#: BGOW-001.127 owns the most IMPLEMENT rows of any task (AC8), so its Done
#: carrier is the one that holds the maximum thirty records.
MAXIMUM_OWNER = "BGOW-001.127"


def _capture(root: Path, sources: dict[str, bytes]) -> dict[str, str]:
    """Write one producing task's captured slot bytes under a capture root."""
    paths: dict[str, str] = {}
    for slot, raw in sources.items():
        relative = f"slots/{slot.lower()}.jcs.json"
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        paths[slot] = relative
    return paths


def _shadow_repository(root: Path, replacements: dict[str, bytes]) -> Path:
    """A view of the repository in which only ``replacements`` differ.

    Every other entry is a symlink to the real tree, so the kit's default
    file-reading path runs unchanged against it without the live tree ever
    being written.
    """
    for entry in REPO.iterdir():
        (root / entry.name).symlink_to(entry)
    for relative, raw in replacements.items():
        shadow, real = root, REPO
        parts = PurePosixPath(relative).parts
        for part in parts[:-1]:
            shadow, real = shadow / part, real / part
            if shadow.is_symlink():
                shadow.unlink()
                shadow.mkdir()
                for entry in real.iterdir():
                    (shadow / entry.name).symlink_to(entry)
        target = shadow / parts[-1]
        target.unlink()
        target.write_bytes(raw)
    return root


SUMMARY_BEGIN = "<!-- SECTION:FINAL_SUMMARY:BEGIN -->"
SUMMARY_END = "<!-- SECTION:FINAL_SUMMARY:END -->"


def _task(status: str, summary: str, task_id: str, comments: str = "") -> str:
    """One Backlog task file, as the ledger writes it, carrying ``summary``.

    ``task_id`` is required: a carrier is always one named task, and every
    record it carries has to be that task's own.
    """
    return (
        f"---\nid: {task_id}\ntitle: Carrier\nstatus: {status}\n"
        "labels:\n  - implementation\n---\n\n"
        "## Description\n\n<!-- SECTION:DESCRIPTION:BEGIN -->\nx\n"
        "<!-- SECTION:DESCRIPTION:END -->\n\n"
        f"## Final Summary\n\n{SUMMARY_BEGIN}\n"
        f"Deferred human-demo ACs: #5\n\n{summary}\n{SUMMARY_END}\n\n"
        f"## Comments\n\n{comments}\n"
    )


def _refenced(record: str, fence: str, gap: str) -> str:
    """``record`` opened and closed by another, self-consistent fence."""
    lines = record.split("\n")
    return "\n".join([f"{fence}{gap}{kit.HANDOFF_FENCE}", *lines[1:-1], fence])


def _contract(record: dict, contract_id: str) -> dict:
    (row,) = [row for row in record["contracts"] if row["contract_id"] == contract_id]
    return row


def _substitute(target: str, donor: str, *members: str):
    """A record mutation giving ``target`` the ``donor`` contract's members."""

    def mutate(record: dict) -> None:
        other = _contract(record, donor)
        _contract(record, target).update({member: other[member] for member in members})

    return mutate


def _evidence_update(target: str, **changes):
    """A record mutation changing ``target``'s portable test evidence."""

    def mutate(record: dict) -> None:
        _contract(record, target)["portable_test_evidence"].update(changes)

    return mutate


class FullControlExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.plan = kit.FrozenFullControlPlan(REPO)
        cls.readiness = kit.FullReadinessRecord(REPO, cls.plan)
        cls.implement_ids = sorted(
            control_id
            for control_id, row in cls.plan.rows.items()
            if row["disposition"] == "IMPLEMENT"
        )
        cls.control_id = cls.implement_ids[0]
        cls.row = cls.plan.row(cls.control_id)
        cls.spec = cls.row["executable_oracle"]["predicate_spec"]
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="bgow-full-control-execution-"
        )
        cls.capture_root = Path(cls._temporary.name)
        cls.sources = build_definition_self_test_sources(cls.spec, satisfied=True)
        cls.slot_paths = _capture(cls.capture_root, cls.sources)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _execute(self, **overrides):
        arguments = {
            "repo": REPO,
            "control_id": self.control_id,
            "run_id": RUN_ID,
            "candidate_build_sha256": CANDIDATE,
            "executor_manifest_sha256": EXECUTOR_MANIFEST,
            "producer_manifest_sha256": PRODUCER_MANIFEST,
            "capture_root": self.capture_root,
            "slot_paths": dict(self.slot_paths),
            "plan": self.plan,
            "readiness": self.readiness,
        }
        arguments.update(overrides)
        return kit.execute_control(**arguments)

    def _resolve(self, record: str, context=CONTEXT):
        return kit.resolve_handoff(
            record, plan=self.plan, readiness=self.readiness, context=context
        )

    def _carrier(self, task_text: str, use: str):
        return kit.resolve_task_carrier(
            task_text, use=use, plan=self.plan, readiness=self.readiness, context=CONTEXT
        )

    def _preserved(self, staged: str, done: str):
        return kit.verify_staged_carrier_preserved(
            staged, done, plan=self.plan, readiness=self.readiness, context=CONTEXT
        )

    def _assert_refused(self, pattern: str, call, *args) -> None:
        with self.subTest(pattern=pattern), self.assertRaisesRegex(
            kit.FullControlExecutionError, pattern
        ):
            call(*args)

    def _assert_readdressed_result_refused(self, mutate, pattern: str) -> None:
        """Mutate one valid result, re-address it under its own new digest.

        ``render_handoff`` recomputes the record digest from the mutated bytes,
        so the digest check passes and the refusal, if any, comes from the
        typed validation. The unmutated control resolves first.
        """
        result = self._execute()
        self.assertEqual(result, self._resolve(kit.render_handoff(result)))
        altered = deepcopy(result)
        mutate(altered)
        self.assertNotEqual(result, altered)
        record = kit.render_handoff(altered)
        self.assertIn(kit.result_urn(altered), record)
        with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
            self._resolve(record)

    @staticmethod
    def _rederive_source_set(result) -> None:
        """Recompute the source-set digest a mutated source list implies."""
        result["source_set_sha256"] = kit.source_set_sha256(result["sources"])

    def _committed_readiness(self) -> dict:
        return json.loads((REPO / kit.READINESS_PATH).read_bytes())

    def _readdressed_admission(self, contract_id: str, changes: dict):
        """Re-write one contract's admission rows; re-address the record to it.

        Returns the replacement report and a record mutation recomputing every
        digest the record holds over that report and those rows.
        """
        path = self._committed_readiness()["contract_admission_evidence_uri"]
        path = path.removeprefix("repo:")
        report = json.loads((REPO / path).read_bytes())
        rows = {
            member: _contract({"contracts": report[member]}, contract_id)
            for member in ("results", "vectors")
        }
        for row in rows.values():
            row.update(changes)
        raw_report = kit._jcs(report)

        def readdress(record: dict) -> None:
            record["contract_admission_evidence_sha256"] = kit._sha256(raw_report)
            for row in record["contracts"]:
                row["portable_test_evidence"]["admission_report_sha256"] = kit._sha256(
                    raw_report
                )
            _evidence_update(
                contract_id,
                admission_result_row_sha256=kit._sha256(kit._jcs(rows["results"])),
                admission_vector_sha256=kit._sha256(kit._jcs(rows["vectors"])),
            )(record)

        return {path: raw_report}, readdress

    def _assert_readiness_refused(self, mutate, pattern: str, evidence=None) -> None:
        """Refuse a re-digested readiness record through BOTH input paths.

        The mutated record is re-serialised as exact JCS, so it has a new,
        self-consistent readiness digest. It is offered once through the raw
        parameter and once as the file the default path reads, and through
        that path execution is attempted too: neither may produce a PASS.
        ``evidence`` replaces evidence files in both views, for a record that
        was re-addressed together with the evidence it names.
        """
        evidence = dict(evidence or {})
        record = self._committed_readiness()
        mutate(record)
        raw = kit._jcs(record)
        self.assertNotEqual((REPO / kit.READINESS_PATH).read_bytes(), raw)
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            raw_repo, file_repo = Path(name) / "raw", Path(name) / "file"
            raw_repo.mkdir()
            file_repo.mkdir()
            raw_repo = _shadow_repository(raw_repo, evidence) if evidence else REPO
            with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
                kit.FullReadinessRecord(raw_repo, self.plan, raw=raw)
            shadow = _shadow_repository(file_repo, {**evidence, kit.READINESS_PATH: raw})
            with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
                kit.FullReadinessRecord(shadow, self.plan)
            with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
                self._execute(repo=shadow, plan=None, readiness=None)

    # ---- positive -----------------------------------------------------

    def test_execution_emits_one_result_with_all_eleven_bindings(self) -> None:
        result = self._execute()
        self.assertEqual(
            sorted(result["bindings"]), sorted(kit.EXECUTION_BINDINGS)
        )
        self.assertEqual(11, len(kit.EXECUTION_BINDINGS))
        self.assertEqual("PASS", result["derived_outcome"])
        self.assertEqual(kit.FULL_PROFILE_ID, result["profile_id"])
        self.assertEqual(kit.FULL_OVERLAY, result["execution_overlay"])
        self.assertEqual(self.plan.plan_sha256, result["bindings"]["CONTROL_PLAN_SHA256"])
        self.assertEqual(CANDIDATE, result["bindings"]["CANDIDATE_BUILD_SHA256"])
        self.assertTrue(result["result_uri"].endswith(CANDIDATE))

    def test_result_bytes_are_exact_single_line_jcs(self) -> None:
        raw = kit.result_bytes(self._execute())
        self.assertNotIn(b"\n", raw)
        self.assertEqual(raw, kit._jcs(json.loads(raw.decode("utf-8"))))

    def test_canonical_mutation_is_exercised_and_can_fail(self) -> None:
        result = self._execute()
        self.assertEqual(
            "FAIL", result["canonical_mutation"]["observed_outcome_without_mutation"]
        )
        self.assertEqual(
            self.spec["mutation"]["patch_sha256"],
            result["canonical_mutation"]["patch_sha256"],
        )

    def test_every_declared_slot_is_captured_and_digested(self) -> None:
        result = self._execute()
        declared = sorted(row["slot"] for row in self.spec["required_sources"])
        self.assertEqual(declared, sorted(row["slot"] for row in result["sources"]))
        for row in result["sources"]:
            self.assertEqual(
                kit._sha256(self.sources[row["slot"]]), row["sha256"]
            )

    # ---- handoff carrier ----------------------------------------------

    def test_handoff_round_trips_through_digest_verified_resolution(self) -> None:
        result = self._execute()
        record = kit.render_handoff(result)
        resolved = self._resolve(record)
        self.assertEqual(result, resolved)
        self.assertIn(kit.result_urn(result), record)

    def test_one_task_carrying_the_maximum_thirty_records_round_trips(self) -> None:
        # The carrier of ONE task: every record is one of MAXIMUM_OWNER's own
        # controls, and the count is the literal acceptance maximum rather
        # than the kit's limit read back.
        owned = sorted(
            control_id
            for control_id, row in self.plan.rows.items()
            if row["owning_task"] == MAXIMUM_OWNER
            and row["disposition"] == "IMPLEMENT"
        )
        self.assertEqual(30, len(owned))
        results = []
        for control_id in owned:
            spec = self.plan.row(control_id)["executable_oracle"]["predicate_spec"]
            with tempfile.TemporaryDirectory(
                prefix="bgow-full-control-30-"
            ) as name:
                root = Path(name)
                sources = build_definition_self_test_sources(spec, satisfied=True)
                results.append(
                    self._execute(
                        control_id=control_id,
                        capture_root=root,
                        slot_paths=_capture(root, sources),
                    )
                )
        block = kit.render_handoff_block(results)
        self.assertEqual(30, block.count(f"```{kit.HANDOFF_FENCE}\n"))
        resolved = kit.resolve_handoff_block(
            block, plan=self.plan, readiness=self.readiness, context=CONTEXT
        )
        self.assertEqual(results, resolved)
        self.assertEqual(30, len(resolved))
        self.assertEqual({MAXIMUM_OWNER}, {row["owning_task"] for row in resolved})
        self.assertEqual(
            owned, sorted(row["bindings"]["CONTROL_ID"] for row in resolved)
        )
        # The same thirty records staged by MAXIMUM_OWNER's Demo Pending
        # checkpoint: engineering reads all of them, final evidence none.
        staged = _task(kit.STAGED_CARRIER_STATUS, block, MAXIMUM_OWNER)
        self.assertEqual(results, self._carrier(staged, kit.ENGINEERING_USE))
        self._assert_refused(
            "HANDOFF_STAGED_NOT_FINAL_EVIDENCE",
            self._carrier, staged, kit.FINAL_EVIDENCE_USE,
        )
        # Its Done checkpoint carries them unchanged, now as final evidence.
        done = _task(
            kit.DONE_CARRIER_STATUS, block + "\n\nDemo evidence: #5 PASS walkthrough",
            MAXIMUM_OWNER,
        )
        self.assertEqual(results, self._preserved(staged, done))
        self.assertEqual(results, self._carrier(done, kit.FINAL_EVIDENCE_USE))
        # The same thirty with two of them swapped are not the staged bytes.
        swapped = [results[1], results[0], *results[2:]]
        self._assert_refused(
            "HANDOFF_STAGED_BYTES_NOT_PRESERVED",
            self._preserved, staged,
            _task(kit.DONE_CARRIER_STATUS, kit.render_handoff_block(swapped), MAXIMUM_OWNER),
        )

    def test_a_demo_pending_carrier_is_a_staged_engineering_handoff_only(self) -> None:
        result = self._execute()
        record = kit.render_handoff(result)
        owner = result["owning_task"]
        staged = _task(kit.STAGED_CARRIER_STATUS, record, owner)
        self.assertEqual([result], self._carrier(staged, kit.ENGINEERING_USE))
        self._assert_refused(
            "HANDOFF_STAGED_NOT_FINAL_EVIDENCE",
            self._carrier, staged, kit.FINAL_EVIDENCE_USE,
        )
        done = _task(kit.DONE_CARRIER_STATUS, record, owner)
        self.assertEqual([result], self._carrier(done, kit.FINAL_EVIDENCE_USE))
        self.assertEqual([result], self._carrier(done, kit.ENGINEERING_USE))
        self._assert_refused("HANDOFF_USE_INVALID", self._carrier, done, "HUMAN_DEMO")

    def test_a_carrier_holds_only_its_own_tasks_records(self) -> None:
        # The reviewer's case: DAT-001-C01 is BGOW-001.128's control, and a
        # BGOW-001.127 task does not carry it, in either status or use.
        result = self._execute()
        self.assertEqual(("DAT-001-C01", "BGOW-001.128"), (self.control_id, result["owning_task"]))
        record = kit.render_handoff(result)
        for status in (kit.STAGED_CARRIER_STATUS, kit.DONE_CARRIER_STATUS):
            carrier = _task(status, record, "BGOW-001.127")
            self._assert_refused(
                "HANDOFF_CARRIER_OWNER_MISMATCH:BGOW-001.128",
                self._carrier, carrier, kit.ENGINEERING_USE,
            )
        self._assert_refused(
            "HANDOFF_CARRIER_OWNER_MISMATCH:BGOW-001.128",
            self._carrier,
            _task(kit.DONE_CARRIER_STATUS, record, "BGOW-001.127"),
            kit.FINAL_EVIDENCE_USE,
        )
        self.assertEqual(
            [result],
            self._carrier(_task(kit.DONE_CARRIER_STATUS, record, "BGOW-001.128"),
                          kit.FINAL_EVIDENCE_USE),
        )

    def test_the_done_checkpoint_must_be_the_same_task_carrying_the_staged_bytes(
        self,
    ) -> None:
        result = self._execute()
        record = kit.render_handoff(result)
        staged = _task(kit.STAGED_CARRIER_STATUS, record, "BGOW-001.128")
        done = _task(
            kit.DONE_CARRIER_STATUS, record + "\n\nDemo evidence: #5 PASS x", "BGOW-001.128"
        )
        self.assertEqual([result], self._preserved(staged, done))
        # The reviewer's case: .128 staged it, a .127 Done checkpoint did not.
        self._assert_refused(
            "HANDOFF_CARRIER_TASK_CHANGED",
            self._preserved, staged, done.replace("id: BGOW-001.128", "id: BGOW-001.127"),
        )
        # Nor may both ends be relabelled to a task that does not own it.
        self._assert_refused(
            "HANDOFF_CARRIER_OWNER_MISMATCH",
            self._preserved,
            *(text.replace("id: BGOW-001.128", "id: BGOW-001.127") for text in (staged, done)),
        )
        # Another valid, correctly addressed record is still not the staged one.
        rerun = deepcopy(result)
        rerun["bindings"]["RUN_ID"] = "BBBBBBBBBBBBBBBBBBBBBB"
        other = kit.render_handoff(rerun)
        for summary in (other, "", record + "\n" + other, other + "\n" + record):
            self._assert_refused(
                "HANDOFF_STAGED_BYTES_NOT_PRESERVED",
                self._preserved, staged, _task(kit.DONE_CARRIER_STATUS, summary, "BGOW-001.128"),
            )
        # Two staged records reordered at Done.
        self._assert_refused(
            "HANDOFF_STAGED_BYTES_NOT_PRESERVED",
            self._preserved,
            _task(kit.STAGED_CARRIER_STATUS, record + "\n" + other, "BGOW-001.128"),
            _task(kit.DONE_CARRIER_STATUS, other + "\n" + record, "BGOW-001.128"),
        )
        # The Done record moved out of the Final Summary into Comments.
        self._assert_refused(
            "HANDOFF_STAGED_BYTES_NOT_PRESERVED",
            self._preserved, staged,
            _task(kit.DONE_CARRIER_STATUS, "", "BGOW-001.128", comments=record),
        )
        # Both moved there: nothing was staged, so nothing is preserved.
        self._assert_refused(
            "HANDOFF_NO_RECORDS",
            self._preserved,
            _task(kit.STAGED_CARRIER_STATUS, "", "BGOW-001.128", comments=record),
            _task(kit.DONE_CARRIER_STATUS, "", "BGOW-001.128", comments=record),
        )
        for before, after in (
            (kit.DONE_CARRIER_STATUS, kit.DONE_CARRIER_STATUS),
            (kit.STAGED_CARRIER_STATUS, kit.STAGED_CARRIER_STATUS),
            (kit.DONE_CARRIER_STATUS, kit.STAGED_CARRIER_STATUS),
        ):
            self._assert_refused(
                "HANDOFF_CARRIER_TRANSITION_INVALID",
                self._preserved,
                _task(before, record, "BGOW-001.128"),
                _task(after, record, "BGOW-001.128"),
            )

    def test_a_carrier_is_only_the_ledgers_final_summary_section(self) -> None:
        result = self._execute()
        record = kit.render_handoff(result)
        owner = result["owning_task"]
        done = _task(kit.DONE_CARRIER_STATUS, record, owner)
        begin_line = SUMMARY_BEGIN + "\n"
        # The reviewer's case: the record relocated from the Final Summary to
        # Comments is not carried, whatever a scan of the whole file finds.
        moved = _task(kit.DONE_CARRIER_STATUS, "", owner, comments=record)
        self.assertIn(record, moved)
        self._assert_refused("HANDOFF_NO_RECORDS", self._carrier, moved, kit.FINAL_EVIDENCE_USE)
        # A heading inside a code block is not a section, as the ledger reads it.
        fenced = done.replace(
            "\nx\n", "\n```text\n## Final Summary\n## Comments\n```\n", 1
        )
        self.assertEqual([result], self._carrier(fenced, kit.FINAL_EVIDENCE_USE))
        # An older task's Final Summary has no Backlog.md boundaries at all;
        # the ledger still reads it, and so does the carrier.
        unmarked = done.replace(begin_line, "", 1).replace(SUMMARY_END + "\n", "", 1)
        self.assertNotIn("SECTION:FINAL_SUMMARY", unmarked)
        self.assertEqual([result], self._carrier(unmarked, kit.FINAL_EVIDENCE_USE))
        # Older Backlog.md versions named the same pair SUMMARY.
        legacy = done.replace("SECTION:FINAL_SUMMARY:", "SECTION:SUMMARY:")
        self.assertEqual([result], self._carrier(legacy, kit.FINAL_EVIDENCE_USE))
        # Naming the record fence in prose opens nothing.
        prose = _task(kit.DONE_CARRIER_STATUS, f"One `{kit.HANDOFF_FENCE}` record:\n{record}", owner)
        self.assertEqual([result], self._carrier(prose, kit.FINAL_EVIDENCE_USE))
        cases = {
            "HANDOFF_FINAL_SUMMARY_INVALID": (
                done.replace(begin_line, begin_line * 2, 1),
                done.replace(SUMMARY_END, SUMMARY_END + "\n" + SUMMARY_END, 1),
                done.replace(SUMMARY_END + "\n", "", 1),
                done.replace(begin_line, "", 1),
                _task(kit.DONE_CARRIER_STATUS, record, owner, comments=f"{SUMMARY_BEGIN}\n{SUMMARY_END}"),
                done.replace("## Final Summary", "## Summary", 1),
                # A pair that does not enclose the section it sits in.
                done.replace("## Final Summary\n\n", "## Final Summary\n\nstray\n", 1),
                # A mismatched pair, and both pairs nested in one section.
                done.replace(SUMMARY_END, "<!-- SECTION:SUMMARY:END -->", 1),
                done.replace(begin_line, begin_line + "<!-- SECTION:SUMMARY:BEGIN -->\n", 1)
                .replace(SUMMARY_END, "<!-- SECTION:SUMMARY:END -->\n" + SUMMARY_END, 1),
            ),
            "HANDOFF_CARRIER_SECTIONS_INVALID": (
                done.replace("## Comments", "## Final Summary", 1),
                done.replace("---\n\n## Description", "---\nstray\n## Description", 1),
            ),
            # Well-formed Markdown whose record boundary is not the exact one:
            # inside another code block, indented, or opened by another fence.
            "HANDOFF_FENCE_AMBIGUOUS": tuple(
                _task(kit.DONE_CARRIER_STATUS, summary, owner)
                for summary in (
                    f"~~~text\n{record}\n~~~",
                    "\n".join("    " + line for line in record.split("\n")),
                    " " + record,
                    _refenced(record, "````", " "),
                    _refenced(record, "~~~", ""),
                )
            ),
            "HANDOFF_NESTED_FENCE": (
                _task(kit.DONE_CARRIER_STATUS, record.removesuffix("```") + record, owner),
            ),
        }
        # An unterminated record swallows the rest of the file, END included,
        # exactly as the ledger reads it.
        cases["HANDOFF_FINAL_SUMMARY_INVALID"] += (
            _task(kit.DONE_CARRIER_STATUS, record.removesuffix("```"), owner),
        )
        self._assert_refused(
            "HANDOFF_UNTERMINATED_FENCE",
            lambda: kit.resolve_handoff_block(
                record.removesuffix("```"),
                plan=self.plan, readiness=self.readiness, context=CONTEXT,
            ),
        )
        for pattern, texts in cases.items():
            for text in texts:
                self.assertNotEqual(done, text)
                self._assert_refused(pattern, self._carrier, text, kit.ENGINEERING_USE)

    def test_a_carriers_front_matter_is_read_with_the_ledgers_semantics(self) -> None:
        result = self._execute()
        record = kit.render_handoff(result)
        owner = result["owning_task"]
        done = _task(kit.DONE_CARRIER_STATUS, record, owner)
        # A quoted value is the same status to a YAML reader.
        quoted = done.replace("status: Done\n", "status: 'Done'\n", 1)
        self.assertEqual([result], self._carrier(quoted, kit.FINAL_EVIDENCE_USE))
        staged = _task(kit.STAGED_CARRIER_STATUS, record, owner)
        cases = {
            "HANDOFF_CARRIER_FRONTMATTER_INVALID": (
                # The reviewer's case: a quoted duplicate key, which the ledger's
                # strict loader rejects rather than letting the last one win.
                staged.replace("status: Demo Pending\n", "status: Demo Pending\n'status': Done\n", 1),
                done.replace("status: Done\n", "status: Done\nstatus: Done\n", 1),
                done.replace(f"id: {owner}\n", f"id: {owner}\n\"id\": {owner}\n", 1),
                done.removeprefix("---\n"),
                "\n" + done,
                done.replace("\n---\n", "\n--\n", 1),
                done.replace("status: Done\n", "status: [Done\n", 1),
                "---\n- Done\n---\n" + done.split("\n---\n", 1)[1],
            ),
            "HANDOFF_CARRIER_STATUS_INVALID": (
                _task("In Progress", record, owner),
                _task("done", record, owner),
                done.replace("status: Done\n", "", 1),
            ),
            "HANDOFF_CARRIER_ID_INVALID": (
                done.replace(f"id: {owner}\n", "", 1),
                done.replace(f"id: {owner}\n", "id: 128\n", 1),
            ),
        }
        for pattern, texts in cases.items():
            for text in texts:
                self.assertNotEqual(done, text)
                self._assert_refused(pattern, self._carrier, text, kit.ENGINEERING_USE)

    def test_thirty_one_records_are_refused(self) -> None:
        result = self._execute()
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "HANDOFF_RECORD_LIMIT"
        ):
            kit.render_handoff_block([result] * (kit.HANDOFF_MAXIMUM_RECORDS + 1))

    def test_altered_result_bytes_are_refused_before_parsing(self) -> None:
        record = kit.render_handoff(self._execute())
        altered = record.replace(f'"RUN_ID":"{RUN_ID}"', '"RUN_ID":"BBBBBBBBBBBBBBBBBBBBBB"')
        self.assertNotEqual(record, altered)
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "HANDOFF_DIGEST_MISMATCH"
        ):
            self._resolve(altered)

    def test_handoff_candidate_field_must_match_the_bound_candidate(self) -> None:
        record = kit.render_handoff(self._execute())
        swapped = record.replace(f"candidate={CANDIDATE}", "candidate=" + "e" * 64, 1)
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "HANDOFF_CANDIDATE_MISMATCH"
        ):
            self._resolve(swapped)

    # ---- re-addressed malformed results (digest recomputed) ------------

    def test_a_readdressed_result_missing_a_declared_source_is_refused(self) -> None:
        def mutate(result) -> None:
            result["sources"].pop()
            self._rederive_source_set(result)

        self._assert_readdressed_result_refused(mutate, "RESULT_SOURCE_SLOT_MISSING")

    def test_a_readdressed_result_without_any_sources_is_refused(self) -> None:
        self._assert_readdressed_result_refused(
            lambda result: result.pop("sources"),
            "RESULT_MEMBER_SET_INVALID:missing=sources;",
        )

    def test_a_readdressed_result_with_an_invented_source_is_refused(self) -> None:
        def mutate(result) -> None:
            result["sources"].append(
                {**result["sources"][0], "slot": "INVENTED_SOURCE", "sha256": "f" * 64}
            )
            self._rederive_source_set(result)

        self._assert_readdressed_result_refused(
            mutate, "RESULT_SOURCE_SLOT_INVENTED:INVENTED_SOURCE"
        )

    def test_a_readdressed_result_with_a_misdeclared_source_is_refused(self) -> None:
        def mutate(result) -> None:
            result["sources"][0]["artifact_type"] = "SUBSTITUTED_ARTIFACT"

        self._assert_readdressed_result_refused(
            mutate, "RESULT_SOURCE_DECLARATION_MISMATCH"
        )

    def test_a_readdressed_source_digest_must_agree_with_the_source_set(self) -> None:
        def mutate(result) -> None:
            result["sources"][0]["sha256"] = "f" * 64

        self._assert_readdressed_result_refused(
            mutate, "RESULT_SOURCE_SET_DIGEST_INVALID"
        )

    def test_a_readdressed_capture_path_outside_the_capture_is_refused(self) -> None:
        def mutate(result) -> None:
            result["sources"][0]["capture_path"] = "../outside.jcs.json"

        self._assert_readdressed_result_refused(mutate, "RESULT_SOURCE_PATH_INVALID")

    def test_a_readdressed_result_whose_mutation_changed_nothing_is_refused(self) -> None:
        _mutation, target, base = kit._mutation_slots(self.spec)

        def mutate(result) -> None:
            digests = {row["slot"]: row["sha256"] for row in result["sources"]}
            for row in result["sources"]:
                if row["slot"] == target:
                    row["sha256"] = digests[base]
            self._rederive_source_set(result)

        self._assert_readdressed_result_refused(
            mutate, f"RESULT_MUTATION_NOT_EXERCISED:{target}"
        )

    def test_a_readdressed_result_with_an_unknown_member_is_refused(self) -> None:
        self._assert_readdressed_result_refused(
            lambda result: result.update({"unexpected": "untyped"}),
            "RESULT_MEMBER_SET_INVALID:missing=;unknown=unexpected",
        )

    def test_a_readdressed_result_with_a_wrong_schema_version_is_refused(self) -> None:
        self._assert_readdressed_result_refused(
            lambda result: result.update({"schema_version": "2.0.0"}),
            "RESULT_SCHEMA_VERSION_INVALID",
        )

    def test_a_readdressed_result_with_a_changed_decision_is_refused(self) -> None:
        self._assert_readdressed_result_refused(
            lambda result: result.update(
                {"derived_candidate_decision": "ACCEPTED_PRODUCTION"}
            ),
            "RESULT_DECISION_INVALID",
        )

    def test_a_readdressed_result_with_another_owner_or_disposition_is_refused(
        self,
    ) -> None:
        self._assert_readdressed_result_refused(
            lambda result: result.update({"owning_task": "BGOW-001.45"}),
            "RESULT_OWNER_INVALID",
        )
        self._assert_readdressed_result_refused(
            lambda result: result.update({"disposition": "PROMOTION_BLOCKED"}),
            "RESULT_DISPOSITION_INVALID",
        )

    def test_a_readdressed_result_naming_another_run_context_is_refused(self) -> None:
        for binding, value in (
            ("PRODUCER_MANIFEST_SHA256", "e" * 64),
            ("EXECUTOR_MANIFEST_SHA256", "e" * 64),
            ("RUN_ID", "B" * 22),
        ):
            with self.subTest(binding=binding):
                self._assert_readdressed_result_refused(
                    lambda result: result["bindings"].update({binding: value}),
                    f"RESULT_RUN_CONTEXT_MISMATCH:{binding}",
                )
        # The candidate is also carried on the record's own candidate line;
        # re-rendering keeps that line consistent, so only the run context
        # can refuse it.
        self._assert_readdressed_result_refused(
            lambda result: result["bindings"].update(
                {"CANDIDATE_BUILD_SHA256": "e" * 64}
            ),
            "RESULT_RUN_CONTEXT_MISMATCH:CANDIDATE_BUILD_SHA256",
        )

    def test_a_readdressed_result_with_a_changed_mutation_proof_is_refused(self) -> None:
        for member, value, pattern in (
            ("unexpected", "untyped", "RESULT_MUTATION_MEMBER_SET_INVALID"),
            ("mutation_id", "substituted-mutation", "RESULT_MUTATION_BINDING_INVALID"),
            ("stable_error_code", "NONE", "RESULT_MUTATION_OUTCOME_INVALID"),
        ):
            with self.subTest(member=member):
                self._assert_readdressed_result_refused(
                    lambda result: result["canonical_mutation"].update({member: value}),
                    pattern,
                )

    # ---- fail-closed negatives ----------------------------------------

    def test_missing_declared_slot_fails_closed(self) -> None:
        reduced = dict(self.slot_paths)
        reduced.pop(sorted(reduced)[0])
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "SOURCE_SLOT_MISSING"
        ):
            self._execute(slot_paths=reduced)

    def test_invented_slot_fails_closed(self) -> None:
        extended = dict(self.slot_paths)
        extended["INVENTED_SOURCE"] = sorted(self.slot_paths.values())[0]
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "SOURCE_SLOT_INVENTED"
        ):
            self._execute(slot_paths=extended)

    def test_uncaptured_slot_file_fails_closed(self) -> None:
        broken = dict(self.slot_paths)
        broken[sorted(broken)[0]] = "slots/never-produced.jcs.json"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "SOURCE_SLOT_NOT_CAPTURED"
        ):
            self._execute(slot_paths=broken)

    def test_slot_path_escaping_the_capture_root_fails_closed(self) -> None:
        broken = dict(self.slot_paths)
        broken[sorted(broken)[0]] = "../outside.jcs.json"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "ESCAPES_CAPTURE"
        ):
            self._execute(slot_paths=broken)

    def test_a_capture_that_never_exercised_the_mutation_fails_closed(self) -> None:
        _mutation, target, base = kit._mutation_slots(self.spec)
        with tempfile.TemporaryDirectory(prefix="bgow-full-control-nomut-") as name:
            root = Path(name)
            sources = dict(self.sources)
            sources[target] = sources[base]
            with self.assertRaisesRegex(
                kit.FullControlExecutionError, "MUTATION_NOT_EXERCISED"
            ):
                self._execute(
                    capture_root=root, slot_paths=_capture(root, sources)
                )

    def test_a_predicate_that_does_not_pass_is_not_reported_as_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bgow-full-control-neg-") as name:
            root = Path(name)
            sources = build_definition_self_test_sources(self.spec, satisfied=False)
            with self.assertRaises(kit.FullControlExecutionError):
                self._execute(
                    capture_root=root, slot_paths=_capture(root, sources)
                )

    def test_control_outside_the_frozen_plan_fails_closed(self) -> None:
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "NOT_IN_FROZEN_PLAN"
        ):
            self._execute(control_id="WAL-999-C99")

    def test_malformed_run_and_candidate_bindings_fail_closed(self) -> None:
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "BINDING_MALFORMED:RUN_ID"
        ):
            self._execute(run_id="too-short")
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "BINDING_MALFORMED:CANDIDATE_BUILD_SHA256"
        ):
            self._execute(candidate_build_sha256="not-a-digest")

    def test_wrong_plan_evaluator_and_manifest_bindings_are_refused(self) -> None:
        result = self._execute()
        for binding, value, expected in (
            ("CONTROL_PLAN_SHA256", "0" * 64, "PLAN_BINDING_INVALID"),
            ("EVALUATOR_ANCHOR_SHA256", "0" * 64, "EVALUATOR_BINDING_INVALID"),
            ("EXECUTION_ANCHOR_SHA256", "0" * 64, "EXECUTION_BINDING_INVALID"),
            ("PREDICATE_SPEC_SHA256", "0" * 64, "PREDICATE_BINDING_INVALID"),
            ("PROFILE_SHA256", "0" * 64, "PROFILE_BINDING_INVALID"),
            ("CANONICAL_INPUT_SET_DIGEST", "0" * 64, "CANONICAL_BINDING_INVALID"),
            ("EXECUTOR_MANIFEST_SHA256", "nope", "BINDING_MALFORMED"),
            ("PRODUCER_MANIFEST_SHA256", "nope", "BINDING_MALFORMED"),
            ("RUN_ID", "short", "RUN_BINDING_INVALID"),
            ("PRODUCER_MANIFEST_SHA256", "e" * 64, "RUN_CONTEXT_MISMATCH:PRODUCER"),
            ("EXECUTOR_MANIFEST_SHA256", "e" * 64, "RUN_CONTEXT_MISMATCH:EXECUTOR"),
            ("CANDIDATE_BUILD_SHA256", "e" * 64, "RUN_CONTEXT_MISMATCH:CANDIDATE"),
            ("RUN_ID", "B" * 22, "RUN_CONTEXT_MISMATCH:RUN_ID"),
        ):
            altered = deepcopy(result)
            altered["bindings"][binding] = value
            with self.assertRaisesRegex(kit.FullControlExecutionError, expected):
                kit.validate_result(
                    altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
                )

    def test_a_dropped_binding_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["bindings"].pop("RUN_ID")
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "BINDING_SET_INVALID"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )

    def test_a_parent_overlay_result_cannot_be_substituted(self) -> None:
        altered = deepcopy(self._execute())
        altered["execution_overlay"] = kit.PARENT_OVERLAY
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "OVERLAY_MISMATCH"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )
        altered = deepcopy(self._execute())
        altered["profile_id"] = kit.PARENT_PROFILE_ID
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "PROFILE_MISMATCH"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )

    def test_a_stale_readiness_binding_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["readiness_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "READINESS_BINDING_INVALID"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )

    def test_a_result_without_its_mutation_proof_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["canonical_mutation"]["observed_outcome_without_mutation"] = "PASS"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "MUTATION_PROOF_MISSING"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )

    def test_a_substituted_selector_or_uri_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["selector"] = "task/BGOW-001.99/control/wal-001-c01/oracle-v1"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "SELECTOR_INVALID"
        ):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )
        altered = deepcopy(self._execute())
        altered["result_uri"] = "urn:bgow:evidence:synthetic_e2e_v1:x:" + CANDIDATE
        with self.assertRaisesRegex(kit.FullControlExecutionError, "URI_INVALID"):
            kit.validate_result(
                altered, plan=self.plan, readiness=self.readiness, context=CONTEXT
            )

    def test_duplicate_json_members_in_a_handoff_record_are_refused(self) -> None:
        result = self._execute()
        raw = kit.result_bytes(result).decode("utf-8")
        duplicated = raw.replace('{"', '{"schema_version":"1.0.0","', 1)
        block = "\n".join(
            [
                f"```{kit.HANDOFF_FENCE}",
                f"selector={result['selector']}",
                "digest=urn:sha256:" + kit._sha256(duplicated.encode("utf-8")),
                f"candidate={CANDIDATE}",
                "result=" + duplicated,
                "```",
            ]
        )
        with self.assertRaises(kit.FullControlExecutionError):
            self._resolve(block)

    # ---- readiness record: raw and default file-reading paths ----------

    def test_the_committed_readiness_record_is_valid_through_both_paths(self) -> None:
        committed = (REPO / kit.READINESS_PATH).read_bytes()
        record = kit.FullReadinessRecord(REPO, self.plan, raw=committed)
        self.assertEqual(kit._sha256(committed), record.readiness_sha256)
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            shadow = _shadow_repository(Path(name), {kit.READINESS_PATH: committed})
            self.assertFalse((shadow / kit.READINESS_PATH).is_symlink())
            from_file = kit.FullReadinessRecord(shadow, self.plan)
            self.assertEqual(record.readiness_sha256, from_file.readiness_sha256)
            result = self._execute(repo=shadow, plan=None, readiness=None)
        self.assertEqual("PASS", result["derived_outcome"])
        self.assertEqual(record.readiness_sha256, result["readiness_sha256"])

    def test_readiness_with_an_empty_contract_inventory_is_refused(self) -> None:
        self._assert_readiness_refused(
            lambda record: record.update({"contracts": []}),
            "READINESS_CONTRACT_INVENTORY_MISMATCH",
        )

    def test_readiness_with_a_dropped_or_reordered_contract_is_refused(self) -> None:
        def reorder(record) -> None:
            contracts = record["contracts"]
            contracts[0], contracts[1] = contracts[1], contracts[0]

        for name, mutate in (
            ("dropped", lambda record: record["contracts"].pop()),
            ("reordered", reorder),
        ):
            with self.subTest(name=name):
                self._assert_readiness_refused(
                    mutate, "READINESS_CONTRACT_INVENTORY_MISMATCH"
                )

    def test_readiness_with_a_stale_ctr038_artifact_digest_is_refused(self) -> None:
        def mutate(record) -> None:
            (row,) = [
                row for row in record["contracts"] if row["contract_id"] == "CTR-038"
            ]
            row["artifact_sha256"] = "e" * 64

        self._assert_readiness_refused(
            mutate, "READINESS_REFERENCE_DIGEST_MISMATCH:CTR-038:artifact_uri"
        )

    def test_readiness_with_a_wrong_source_base_is_refused(self) -> None:
        self._assert_readiness_refused(
            lambda record: record.update({"source_base_commit": "d" * 40}),
            "READINESS_SOURCE_BASE_DRIFT",
        )

    def test_readiness_that_is_not_the_closed_schema_type_is_refused(self) -> None:
        def claim_execution(record) -> None:
            evidence = record["contracts"][0]["portable_test_evidence"]
            evidence["implementation_state"] = "EXECUTED"

        for name, mutate in (
            ("unknown-member", lambda record: record.update({"unexpected": 1})),
            ("claimed-execution", claim_execution),
        ):
            with self.subTest(name=name):
                self._assert_readiness_refused(mutate, "READINESS_SCHEMA_INVALID")

    def test_readiness_with_a_stale_canonical_row_digest_is_refused(self) -> None:
        def mutate(record) -> None:
            record["contracts"][0]["canonical_contract_row_sha256"] = "e" * 64

        self._assert_readiness_refused(mutate, "READINESS_CANONICAL_ROW_DRIFT:CTR-001")

    def test_readiness_evidence_must_be_the_evidence_it_names(self) -> None:
        def ctr038(record):
            (row,) = [
                row for row in record["contracts"] if row["contract_id"] == "CTR-038"
            ]
            return row["portable_test_evidence"]

        for member, value, pattern in (
            ("admission_result_row_sha256", "e" * 64, "EVIDENCE_ROW_DRIFT:CTR-038:admission"),
            ("admission_vector_sha256", "e" * 64, "EVIDENCE_ROW_DRIFT:CTR-038:admission"),
            ("domain_result_row_sha256", "e" * 64, "EVIDENCE_ROW_DRIFT:CTR-038:domain"),
            (
                "admission_uri",
                "repo:packages/testkit/onboarding/reference-traces/"
                "full-contract-admission-v1.json#CTR-001",
                "EVIDENCE_SELECTOR_MISMATCH:CTR-038:admission_uri",
            ),
        ):
            with self.subTest(member=member):
                self._assert_readiness_refused(
                    lambda record: ctr038(record).update({member: value}), pattern
                )
        self._assert_readiness_refused(
            lambda record: record.update({"contract_case_evidence_sha256": "e" * 64}),
            "READINESS_REFERENCE_DIGEST_MISMATCH:contract_case_evidence_uri",
        )

    # A readiness row whose every reference resolves to bytes matching the
    # digest beside it can still name the wrong bytes. Each case below is a
    # validly re-addressed record that the digest checks alone accepted, run
    # for an inherited contract, a materialised FULL contract and CTR-020.

    def test_readiness_naming_another_contracts_artifact_is_refused(self) -> None:
        # An inherited row's admission cases bound its artefact; a materialised
        # row's bound the parent profile, so its FULL profile is joined to the
        # canonical contract it names instead.
        for target, donor, relation in (
            ("CTR-038", "CTR-036", "admission_vector"),
            ("CTR-030", "CTR-031", "canonical_contract"),
        ):
            with self.subTest(target=target):
                self._assert_readiness_refused(
                    _substitute(target, donor, "artifact_uri", "artifact_sha256"),
                    f"READINESS_ARTIFACT_BINDING_DRIFT:{target}:{relation}",
                )

    def test_readiness_naming_another_contracts_admission_schema_is_refused(
        self,
    ) -> None:
        for target, donor in (
            ("CTR-038", "CTR-036"),
            ("CTR-030", "CTR-031"),
            ("CTR-020", "CTR-038"),
        ):
            with self.subTest(target=target):
                self._assert_readiness_refused(
                    _substitute(
                        target, donor, "admission_schema_uri", "admission_schema_sha256"
                    ),
                    f"READINESS_ADMISSION_SCHEMA_BINDING_DRIFT:{target}",
                )

    def test_readiness_domain_fixture_must_be_the_executed_fixture(self) -> None:
        for target in ("CTR-038", "CTR-030", "CTR-020"):
            with self.subTest(target=target):
                self._assert_readiness_refused(
                    _evidence_update(target, domain_fixture_sha256="e" * 64),
                    f"READINESS_DOMAIN_EVIDENCE_DRIFT:{target}:declared_fixture",
                )

    def test_a_disabled_contract_cannot_be_declared_ready_or_invoked(self) -> None:
        for name, target, changes, pattern in (
            (
                "ready-and-invoked",
                "CTR-041",
                {"execution_disposition": "READY", "active_profile_invoked": True},
                "READINESS_ADMISSION_DISPOSITION_DRIFT:CTR-041",
            ),
            (
                "invoked",
                "CTR-041",
                {"active_profile_invoked": True},
                "READINESS_INVOCATION_DRIFT:CTR-041",
            ),
            (
                "parent-disposition",
                "CTR-038",
                {"parent_execution_disposition": "DISABLED_GATE"},
                "READINESS_ADMISSION_DISPOSITION_DRIFT:CTR-038",
            ),
            (
                "materialised-disabled",
                "CTR-030",
                {"execution_disposition": "DISABLED_GATE", "active_profile_invoked": False},
                "READINESS_ADMISSION_DISPOSITION_DRIFT:CTR-030",
            ),
        ):
            with self.subTest(name=name):
                self._assert_readiness_refused(
                    lambda record: _contract(record, target).update(changes),
                    pattern,
                )

    def test_admission_evidence_rewritten_with_the_record_cannot_move_a_disposition(
        self,
    ) -> None:
        # The admission report is re-written to agree with the record and
        # every digest over it recomputed; the canonical register still says
        # what each contract's dispositions are.
        for name, target, changes, pattern in (
            (
                "disabled-made-ready",
                "CTR-041",
                {"execution_disposition": "READY"},
                "READINESS_DISPOSITION_DRIFT:CTR-041",
            ),
            (
                "parent-made-disabled",
                "CTR-038",
                {"parent_execution_disposition": "DISABLED_GATE"},
                "READINESS_PARENT_DISPOSITION_DRIFT:CTR-038",
            ),
        ):
            evidence, readdress = self._readdressed_admission(target, changes)

            def mutate(record, target=target, changes=changes, readdress=readdress):
                readdress(record)
                _contract(record, target).update(changes)
                if "execution_disposition" in changes:
                    _contract(record, target)["active_profile_invoked"] = (
                        changes["execution_disposition"] == "READY"
                    )

            with self.subTest(name=name):
                self._assert_readiness_refused(mutate, pattern, evidence=evidence)

    # The same property for every other member a row declares.

    def test_readiness_row_claims_are_the_canonical_registers(self) -> None:
        for name, mutate, pattern in (
            (
                "owner",
                lambda record: _contract(record, "CTR-038").update(
                    owning_component="OPS-KEYS"
                ),
                "READINESS_OWNER_DRIFT:CTR-038",
            ),
            (
                "domain-case-source",
                _evidence_update(
                    "CTR-038", domain_case_source="MATERIALISED_FULL_CONTRACT"
                ),
                "READINESS_DOMAIN_CASE_SOURCE_DRIFT:CTR-038",
            ),
            (
                "artifact-media-type",
                _substitute("CTR-038", "CTR-030", "artifact_media_type"),
                "READINESS_CONTRACT_CLASS_DRIFT:CTR-038:artifact_media_type",
            ),
            (
                "artifact-schema",
                _substitute(
                    "CTR-038", "CTR-030", "artifact_schema_uri", "artifact_schema_sha256"
                ),
                "READINESS_CONTRACT_CLASS_DRIFT:CTR-038:artifact_schema_uri",
            ),
            (
                "domain-media-type",
                _evidence_update(
                    "CTR-038",
                    domain_media_type=(
                        "application/vnd.bg-open-wallet.full-contract-case-result.v1+jcs"
                    ),
                ),
                "READINESS_CONTRACT_CLASS_DRIFT:CTR-038:domain_media_type",
            ),
        ):
            with self.subTest(name=name):
                self._assert_readiness_refused(mutate, pattern)

    def test_readiness_compatibility_evidence_is_the_contracts_own(self) -> None:
        for target, donor in (
            ("CTR-038", "CTR-036"),
            ("CTR-030", "CTR-031"),
            ("CTR-020", "CTR-038"),
        ):
            with self.subTest(target=target):
                self._assert_readiness_refused(
                    _substitute(
                        target,
                        donor,
                        "compatibility_evidence_uri",
                        "compatibility_evidence_sha256",
                    ),
                    f"READINESS_COMPATIBILITY_BINDING_DRIFT:{target}",
                )
        # Still CTR-038's own report, re-serialised: it names the right
        # contract, but it is not the report CTR-038's profile binds.
        path = _contract(self._committed_readiness(), "CTR-038")
        path = path["compatibility_evidence_uri"].removeprefix("repo:")
        fresh = (REPO / path).read_bytes() + b"\n"
        with self.subTest(target="CTR-038", case="re-serialised"):
            self._assert_readiness_refused(
                lambda record: _contract(record, "CTR-038").update(
                    compatibility_evidence_sha256=kit._sha256(fresh)
                ),
                "READINESS_COMPATIBILITY_BINDING_DRIFT:CTR-038",
                evidence={path: fresh},
            )

    def test_readiness_domain_summary_is_the_executed_vectors(self) -> None:
        for name, target, changes, relation in (
            ("vector", "CTR-038", {"domain_vector_sha256": "e" * 64}, "vector_digest"),
            (
                "materialised-vector",
                "CTR-030",
                {"domain_vector_sha256": "e" * 64},
                "vector_digest",
            ),
            (
                "selector",
                "CTR-038",
                {"domain_selector": "contract/CTR-036/executed-domain-cases"},
                "selector",
            ),
            ("case-count", "CTR-038", {"domain_executed_case_count": 74}, "case_count"),
            ("plan-row-count", "CTR-020", {"domain_executed_case_count": 145}, "case_count"),
        ):
            with self.subTest(name=name):
                self._assert_readiness_refused(
                    _evidence_update(target, **changes),
                    f"READINESS_DOMAIN_EVIDENCE_DRIFT:{target}:{relation}",
                )

    def test_a_domain_vector_readdressed_with_the_record_is_still_refused(self) -> None:
        # The vector file is re-written and the record re-addressed to match
        # it; what the re-written vector says must still be borne out by the
        # fixture bytes it names and by the result row that executed it.
        vectors_path = kit.PARENT_CONTRACT_VECTORS_PATH
        for name, change, relation in (
            ("fixture-content", {"fixture_bundle_sha256": "e" * 64}, "fixture_content"),
            ("unexecuted-vector", {"execution_engine": "UNEXECUTED"}, "result_vector"),
        ):
            vectors = json.loads((REPO / vectors_path).read_bytes())
            vector = _contract({"contracts": vectors["vectors"]}, "CTR-038")
            vector.update(change)

            def mutate(record, vector=vector) -> None:
                _evidence_update(
                    "CTR-038",
                    domain_vector_sha256=kit._sha256(kit._jcs(vector)),
                    domain_fixture_sha256=vector["fixture_bundle_sha256"],
                )(record)

            with self.subTest(name=name):
                self._assert_readiness_refused(
                    mutate,
                    f"READINESS_DOMAIN_EVIDENCE_DRIFT:CTR-038:{relation}",
                    evidence={vectors_path: kit._jcs(vectors)},
                )

    def test_readiness_standard_dispositions_are_the_selected_profiles(self) -> None:
        def mutate(record) -> None:
            record["external_standard_dispositions"][0]["reason"] = "asserted"

        self._assert_readiness_refused(
            mutate, "READINESS_STANDARD_DISPOSITIONS_DRIFT"
        )

    def test_readiness_is_held_to_the_derived_schema_not_the_file_beside_it(
        self,
    ) -> None:
        # A permissive schema written beside a record that overclaims is not
        # a licence for the overclaim.
        schema = json.loads((REPO / kit.READINESS_SCHEMA_PATH).read_bytes())
        evidence = schema["properties"]["contracts"]["items"]["oneOf"][0]
        evidence = evidence["properties"]["portable_test_evidence"]["properties"]
        evidence["implementation_state"] = {"enum": ["NOT_EXECUTED_G1", "EXECUTED"]}
        permissive = json.dumps(schema, indent=2, sort_keys=True).encode("utf-8")

        def claim_execution(record) -> None:
            _evidence_update("CTR-038", implementation_state="EXECUTED")(record)

        self._assert_readiness_refused(
            claim_execution,
            "READINESS_SCHEMA_DRIFT",
            evidence={kit.READINESS_SCHEMA_PATH: permissive},
        )

    def test_canonical_derivations_are_read_at_the_records_source_base(self) -> None:
        # Plan and record agree with each other on another source base; the
        # canon the kit derives from is still the generator's, so the two
        # are not about the same canon.
        other = "d" * 40
        plan = json.loads((REPO / kit.CONTROL_PLAN_PATH).read_bytes())
        plan["source_base_commit"] = other
        plan = kit.FrozenFullControlPlan(REPO, raw=kit._jcs(plan))
        record = self._committed_readiness()
        record["source_base_commit"] = other
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "READINESS_CANONICAL_BASE_DRIFT"
        ):
            kit.FullReadinessRecord(REPO, plan, raw=kit._jcs(record))

    def test_canon_that_cannot_be_read_at_the_source_base_fails_closed(self) -> None:
        # Without the repository history there is no canon to derive from;
        # that is the kit's own refusal, not an unrelated process error.
        committed = (REPO / kit.READINESS_PATH).read_bytes()
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            shadow = _shadow_repository(Path(name), {})
            (shadow / ".git").unlink()
            with self.assertRaisesRegex(
                kit.FullControlExecutionError, "READINESS_CANONICAL_INPUT_INVALID"
            ):
                kit.FullReadinessRecord(shadow, self.plan, raw=committed)

    def test_the_ctr020_artifact_is_the_frozen_plan_being_executed(self) -> None:
        other_plan = (REPO / kit.CONTROL_PLAN_PATH).read_bytes() + b"\n"
        record = self._committed_readiness()
        _contract(record, "CTR-020")["artifact_sha256"] = kit._sha256(other_plan)
        raw = kit._jcs(record)
        pattern = "READINESS_ARTIFACT_BINDING_DRIFT:CTR-020:control_plan"
        with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
            kit.FullReadinessRecord(
                REPO, self.plan, raw=raw, outputs={kit.CONTROL_PLAN_PATH: other_plan}
            )
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            shadow = _shadow_repository(
                Path(name),
                {kit.CONTROL_PLAN_PATH: other_plan, kit.READINESS_PATH: raw},
            )
            with self.assertRaisesRegex(kit.FullControlExecutionError, pattern):
                kit.FullReadinessRecord(shadow, self.plan)

    def test_the_contract_inventory_comes_from_the_canonical_register(self) -> None:
        # The committed record is unchanged; the register loses its last row.
        register = (REPO / kit.INTERFACES_PATH).read_bytes().decode("utf-8")
        lines = register.split("\n")
        (last,) = [
            index
            for index, line in enumerate(lines)
            if line.startswith('| <a id="ctr-044"></a>CTR-044 |')
        ]
        del lines[last]
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            shadow = _shadow_repository(
                Path(name), {kit.INTERFACES_PATH: "\n".join(lines).encode("utf-8")}
            )
            with self.assertRaisesRegex(
                kit.FullControlExecutionError, "READINESS_CONTRACT_INVENTORY_MISMATCH"
            ):
                kit.FullReadinessRecord(shadow, self.plan)

    def test_the_readiness_profile_digest_is_that_of_the_profile_it_names(self) -> None:
        profile_path = self._committed_readiness()["profile_path"]
        altered = (REPO / profile_path).read_bytes() + b"# drift\n"
        with tempfile.TemporaryDirectory(prefix="bgow-full-readiness-") as name:
            shadow = _shadow_repository(Path(name), {profile_path: altered})
            with self.assertRaisesRegex(
                kit.FullControlExecutionError, "READINESS_PROFILE_BYTES_DRIFT"
            ):
                kit.FullReadinessRecord(shadow, self.plan)

    def test_a_fresh_output_set_is_the_authority_for_the_record_it_accompanies(
        self,
    ) -> None:
        # A generator validating the record it is producing supplies the
        # artefacts produced with it; the committed predecessor is not the
        # authority for the new record, and the new artefact is not accepted
        # for the committed record either. The fresh artefact here is the
        # shared contract-profile schema, which no evidence row pins, so the
        # record and the output set are coherent without any other output.
        record = self._committed_readiness()
        uri = _contract(record, "CTR-038")["artifact_schema_uri"]
        path = uri.removeprefix("repo:")
        fresh = (REPO / path).read_bytes() + b"\n"
        for row in record["contracts"]:
            if row["artifact_schema_uri"] == uri:
                row["artifact_schema_sha256"] = kit._sha256(fresh)
        raw = kit._jcs(record)
        accepted = kit.FullReadinessRecord(
            REPO, self.plan, raw=raw, outputs={path: fresh}
        )
        self.assertEqual(kit._sha256(raw), accepted.readiness_sha256)
        stale = "READINESS_REFERENCE_DIGEST_MISMATCH:CTR-001:artifact_schema_uri"
        with self.assertRaisesRegex(kit.FullControlExecutionError, stale):
            kit.FullReadinessRecord(REPO, self.plan, raw=raw)
        with self.assertRaisesRegex(kit.FullControlExecutionError, stale):
            kit.FullReadinessRecord(REPO, self.plan, outputs={path: fresh})

    def test_a_fresh_artifact_without_the_evidence_executed_on_it_is_refused(
        self,
    ) -> None:
        # The same contract's profile, re-serialised: it still names its
        # contract and canonical row, but no admission or domain case executed
        # against these bytes, so an output set carrying it alone is not
        # coherent.
        for target, relation in (
            ("CTR-038", "admission_vector"),
            ("CTR-030", "domain_vector"),
        ):
            path = _contract(self._committed_readiness(), target)["artifact_uri"]
            path = path.removeprefix("repo:")
            fresh = (REPO / path).read_bytes() + b"\n"
            with self.subTest(target=target):
                self._assert_readiness_refused(
                    lambda record: _contract(record, target).update(
                        artifact_sha256=kit._sha256(fresh)
                    ),
                    f"READINESS_ARTIFACT_BINDING_DRIFT:{target}:{relation}",
                    evidence={path: fresh},
                )


if __name__ == "__main__":
    unittest.main()
