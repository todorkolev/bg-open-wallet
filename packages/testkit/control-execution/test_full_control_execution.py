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
from pathlib import Path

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
        resolved = kit.resolve_handoff(
            record, plan=self.plan, readiness=self.readiness
        )
        self.assertEqual(result, resolved)
        self.assertIn(kit.result_urn(result), record)

    def test_one_task_carrying_the_maximum_thirty_records_round_trips(self) -> None:
        results = []
        for control_id in self.implement_ids[: kit.HANDOFF_MAXIMUM_RECORDS]:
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
        self.assertEqual(kit.HANDOFF_MAXIMUM_RECORDS, len(results))
        block = kit.render_handoff_block(results)
        resolved = kit.resolve_handoff_block(
            block, plan=self.plan, readiness=self.readiness
        )
        self.assertEqual(results, resolved)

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
            kit.resolve_handoff(altered, plan=self.plan, readiness=self.readiness)

    def test_handoff_candidate_field_must_match_the_bound_candidate(self) -> None:
        record = kit.render_handoff(self._execute())
        swapped = record.replace(f"candidate={CANDIDATE}", "candidate=" + "e" * 64, 1)
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "HANDOFF_CANDIDATE_MISMATCH"
        ):
            kit.resolve_handoff(swapped, plan=self.plan, readiness=self.readiness)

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
        ):
            altered = deepcopy(result)
            altered["bindings"][binding] = value
            with self.assertRaisesRegex(kit.FullControlExecutionError, expected):
                kit.validate_result(
                    altered, plan=self.plan, readiness=self.readiness
                )

    def test_a_dropped_binding_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["bindings"].pop("RUN_ID")
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "BINDING_SET_INVALID"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)

    def test_a_parent_overlay_result_cannot_be_substituted(self) -> None:
        altered = deepcopy(self._execute())
        altered["execution_overlay"] = kit.PARENT_OVERLAY
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "OVERLAY_MISMATCH"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)
        altered = deepcopy(self._execute())
        altered["profile_id"] = kit.PARENT_PROFILE_ID
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "PROFILE_MISMATCH"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)

    def test_a_stale_readiness_binding_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["readiness_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "READINESS_BINDING_INVALID"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)

    def test_a_result_without_its_mutation_proof_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["canonical_mutation"]["observed_outcome_without_mutation"] = "PASS"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "MUTATION_PROOF_MISSING"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)

    def test_a_substituted_selector_or_uri_is_refused(self) -> None:
        altered = deepcopy(self._execute())
        altered["selector"] = "task/BGOW-001.99/control/wal-001-c01/oracle-v1"
        with self.assertRaisesRegex(
            kit.FullControlExecutionError, "SELECTOR_INVALID"
        ):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)
        altered = deepcopy(self._execute())
        altered["result_uri"] = "urn:bgow:evidence:synthetic_e2e_v1:x:" + CANDIDATE
        with self.assertRaisesRegex(kit.FullControlExecutionError, "URI_INVALID"):
            kit.validate_result(altered, plan=self.plan, readiness=self.readiness)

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
            kit.resolve_handoff(block, plan=self.plan, readiness=self.readiness)


if __name__ == "__main__":
    unittest.main()
