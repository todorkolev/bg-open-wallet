from __future__ import annotations

from dataclasses import replace
import unittest

from scripts.platform.bootstrap import (
    ARTIFACTS,
    BOOTSTRAP_EVIDENCE_FIELDS,
    BOOTSTRAP_IGNORED_OBSERVATIONS,
    BOOTSTRAP_REMOVED_SUMMARIES,
    Disposition,
    Event,
    Horizon,
    Lifecycle,
    Publication,
    State,
    positive_evidence,
    positive_contract_holds,
    transition,
)
from scripts.platform.common import load_profile
from scripts.platform.obligations import BOOTSTRAP_CONDITIONS, CONDITION_REGISTRY, row_conditions


LIFECYCLE_BY_ROW = {
    "1": Lifecycle.L0_NEW_RUN,
    "2": Lifecycle.L1_INITIAL_MATERIAL,
    "3": Lifecycle.L2_GENESIS_STAGED,
    "4": Lifecycle.L3_BOOTSTRAP_SIGNED,
    "5": Lifecycle.L4_BOOTSTRAP_STORED,
    "6": Lifecycle.L5_BOOTSTRAP_TERMINAL,
    "7": Lifecycle.L6_SUCCESSOR_STAGED,
    "8": Lifecycle.L7_PROJECTION_PREPARED,
    "9A": Lifecycle.L8_PROJECTION_ISSUED,
    "9B": Lifecycle.L8_PROJECTION_ISSUED,
    "10": Lifecycle.L8_PROJECTION_ISSUED,
    "11": Lifecycle.L9_DIGESTS_EMBEDDED,
    "12": Lifecycle.L10_CLIENTS_BUILT,
    "13": Lifecycle.L8_PROJECTION_ISSUED,
    "14": Lifecycle.L8_PROJECTION_ISSUED,
    "15": Lifecycle.L8_PROJECTION_ISSUED,
    "16": Lifecycle.L8_PROJECTION_ISSUED,
    "17": Lifecycle.L8_PROJECTION_ISSUED,
    "18": Lifecycle.L8_PROJECTION_ISSUED,
}

EVENT_BY_ROW = {
    "1": Event.GENERATE_INITIAL_CURRENT_MATERIAL,
    "2": Event.GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS,
    "3": Event.SIGN_BOOTSTRAP,
    "4": Event.DURABLY_STORE_BOOTSTRAP,
    "5": Event.DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW,
    "6": Event.GENERATE_AND_STAGE_TRUST_SUCCESSOR,
    "7": Event.PREPARE_INITIAL_PROJECTION,
    "8": Event.SIGN_AND_ISSUE_INITIAL_PROJECTION,
    "9A": Event.VERIFY_SIGNED_HORIZON_INPUT,
    "9B": Event.ACTIVATE_ACCEPTED_RUN_CONTEXT,
    "10": Event.EMBED_BUILD_DIGESTS,
    "11": Event.BUILD_CLIENTS_AND_DISTRIBUTABLES,
    "12": Event.BIND_RELEASE_MANIFEST,
    "13": Event.PUBLISH_INITIAL_GENESIS,
    "14": Event.PUBLISH_FIRST_SUCCESSOR,
    "15": Event.PUBLISH_SUBSEQUENT_CURRENT_HEAD,
    "16": Event.ACCEPT_TRAFFIC,
    "17": Event.ISSUE_CREDENTIAL,
    "18": Event.CONSUMER_ACCEPT,
}


def state_for(row: str) -> State:
    horizon = Horizon.UNVERIFIED
    if row == "9B":
        horizon = Horizon.VERIFIED_INPUT_ONLY
    elif row in {"13", "15", "16", "17", "18"}:
        horizon = Horizon.VERIFIED_ACTIVE
    publication = {name: Publication.NOT_PUBLISHED for name in ARTIFACTS}
    if row == "14":
        publication[ARTIFACTS[0]] = Publication.INITIAL_EXACT_BYTES_PUBLISHED
    return State(lifecycle=LIFECYCLE_BY_ROW[row], horizon=horizon, publication=publication)


class BootstrapTransitionTest(unittest.TestCase):
    def test_closed_sets_equal_the_pinned_profile(self) -> None:
        profile = load_profile()["trust_and_status"]["synthetic_run_bootstrap"]
        self.assertEqual(len(Lifecycle), 12)
        self.assertEqual([item.value for item in Horizon], ["UNVERIFIED", "VERIFIED_INPUT_ONLY", "VERIFIED_ACTIVE"])
        self.assertEqual([item.value for item in Publication], ["NOT_PUBLISHED", "INITIAL_EXACT_BYTES_PUBLISHED", "FIRST_SUCCESSOR_PUBLISHED"])
        self.assertEqual([item.value for item in Disposition], ["ACTIVE", "REJECTED", "REJECTED_RESEED_REQUIRED"])
        self.assertEqual(len(Event), 22)
        self.assertEqual(len(profile["generation_order"]), 9)
        self.assertEqual(profile["pre_run_genesis_staging"]["artifact_ids"], list(ARTIFACTS))

    def test_registry_owns_every_declared_bootstrap_condition_in_order(self) -> None:
        identifiers = {identifier for identifier, item in CONDITION_REGISTRY.items() if item.table == "BOOTSTRAP"}
        expected = {f"BOOTSTRAP-{row}-{name}" for row, names in BOOTSTRAP_CONDITIONS.items() for name in names}
        self.assertEqual(identifiers, expected)
        self.assertEqual(len(identifiers), 150)
        for row, names in BOOTSTRAP_CONDITIONS.items():
            with self.subTest(row=row):
                self.assertEqual(
                    tuple(item.identifier for item in row_conditions("BOOTSTRAP", row)),
                    tuple(f"BOOTSTRAP-{row}-{name}" for name in names),
                )

    def test_every_accepting_transition_uses_its_row_predicates(self) -> None:
        for row in LIFECYCLE_BY_ROW:
            state = state_for(row)
            artifact = ARTIFACTS[0] if row in {"13", "14", "15"} else None
            result = transition(state, EVENT_BY_ROW[row], positive_evidence(row, state), artifact=artifact)
            with self.subTest(row=row):
                if row == "9B":
                    self.assertFalse(result.accepted)
                    self.assertEqual(result.row, "9B-RECORDED")
                else:
                    self.assertTrue(result.accepted, result.reason)
                    self.assertEqual(result.row, row)

    def test_every_bootstrap_row_has_a_distinct_positive_contract(self) -> None:
        for row in BOOTSTRAP_CONDITIONS:
            evidence = positive_evidence(row, State())
            with self.subTest(row=row):
                self.assertNotIn(f"BOOTSTRAP-{row}", CONDITION_REGISTRY)
                if evidence:
                    evidence.pop(next(iter(evidence)))
                    self.assertFalse(positive_contract_holds(row, evidence))
                else:
                    self.assertTrue(positive_contract_holds(row, evidence))

        special_cases = (
            (
                "5A",
                state_for("5"),
                Event.ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT,
            ),
            ("19", state_for("1"), Event.DETECT_MISSED_PRE_RUN_DEADLINE),
            (
                "20",
                replace(State(), disposition=Disposition.REJECTED_RESEED_REQUIRED),
                Event.RESEED_NEW_RUN,
            ),
        )
        for row, state, event in special_cases:
            result = transition(state, event, {})
            with self.subTest(row=row, input="missing-required-evidence"):
                self.assertFalse(result.accepted)
                self.assertEqual(result.row, row)
                self.assertIn("row positive contract", result.reason)

    def test_unknown_fields_are_schema_refusals_and_missing_fields_are_row_refusals(self) -> None:
        for row in LIFECYCLE_BY_ROW:
            state = state_for(row)
            artifact = ARTIFACTS[0] if row in {"13", "14", "15"} else None
            evidence = positive_evidence(row, state)
            evidence["not_a_contract_field"] = True
            result = transition(state, EVENT_BY_ROW[row], evidence, artifact=artifact)
            with self.subTest(row=row, kind="unknown"):
                self.assertFalse(result.accepted)
                self.assertIn("unknown evidence field", result.reason)
            result = transition(state, EVENT_BY_ROW[row], {}, artifact=artifact)
            with self.subTest(row=row, kind="missing"):
                self.assertFalse(result.accepted)
                self.assertEqual(result.row, row)
                self.assertIn("row positive contract missing evidence field", result.reason)

    def test_retired_summary_fields_are_never_decision_inputs(self) -> None:
        for row, names in BOOTSTRAP_REMOVED_SUMMARIES.items():
            if row not in LIFECYCLE_BY_ROW:
                continue
            state = state_for(row)
            artifact = ARTIFACTS[0] if row in {"13", "14", "15"} else None
            for name in names:
                if name in BOOTSTRAP_EVIDENCE_FIELDS[row]:
                    continue
                evidence = positive_evidence(row, state)
                evidence[name] = True
                result = transition(state, EVENT_BY_ROW[row], evidence, artifact=artifact)
                with self.subTest(row=row, name=name):
                    self.assertFalse(result.accepted)
                    self.assertIn("unknown evidence field", result.reason)

    def test_declared_ignored_observations_are_admitted_and_not_required(self) -> None:
        for row, names in BOOTSTRAP_IGNORED_OBSERVATIONS.items():
            state = state_for(row)
            for name in names:
                evidence = positive_evidence(row, state)
                evidence[name] = {"deliberately": "ungraded"}
                result = transition(state, EVENT_BY_ROW[row], evidence)
                with self.subTest(row=row, name=name):
                    self.assertTrue(result.accepted, result.reason)

    def test_row_5_accepts_any_destruction_in_the_strict_open_interval(self) -> None:
        state = state_for("5")
        evidence = positive_evidence("5", state)
        evidence["destruction_time"] = "2026-08-01T23:55:02Z"
        result = transition(state, EVENT_BY_ROW["5"], evidence)
        self.assertTrue(result.accepted, result.reason)
        for value, condition in (
            (state.generated_at, "destruction_not_after_generated_at"),
            (state.run_start, "destruction_not_before_run_start"),
        ):
            evidence = positive_evidence("5", state)
            evidence["destruction_time"] = value
            result = transition(state, EVENT_BY_ROW["5"], evidence)
            with self.subTest(value=value):
                self.assertFalse(result.accepted)
                self.assertEqual(result.row, f"BOOTSTRAP-5-{condition}")

    def test_row_9a_derives_strict_order_gap_and_duration_from_signed_times(self) -> None:
        equal_start = replace(
            state_for("9A"), generated_at="2026-08-02T00:00:00Z"
        )
        result = transition(
            equal_start,
            EVENT_BY_ROW["9A"],
            positive_evidence("9A", equal_start),
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.row, "BOOTSTRAP-9A-invalid_timestamp_order")

        valid = replace(
            state_for("9A"),
            generated_at="2026-08-01T23:45:00Z",
            expires_at="2026-08-03T00:00:01Z",
        )
        result = transition(valid, EVENT_BY_ROW["9A"], positive_evidence("9A", valid))
        self.assertTrue(result.accepted, result.reason)

    def test_row_13_accepts_publication_after_run_start_and_refuses_early(self) -> None:
        state = state_for("13")
        evidence = positive_evidence("13", state)
        evidence["publication_time"] = "2026-08-02T00:00:01Z"
        result = transition(
            state, EVENT_BY_ROW["13"], evidence, artifact=ARTIFACTS[0]
        )
        self.assertTrue(result.accepted, result.reason)
        evidence["publication_time"] = "2026-08-01T23:59:59Z"
        result = transition(
            state, EVENT_BY_ROW["13"], evidence, artifact=ARTIFACTS[0]
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.row, "BOOTSTRAP-13-publication_before_run_start")

    def test_all_other_range_guards_admit_their_non_point_boundaries(self) -> None:
        cases = (
            ("2", "signer_valid_until", "2026-08-02T00:00:01Z"),
            ("6", "successor_staged_at", "2026-08-01T23:59:58Z"),
            ("7", "projection_prepared_at", "2026-08-01T23:59:58Z"),
            ("14", "rp_registry_successor_delay_seconds", 900),
            ("15", "publication_time", "2026-08-02T00:00:01Z"),
            ("16", "operation_time", "2026-08-02T00:00:01Z"),
            ("17", "operation_time", "2026-08-02T00:00:01Z"),
            ("18", "operation_time", "2026-08-02T00:00:01Z"),
        )
        for row, field, value in cases:
            state = state_for(row)
            evidence = positive_evidence(row, state)
            evidence[field] = value
            artifact = ARTIFACTS[0] if row in {"14", "15"} else None
            result = transition(state, EVENT_BY_ROW[row], evidence, artifact=artifact)
            with self.subTest(row=row, field=field):
                self.assertTrue(result.accepted, result.reason)

    def test_row_5a_and_row_19_are_negative_only_routes(self) -> None:
        state = State(lifecycle=Lifecycle.L3_BOOTSTRAP_SIGNED)
        result = transition(
            state,
            Event.ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT,
            positive_evidence("5A", state),
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.row, "5A")

        state = State()
        result = transition(state, Event.DETECT_MISSED_PRE_RUN_DEADLINE, positive_evidence("19", state))
        self.assertFalse(result.accepted)
        self.assertEqual(result.row, "19")
        self.assertEqual(result.state, state)

    def test_reseed_is_the_only_exit_from_rejected_reseed_required(self) -> None:
        state = replace(State(), disposition=Disposition.REJECTED_RESEED_REQUIRED)
        blocked = transition(state, Event.ACCEPT_TRAFFIC, {})
        self.assertFalse(blocked.accepted)
        self.assertEqual(blocked.row, "21-INFERRED-CLOSURE")
        evidence = positive_evidence("20", state)
        reseeded = transition(state, Event.RESEED_NEW_RUN, evidence)
        self.assertTrue(reseeded.accepted, reseeded.reason)
        self.assertEqual(reseeded.row, "20")
        self.assertEqual(reseeded.state.disposition, Disposition.ACTIVE)

    def test_row_21_closes_unknown_events_and_unlisted_routes(self) -> None:
        state = State()
        for event in ("NOT_AN_EVENT", Event.ACCEPT_TRAFFIC):
            with self.subTest(event=str(event)):
                result = transition(state, event, {})
                self.assertFalse(result.accepted)
                self.assertEqual(result.row, "21-INFERRED-CLOSURE")


if __name__ == "__main__":
    unittest.main()
