#!/usr/bin/env python3
"""Automated smoke drive over this contract producer's own committed outputs.

This task delivers no surface of its own: what it delivers is a set of closed
schemas, a frozen control plan and an execution kit that later tasks consume.
So the smoke drive is over those artefacts as committed -- it re-reads them
from disk, not from the generator's memory, and exercises the kit end to end
against a real captured source set.

It asserts what a consumer would actually rely on, and nothing it cannot
observe: the five schemas are closed, the FULL variants carry neither the
members they are defined by NOT carrying nor the parent profile, the control
plan has the exact accepted shape and ownership, the FULL vector and
regression corpora agree with it, and one control executes and round-trips
through the digest-verified Backlog handoff carrier, which a Demo Pending task
may stage for engineering but never offer as final evidence.

Exit status is the result. Any refusal is printed and fails the drive.
"""

from __future__ import annotations

import json
import sys
import tempfile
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

GENERATED = REPO / "packages/contracts/generated"
TRACES = REPO / "packages/testkit/onboarding/reference-traces"

CLOSED_SCHEMAS = (
    GENERATED / "implementation-locks/synthetic-run-transport-v1.schema.json",
    GENERATED / "implementation-locks/synthetic-release-run-context-full-v1.schema.json",
    GENERATED / "implementation-locks/android-qualification-full-v1.schema.json",
    GENERATED / "evidence/final-review-request-full-v1.schema.json",
    GENERATED / "evidence/release-real-teardown-observation-full-v1.schema.json",
)
FULL_VARIANT_ABSENCES = {
    "synthetic-release-run-context-full-v1.schema.json": (
        "final_reviewer_trust_set_sha256",
        "external_handoff_readiness_sha256",
    ),
    "android-qualification-full-v1.schema.json": (
        "run_id",
        "release_run_context_lock_sha256",
        "signer",
        "static_assessment_tool",
    ),
    "final-review-request-full-v1.schema.json": ("final_reviewer_trust_set_sha256",),
    "release-real-teardown-observation-full-v1.schema.json": (),
}


class SmokeFailure(AssertionError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def smoke_closed_schemas() -> None:
    for path in CLOSED_SCHEMAS:
        schema = load(path)
        require(
            schema.get("additionalProperties") is False,
            f"{path.name} is not closed",
        )
        require(
            sorted(schema["required"]) == sorted(schema["properties"]),
            f"{path.name} does not require every declared member",
        )
        require(
            "coredns_image_manifest_sha256" in schema["properties"]
            or "transport" not in path.name,
            "the transport schema carries no CoreDNS image digest",
        )
        forbidden = FULL_VARIANT_ABSENCES.get(path.name, ())
        present = sorted(set(schema["properties"]) & set(forbidden))
        require(not present, f"{path.name} carries {present}")
        if "full" in path.name:
            require(
                schema["properties"]["profile_id"]["const"] == kit.FULL_PROFILE_ID
                and schema["properties"]["execution_overlay"]["const"]
                == kit.FULL_OVERLAY,
                f"{path.name} does not select the FULL profile",
            )
    print(f"  {len(CLOSED_SCHEMAS)} schemas closed, FULL variants carry no parent member")


def smoke_control_plan() -> kit.FrozenFullControlPlan:
    plan = kit.FrozenFullControlPlan(REPO)
    rows = list(plan.rows.values())
    require(len(rows) == 136, f"expected 136 selected rows, got {len(rows)}")
    shape = {
        ("INHERITED", "IMPLEMENT"): 88,
        ("FULL_ONLY", "IMPLEMENT"): 26,
        ("INHERITED", "PROMOTION_BLOCKED"): 17,
        ("INHERITED", "DISABLED_GATE"): 5,
    }
    observed: dict[tuple[str, str], int] = {}
    for row in rows:
        key = (row["profile_applicability"], row["disposition"])
        observed[key] = observed.get(key, 0) + 1
    require(observed == shape, f"control plan shape drifted: {observed}")
    superseded = plan.plan["superseded_parent_controls"]
    require(len(superseded) == 10, "expected exactly 10 exclusion records")
    excluded = {row["control_id"] for row in superseded}
    require(
        not (excluded & set(plan.rows)),
        "a superseded control is also a selected row",
    )
    require(len(excluded) == 10, "exclusion records are not unique")
    for row in rows:
        owner = row["owning_task"]
        expected = f"task/{owner}/control/{row['control_id'].lower()}/oracle-v1"
        require(
            row["executable_oracle"]["selector"] == expected,
            f"{row['control_id']} selector does not name its owner",
        )
        if row["disposition"] != "IMPLEMENT":
            require(
                owner == "BGOW-001.45",
                f"{row['control_id']} absence row is not owned by the absence task",
            )
    print(
        f"  control plan: 136 selected rows + 10 exclusions, "
        f"{len({row['owning_task'] for row in rows})} owners, selectors bound"
    )
    return plan


def smoke_vectors_and_regression(plan: kit.FrozenFullControlPlan) -> None:
    vectors = load(TRACES / "full-control-plan-vectors-v1.json")
    regression = load(TRACES / "full-control-oracle-regression-v1.json")
    require(len(vectors["vectors"]) == 136, "FULL vector count drifted")
    require(len(regression["rows"]) == 136, "FULL regression row count drifted")
    preconditioned = sum(
        1 for row in vectors["vectors"] if row["selected_full_precondition"]
    )
    require(preconditioned == 88, f"{preconditioned} rows carry the FULL precondition")
    admitted = sum(
        1 for row in vectors["vectors"] if row["admitted_behaviour_conjunct_count"]
    )
    require(admitted == 26, f"{admitted} rows prove admitted behaviour")
    cases = regression["admitted_behaviour_cases"]
    require(len(cases) == 104, f"{len(cases)} admitted-behaviour cases")
    require(
        all(case["observed"] != "PASS" for case in cases),
        "a route-present capture with wrong behaviour passed",
    )
    require(
        all(case["route_inventory_unchanged"] for case in cases),
        "an admitted-behaviour case changed the route inventory",
    )
    for row in regression["rows"]:
        require(
            row["positive"]["derived_result"]["derived_outcome"] == "PASS"
            and row["negative"]["derived_result"]["derived_outcome"] == "FAIL",
            f"{row['control_id']} self-test is not a pass/fail pair",
        )
    selectors = {row["selector"] for row in regression["rows"]}
    require(
        selectors == {row["executable_oracle"]["selector"] for row in plan.rows.values()},
        "regression selectors disagree with the frozen plan",
    )
    print(
        "  vectors/regression: 136 executed definitions, 104 route-present "
        "wrong-behaviour cases all non-PASS"
    )


def smoke_execution_and_handoff(plan: kit.FrozenFullControlPlan) -> None:
    readiness = kit.FullReadinessRecord(REPO, plan)
    context = kit.ExecutionContext(
        run_id="AAAAAAAAAAAAAAAAAAAAAA",
        candidate_build_sha256="b" * 64,
        executor_manifest_sha256="c" * 64,
        producer_manifest_sha256="d" * 64,
    )
    control_id = sorted(
        row["control_id"]
        for row in plan.rows.values()
        if row["disposition"] == "IMPLEMENT"
    )[0]
    spec = plan.row(control_id)["executable_oracle"]["predicate_spec"]
    with tempfile.TemporaryDirectory(prefix="bgow-full-control-smoke-") as name:
        root = Path(name)
        slot_paths = {}
        for slot, raw in build_definition_self_test_sources(
            spec, satisfied=True
        ).items():
            relative = f"slots/{slot.lower()}.jcs.json"
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            slot_paths[slot] = relative
        result = kit.execute_control(
            repo=REPO,
            control_id=control_id,
            run_id=context.run_id,
            candidate_build_sha256=context.candidate_build_sha256,
            executor_manifest_sha256=context.executor_manifest_sha256,
            producer_manifest_sha256=context.producer_manifest_sha256,
            capture_root=root,
            slot_paths=slot_paths,
            plan=plan,
            readiness=readiness,
        )
    require(result["derived_outcome"] == "PASS", "smoke control did not execute")
    require(
        sorted(result["bindings"]) == sorted(kit.EXECUTION_BINDINGS),
        "result does not carry the eleven bindings",
    )
    record = kit.render_handoff(result)
    require(
        kit.resolve_handoff(
            record, plan=plan, readiness=readiness, context=context
        )
        == result,
        "handoff record did not round-trip",
    )
    altered = record.replace('"PASS"', '"FAIL"', 1)
    require(altered != record, "the smoke could not alter the record")
    # A result with one declared source dropped, re-addressed under its own
    # new digest, is malformed however well it is addressed.
    readdressed = json.loads(kit.result_bytes(result))
    readdressed["sources"].pop()
    for candidate_record in (altered, kit.render_handoff(readdressed)):
        try:
            kit.resolve_handoff(
                candidate_record, plan=plan, readiness=readiness, context=context
            )
        except kit.FullControlExecutionError:
            pass
        else:
            raise SmokeFailure("an altered or re-addressed handoff record resolved")
    # The same record staged in its owner's Demo Pending Final Summary serves
    # engineering only; as final evidence, or in another task, it is refused.
    owner = result["owning_task"]

    def carrier(status: str, task_id: str) -> str:
        return (
            f"---\nid: {task_id}\nstatus: {status}\n---\n\n## Final Summary\n\n"
            f"<!-- SECTION:FINAL_SUMMARY:BEGIN -->\n{record}\n"
            "<!-- SECTION:FINAL_SUMMARY:END -->\n"
        )

    staged = carrier(kit.STAGED_CARRIER_STATUS, owner)
    bound = {"plan": plan, "readiness": readiness, "context": context}
    require(
        kit.resolve_task_carrier(staged, use=kit.ENGINEERING_USE, **bound) == [result],
        "a Demo Pending carrier did not resolve for engineering",
    )
    require(
        kit.verify_staged_carrier_preserved(
            staged, carrier(kit.DONE_CARRIER_STATUS, owner), **bound
        )
        == [result],
        "the owner's Done checkpoint did not preserve its staged record",
    )
    other = "BGOW-001.127" if owner != "BGOW-001.127" else "BGOW-001.128"
    for refused in (
        lambda: kit.resolve_task_carrier(staged, use=kit.FINAL_EVIDENCE_USE, **bound),
        lambda: kit.resolve_task_carrier(
            carrier(kit.DONE_CARRIER_STATUS, other), use=kit.FINAL_EVIDENCE_USE, **bound
        ),
    ):
        try:
            refused()
        except kit.FullControlExecutionError:
            pass
        else:
            raise SmokeFailure(
                "a Demo Pending carrier resolved as final evidence, or another "
                "task carried the record"
            )
    print(
        f"  executed {control_id}, 11 bindings, handoff round-trip, altered-byte "
        "and re-addressed-malformed refusal, staged carrier engineering-only, "
        f"owner-bound to {owner}"
    )


def main() -> int:
    print("BGOW-001.144 FULL contract smoke drive")
    try:
        smoke_closed_schemas()
        plan = smoke_control_plan()
        smoke_vectors_and_regression(plan)
        smoke_execution_and_handoff(plan)
    except (SmokeFailure, kit.FullControlExecutionError, OSError) as error:
        print(f"SMOKE FAILED: {error}", file=sys.stderr)
        return 1
    print("FULL contract smoke drive passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
