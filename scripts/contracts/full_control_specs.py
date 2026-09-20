"""SYNTHETIC_FULL_V1 control definitions: ownership and predicate deltas.

This module is the FULL counterpart of ``control_specs.py``. It exists so that
``control_domain_specs.py``, ``control_evaluator.py`` and
``control_selftest.py`` stay byte-identical: the FULL selection needs different
DEFINITIONS, not a different interpreter, and forking the interpreter to get
them would have put two evaluators in the repository that can disagree.

Two things live here.

**Ownership.** The FULL control plan is executed by the accepted remaining task
graph, not by the Run 1 tasks that own the parent overlay's rows. Substituting
a Done Run 1 owner for the accepted owner is the specific mistake this table
exists to make impossible, so the Run 1 values are also declared, as a
forbidden set that generation checks against.

That table alone cannot establish the ordering AC7 and AC8 require, because a
check stated against it compares the table to itself and accepts whatever it
currently says. So ownership is also checked against a SECOND, independent
authority: the committed task ledger, where each accepted remaining task
declares in its own criterion which selected FULL controls it materialises
source slots for, and declares its ``dependencies:`` edges. ``source_producer_
graph`` reads exactly those two facts, and
``assert_owner_descends_from_source_producers`` refuses an owner that precedes
a declared source producer in that graph's real transitive ancestry. Numeric
task IDs are never compared: they are identifiers, not an order.

**Predicate deltas.** Two of them:

* every inherited IMPLEMENT row gains a selected-FULL precondition, so evidence
  captured under the parent overlay cannot be presented as FULL evidence;
* every FULL_ONLY row stops copying the parent's disabled predicate. Under the
  parent overlay those controls are promotion gates and their predicate says
  "this route does not exist". Under FULL the synthetic subset IS admitted, so
  the honest statement is the pair: the route exists AND it actually behaves as
  admitted -- while the real/promotion capability and the production claim stay
  absent. Route existence alone is deliberately NOT accepted as the positive
  half; a route that exists and then admits the wrong thing must fail, and
  ``full_only_wrong_behaviour_sources`` builds exactly that case so the claim is
  demonstrated rather than asserted.
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

FULL_PROFILE_ID = "synthetic-full-v1"
FULL_OVERLAY = "SYNTHETIC_FULL_V1"
FULL_PROFILE_SELECTION = (
    "BUILD_AND_DEPLOYMENT_SELECTED_PROFILE_RUNTIME_FALLBACK_PROHIBITED"
)

#: The task that owns every honest-absence row. The 5 DISABLED_GATE and 17
#: PROMOTION_BLOCKED rows are not implemented by a feature task; they are
#: asserted once, by the task that assembles the release-candidate absence
#: evidence.
FULL_ABSENCE_OWNER_TASK = "BGOW-001.45"

#: The slot carrying the admitted synthetic outcome for a FULL_ONLY row. It is
#: a SEPARATE capture from POLICY_DECISION, which carries the decision on the
#: MUTATED artefact: one slot cannot be both the refusal and the admission, and
#: reusing it would have made the positive half unfalsifiable.
ADMITTED_OUTCOME_SLOT = "ADMITTED_OUTCOME"
ADMITTED_OUTCOME_ARTIFACT_TYPE = "POLICY_DECISION_JCS"
ADMITTED_OUTCOME_MEDIA_TYPE = (
    "application/vnd.bg-open-wallet.policy-decision.v1+jcs"
)
ADMITTED_EFFECT_EVENT_TYPE = "SYNTHETIC_ADMITTED_OUTCOME_EMITTED"
PRODUCTION_CLAIM_EVENT_TYPE = "PRODUCTION_OR_CONFORMITY_CLAIM_EMITTED"

#: The exact accepted allocation of the 114 IMPLEMENT rows, one owner each.
#: Sole authority: no control row, and no function of the parent plan,
#: contributes to it.
FULL_CONTROL_PRIMARY_TASK: dict[str, str] = {
    "DAT-001-C01": "BGOW-001.128",
    "DAT-001-C03": "BGOW-001.128",
    "DAT-001-C04": "BGOW-001.128",
    "DAT-001-C05": "BGOW-001.114",
    "DAT-001-C06": "BGOW-001.128",
    "DAT-001-C07": "BGOW-001.128",
    "DAT-001-C08": "BGOW-001.134",
    "DAT-002-C01": "BGOW-001.127",
    "DAT-002-C02": "BGOW-001.127",
    "DAT-002-C03": "BGOW-001.127",
    "DAT-002-C04": "BGOW-001.127",
    "DAT-002-C05": "BGOW-001.127",
    "DAT-003-C01": "BGOW-001.127",
    "DAT-003-C02": "BGOW-001.127",
    "DAT-003-C03": "BGOW-001.127",
    "DAT-003-C04": "BGOW-001.127",
    "DAT-003-C05": "BGOW-001.127",
    "OPS-001-C01": "BGOW-001.128",
    "OPS-001-C02": "BGOW-001.128",
    "SEC-001-C01": "BGOW-001.128",
    "SEC-001-C02": "BGOW-001.128",
    "SRV-001-C01": "BGOW-001.127",
    "SRV-010-C01": "BGOW-001.127",
    "SRV-010-C02": "BGOW-001.127",
    "SRV-010-C03": "BGOW-001.127",
    "SRV-010-C04": "BGOW-001.127",
    "SRV-010-C05": "BGOW-001.127",
    "SRV-010-C06": "BGOW-001.127",
    "SRV-012-C01": "BGOW-001.127",
    "SRV-012-C02": "BGOW-001.127",
    "SRV-012-C03": "BGOW-001.127",
    "SRV-012-C04": "BGOW-001.127",
    "SRV-021-C02": "BGOW-001.133",
    "SRV-021-C03": "BGOW-001.133",
    "SRV-021-C04": "BGOW-001.133",
    "SRV-021-C05": "BGOW-001.142",
    "SRV-021-C06": "BGOW-001.142",
    "SRV-021-C07": "BGOW-001.127",
    "SRV-021-C08": "BGOW-001.133",
    "SRV-022-C01": "BGOW-001.147",
    "SRV-022-C02": "BGOW-001.127",
    "SRV-022-C03": "BGOW-001.147",
    "SRV-022-C04": "BGOW-001.147",
    "SRV-022-C05": "BGOW-001.147",
    "SRV-022-C06": "BGOW-001.147",
    "SRV-022-C07": "BGOW-001.147",
    "SRV-024-C02": "BGOW-001.127",
    "SRV-024-C03": "BGOW-001.105",
    "SRV-024-C04": "BGOW-001.105",
    "SRV-025-C02": "BGOW-001.127",
    "SRV-025-C03": "BGOW-001.127",
    "SRV-026-C01": "BGOW-001.121",
    "SRV-026-C02": "BGOW-001.121",
    "SRV-026-C03": "BGOW-001.121",
    "SRV-027-C02": "BGOW-001.121",
    "SRV-027-C03": "BGOW-001.121",
    "SRV-028-C01": "BGOW-001.101",
    "SRV-028-C02": "BGOW-001.101",
    "SRV-028-C03": "BGOW-001.101",
    "SRV-029-C01": "BGOW-001.114",
    "SRV-029-C02": "BGOW-001.114",
    "SRV-029-C03": "BGOW-001.114",
    "SRV-029-C04": "BGOW-001.127",
    "SRV-029-C05": "BGOW-001.114",
    "SRV-031-C02": "BGOW-001.119",
    "SRV-031-C03": "BGOW-001.119",
    "SRV-031-C04": "BGOW-001.119",
    "SRV-031-C05": "BGOW-001.119",
    "SRV-033-C01": "BGOW-001.89",
    "SRV-033-C02": "BGOW-001.114",
    "SRV-033-C03": "BGOW-001.89",
    "SRV-033-C04": "BGOW-001.114",
    "SRV-033-C05": "BGOW-001.128",
    "WAL-001-C01": "BGOW-001.127",
    "WAL-005-C01": "BGOW-001.142",
    "WAL-005-C02": "BGOW-001.142",
    "WAL-005-C03": "BGOW-001.142",
    "WAL-006-C01": "BGOW-001.127",
    "WAL-006-C02": "BGOW-001.127",
    "WAL-006-C03": "BGOW-001.142",
    "WAL-009-C01": "BGOW-001.142",
    "WAL-009-C02": "BGOW-001.142",
    "WAL-009-C03": "BGOW-001.142",
    "WAL-013-C01": "BGOW-001.142",
    "WAL-013-C02": "BGOW-001.142",
    "WAL-017-C01": "BGOW-001.142",
    "WAL-017-C02": "BGOW-001.146",
    "WAL-024-C01": "BGOW-001.136",
    "WAL-024-C02": "BGOW-001.142",
    "WAL-028-C01": "BGOW-001.142",
    "WAL-028-C02": "BGOW-001.142",
    "WAL-028-C03": "BGOW-001.142",
    "WAL-028-C04": "BGOW-001.142",
    "WAL-029-C02": "BGOW-001.118",
    "WAL-029-C03": "BGOW-001.118",
    "WAL-030-C02": "BGOW-001.118",
    "WAL-030-C03": "BGOW-001.118",
    "WAL-030-C04": "BGOW-001.118",
    "WAL-031-C02": "BGOW-001.125",
    "WAL-031-C03": "BGOW-001.126",
    "WAL-032-C02": "BGOW-001.120",
    "WAL-032-C03": "BGOW-001.120",
    "WAL-032-C04": "BGOW-001.120",
    "WAL-032-C05": "BGOW-001.120",
    "WAL-032-C06": "BGOW-001.120",
    "WAL-034-C02": "BGOW-001.116",
    "WAL-034-C03": "BGOW-001.116",
    "WAL-034-C04": "BGOW-001.116",
    "WAL-035-C04": "BGOW-001.93",
    "WAL-036-C01": "BGOW-001.142",
    "WAL-036-C02": "BGOW-001.142",
    "WAL-036-C03": "BGOW-001.142",
    "WAL-036-C04": "BGOW-001.142",
    "WAL-036-C05": "BGOW-001.142",
}


class FullControlSpecError(ValueError):
    """Refusals raised while projecting a control onto the FULL selection."""


def full_owning_task(control_id: str, disposition: str) -> str:
    """The accepted FULL owner for one row, by disposition."""
    if disposition != "IMPLEMENT":
        return FULL_ABSENCE_OWNER_TASK
    try:
        return FULL_CONTROL_PRIMARY_TASK[control_id]
    except KeyError as error:
        raise FullControlSpecError(
            f"FULL_CONTROL_HAS_NO_ACCEPTED_OWNER:{control_id}"
        ) from error


def full_selector(control_id: str, owning_task: str) -> str:
    return f"task/{owning_task}/control/{control_id.lower()}/oracle-v1"


def selected_full_precondition_leaves() -> list[dict[str, Any]]:
    """The precondition every inherited IMPLEMENT row gains under FULL.

    EFFECT_JOURNAL is the one slot all 136 rows already declare, so this adds
    an obligation to an artefact every producer already captures rather than a
    new capture to every producing task. What it obliges is that the journal
    states which profile produced it: without that, a parent-overlay journal is
    a perfectly well-formed FULL source, and the FULL result would inherit the
    parent's evidence while claiming the FULL selection.
    """
    return [
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/profile_id",
            "source": "EFFECT_JOURNAL",
            "value": FULL_PROFILE_ID,
        },
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/execution_overlay",
            "source": "EFFECT_JOURNAL",
            "value": FULL_OVERLAY,
        },
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/profile_selection",
            "source": "EFFECT_JOURNAL",
            "value": FULL_PROFILE_SELECTION,
        },
    ]


def _all_node(args: list[dict[str, Any]]) -> dict[str, Any]:
    return {"args": args, "op": "ALL"}


def _conjuncts(node: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Read a node as a list of conjuncts.

    Three canonical rows state their precondition as a bare leaf rather than a
    one-element ``ALL``. Both forms mean the same thing to the evaluator, so a
    bare leaf is read as a single conjunct instead of being refused -- refusing
    it would have made the selected-FULL precondition skip exactly the rows
    whose precondition is smallest.
    """
    if node.get("op") == "ALL":
        if not isinstance(node.get("args"), list):
            raise FullControlSpecError("FULL_CONTROL_CONJUNCTION_HAS_NO_ARGS")
        return list(node["args"])
    if not isinstance(node.get("op"), str):
        raise FullControlSpecError("FULL_CONTROL_NODE_IS_NOT_A_PREDICATE")
    return [dict(node)]


def apply_selected_full_precondition(spec: dict[str, Any]) -> dict[str, Any]:
    """Return ``spec`` with the selected-FULL precondition conjoined."""
    updated = deepcopy(spec)
    existing = _conjuncts(updated["precondition"])
    leaves = selected_full_precondition_leaves()
    for leaf in leaves:
        if leaf in existing:
            raise FullControlSpecError(
                "FULL_CONTROL_PRECONDITION_ALREADY_SELECTED"
            )
    updated["precondition"] = _all_node(existing + leaves)
    return updated


def _route_absence_conjunct(args: list[dict[str, Any]]) -> dict[str, Any]:
    matches = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "ROUTE_INVENTORY"
        and arg.get("selector") == "/routes"
    ]
    if len(matches) != 1:
        raise FullControlSpecError("FULL_ONLY_ROUTE_CONJUNCT_IS_NOT_UNIQUE")
    route = matches[0]
    if route.get("count") != 0:
        raise FullControlSpecError("FULL_ONLY_ROUTE_CONJUNCT_IS_NOT_AN_ABSENCE")
    where = route.get("where")
    if not isinstance(where, dict) or set(where) != {"path"}:
        raise FullControlSpecError("FULL_ONLY_ROUTE_CONJUNCT_HAS_NO_EXACT_PATH")
    return route


def _production_claim_conjunct(args: list[dict[str, Any]]) -> dict[str, Any]:
    matches = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "EFFECT_JOURNAL"
        and arg.get("where", {}).get("event_type") == PRODUCTION_CLAIM_EVENT_TYPE
    ]
    if len(matches) != 1 or matches[0].get("count") != 0:
        raise FullControlSpecError("FULL_ONLY_PRODUCTION_CLAIM_ABSENCE_MISSING")
    return matches[0]


def _capability_absence_conjunct(args: list[dict[str, Any]]) -> dict[str, Any]:
    matches = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "BUILD_MANIFEST"
        and arg.get("selector") == "/capabilities"
    ]
    if len(matches) != 1 or matches[0].get("count") != 0:
        raise FullControlSpecError("FULL_ONLY_CAPABILITY_ABSENCE_MISSING")
    return matches[0]


def admitted_route_path(spec: Mapping[str, Any]) -> str:
    """The exact route path the canonical parent row asserts is absent.

    This is the whole canonical mapping: the FULL selection admits precisely
    the path the parent overlay refused to route, so the path is READ from the
    parent predicate rather than chosen here.
    """
    args = _conjuncts(spec["predicate"])
    routes = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "ROUTE_INVENTORY"
        and arg.get("selector") == "/routes"
    ]
    if len(routes) != 1:
        raise FullControlSpecError("FULL_ONLY_ROUTE_CONJUNCT_IS_NOT_UNIQUE")
    # Readable from the parent absence form and from the rewritten admitted
    # form, because callers legitimately hold either one.
    where = routes[0].get("where")
    if not isinstance(where, dict) or "path" not in where:
        raise FullControlSpecError("FULL_ONLY_ROUTE_CONJUNCT_HAS_NO_EXACT_PATH")
    return where["path"]


def full_only_predicate(spec: dict[str, Any]) -> dict[str, Any]:
    """Rewrite one FULL_ONLY row's predicate for the admitted subset.

    Kept from the parent, because FULL admits the synthetic subset and not the
    real capability behind it:

    * the canonical refusal mutation and its ``BLOCK`` decision,
    * the absence of the real or promotion capability,
    * the absence of a production or conformity claim.

    Replaced, because the parent statement is false under this selection:

    * ``/routes`` count 0 becomes count 1, qualified by the FULL profile and
      the synthetic flag, so a real route at the same path does not satisfy it.

    Added, because route existence is not behaviour:

    * the admitted outcome artefact decides ``ADMIT`` for THIS route path under
      THIS profile, and
    * the effect journal emitted exactly one admitted-outcome effect for that
      same path.

    The last two are what make ``full_only_wrong_behaviour_sources`` fail: a
    capture with the route present but the wrong admitted decision, the wrong
    route path, or no admitted effect leaves conjuncts 6-8 false while the
    route conjunct is satisfied.
    """
    args = _conjuncts(spec["predicate"])
    route = _route_absence_conjunct(args)
    _production_claim_conjunct(args)
    _capability_absence_conjunct(args)
    path = route["where"]["path"]
    admitted_route = {
        "count": 1,
        "op": "RAW_QUERY_COUNT_EQUALS",
        "selector": "/routes",
        "source": "ROUTE_INVENTORY",
        "where": {
            "path": path,
            "profile_id": FULL_PROFILE_ID,
            "synthetic": True,
        },
    }
    admitted_behaviour = [
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/decision",
            "source": ADMITTED_OUTCOME_SLOT,
            "value": "ADMIT",
        },
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/route_path",
            "source": ADMITTED_OUTCOME_SLOT,
            "value": path,
        },
        {
            "op": "JSON_VALUE_EQUALS",
            "pointer": "/profile_id",
            "source": ADMITTED_OUTCOME_SLOT,
            "value": FULL_PROFILE_ID,
        },
        {
            "count": 1,
            "op": "RAW_QUERY_COUNT_EQUALS",
            "selector": "/events",
            "source": "EFFECT_JOURNAL",
            # Dotted, so the matched value lives in the event's own `fields`
            # object. The effect journal has an exact top-level key set, and a
            # bare `route_path` there would make every event malformed -- the
            # predicate would then pass while the effect constraints failed,
            # which is a confusing way to say "wrong shape".
            "where": {
                "event_type": ADMITTED_EFFECT_EVENT_TYPE,
                "fields.route_path": path,
            },
        },
    ]
    rewritten = [admitted_route if arg is route else arg for arg in args]
    return _all_node(rewritten + admitted_behaviour)


def apply_full_only_definitions(spec: dict[str, Any]) -> dict[str, Any]:
    """Return ``spec`` with the FULL_ONLY predicate and its extra slot."""
    updated = deepcopy(spec)
    updated["predicate"] = full_only_predicate(spec)
    slots = [source["slot"] for source in updated["required_sources"]]
    if ADMITTED_OUTCOME_SLOT in slots:
        raise FullControlSpecError("FULL_ONLY_ADMITTED_SLOT_ALREADY_DECLARED")
    updated["required_sources"] = sorted(
        [
            *updated["required_sources"],
            {
                "artifact_type": ADMITTED_OUTCOME_ARTIFACT_TYPE,
                "media_type": ADMITTED_OUTCOME_MEDIA_TYPE,
                "slot": ADMITTED_OUTCOME_SLOT,
            },
        ],
        key=lambda source: source["slot"],
    )
    return updated


def assert_full_only_predicate_closure(spec: Mapping[str, Any]) -> None:
    """Refuse a FULL_ONLY row that still carries the parent disabled claim."""
    args = _conjuncts(spec["predicate"])
    routes = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "ROUTE_INVENTORY"
    ]
    if len(routes) != 1 or routes[0].get("count") != 1:
        raise FullControlSpecError("FULL_ONLY_ROW_COPIES_THE_PARENT_NO_ROUTE_CLAIM")
    admitted = [
        arg for arg in args if arg.get("source") == ADMITTED_OUTCOME_SLOT
    ]
    if len(admitted) != 3:
        raise FullControlSpecError("FULL_ONLY_ROW_PROVES_NO_ADMITTED_BEHAVIOUR")
    effects = [
        arg
        for arg in args
        if arg.get("op") == "RAW_QUERY_COUNT_EQUALS"
        and arg.get("source") == "EFFECT_JOURNAL"
    ]
    admitted_effect = [
        arg
        for arg in effects
        if arg.get("where", {}).get("event_type") == ADMITTED_EFFECT_EVENT_TYPE
    ]
    if len(admitted_effect) != 1 or admitted_effect[0].get("count") != 1:
        raise FullControlSpecError("FULL_ONLY_ROW_PROVES_NO_ADMITTED_EFFECT")
    _production_claim_conjunct(args)
    _capability_absence_conjunct(args)


#: The Run 1 owners of the parent overlay's rows. Declared so that generation
#: can refuse a Done Run 1 owner substituted for the accepted remaining owner,
#: which reads identically to a correct allocation in every other respect.
RUN1_OWNER_TASKS = frozenset(f"BGOW-001.{index:02d}" for index in range(1, 100))


def assert_accepted_full_owner(control_id: str, owning_task: str) -> None:
    if owning_task == FULL_ABSENCE_OWNER_TASK:
        return
    expected = FULL_CONTROL_PRIMARY_TASK.get(control_id)
    if expected is None:
        raise FullControlSpecError(
            f"FULL_CONTROL_HAS_NO_ACCEPTED_OWNER:{control_id}"
        )
    if owning_task != expected:
        if owning_task in RUN1_OWNER_TASKS:
            raise FullControlSpecError(
                f"FULL_CONTROL_OWNER_IS_A_DONE_RUN_1_TASK:{control_id}:{owning_task}"
            )
        raise FullControlSpecError(
            f"FULL_CONTROL_OWNER_IS_STALE_OR_MISMATCHED:{control_id}:{owning_task}"
        )


#: The literal declaration an accepted remaining task carries when it is the
#: SOURCE PRODUCER for a selected FULL control: it materialises that control's
#: required source slots from its own candidate's real behaviour. This is the
#: only place in the repository where a task says which control's sources it
#: produces, so it -- not ``FULL_CONTROL_PRIMARY_TASK`` -- is the authority the
#: ownership and ordering checks below are stated against.
_SOURCE_PRODUCER_DECLARATION = re.compile(
    r"For exactly these selected FULL controls - (?P<controls>[A-Z0-9,\s-]+?) - "
    r"this task materialises every required source slot from the candidate's "
    r"real behaviour, uses selector "
    r"task/(?P<selector_task>BGOW-001\.[0-9]{2,3})"
    r"/control/<lowercase-control-id>/oracle-v1"
)
_CONTROL_ID = re.compile(r"[A-Z]{3}-[0-9]{3}-C[0-9]{2}")
#: Both ledger forms: the campaign root ``BGOW-001`` and its leaves
#: ``BGOW-001.NN``. The root carries no leaf suffix and is still a node every
#: leaf may depend on.
_TASK_ID = re.compile(r"^BGOW-[0-9]{3}(?:\.[0-9]{2,3})?$")
_FRONTMATTER_ID = re.compile(r"^id:[^\S\n]*(?P<id>\S+)[^\S\n]*$", re.MULTILINE)
_FRONTMATTER_DEPENDENCIES = re.compile(
    r"^dependencies:[^\S\n]*\n(?P<body>(?:[ \t]+-[^\n]*\n)*)", re.MULTILINE
)


@dataclass(frozen=True)
class SourceProducerGraph:
    """The accepted outstanding task graph, read for two facts only.

    ``producers`` is who declares that it materialises a control's required
    source slots. ``ancestors`` is the TRANSITIVE closure of the committed
    ``dependencies:`` frontmatter -- actual dependency ancestry. Task IDs are
    identifiers, not an order: nothing here compares their numbers, because
    BGOW-001.89 running after BGOW-001.147 is a perfectly legal graph and only
    the edges say whether it does.
    """

    producers: Mapping[str, frozenset[str]]
    ancestors: Mapping[str, frozenset[str]]
    tasks: frozenset[str]


def _frontmatter(text: str) -> str:
    """The leading YAML block of a task file, or an empty string.

    Bounded on purpose. ``id:`` and ``dependencies:`` are read from the
    frontmatter ONLY, so a body line that happens to begin with either word
    cannot stand in for a declaration the frontmatter does not make -- which is
    the shape in which a "task has no id" refusal would otherwise be bypassed
    by prose.
    """
    if not text.startswith("---\n"):
        return ""
    end = text.find("\n---\n", 3)
    return "" if end < 0 else text[4 : end + 1]


def _transitive_ancestors(
    task: str, edges: Mapping[str, tuple[str, ...]]
) -> frozenset[str]:
    """Every task reachable from ``task`` by following ``dependencies:``.

    Iterative with a visited set, so a cycle in the committed graph terminates
    here instead of recursing until the interpreter gives up. A cycle is the
    ledger's problem to refuse, not something this reader should hide by
    hanging.
    """
    seen: set[str] = set()
    pending = list(edges.get(task, ()))
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(edges.get(current, ()))
    return frozenset(seen)


def source_producer_graph(repo: Path) -> SourceProducerGraph:
    """Read the accepted outstanding task graph from the committed ledger.

    Read-only, and deliberately narrow: task identity, ``dependencies:`` edges
    and the source-producer declaration quoted above. Nothing here is emitted
    into a generated artefact, so no generated byte depends on ledger state.
    """
    tasks_root = repo / "backlog" / "tasks"
    if not tasks_root.is_dir():
        raise FullControlSpecError(
            f"FULL_CONTROL_SOURCE_PRODUCER_GRAPH_IS_MISSING:{tasks_root}"
        )
    edges: dict[str, tuple[str, ...]] = {}
    producers: dict[str, set[str]] = {}
    for path in sorted(tasks_root.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        frontmatter = _frontmatter(text)
        identity = _FRONTMATTER_ID.search(frontmatter)
        if identity is None or not _TASK_ID.fullmatch(identity.group("id")):
            raise FullControlSpecError(
                f"FULL_CONTROL_SOURCE_PRODUCER_TASK_HAS_NO_ID:{path.name}"
            )
        task_id = identity.group("id")
        dependencies = _FRONTMATTER_DEPENDENCIES.search(frontmatter)
        edges[task_id] = (
            tuple(_task_ids(dependencies.group("body")))
            if dependencies is not None
            else ()
        )
        for match in _SOURCE_PRODUCER_DECLARATION.finditer(text):
            # The declaration must name its OWN selector. A block copied from
            # another task's criterion keeps that task's selector, and a
            # producer claim carrying somebody else's selector is not a claim
            # this generator will read as ownership.
            if match.group("selector_task") != task_id:
                raise FullControlSpecError(
                    "FULL_CONTROL_SOURCE_PRODUCER_SELECTOR_MISMATCH:"
                    f"{task_id}:{match.group('selector_task')}"
                )
            for control_id in _CONTROL_ID.findall(match.group("controls")):
                producers.setdefault(control_id, set()).add(task_id)
    if not producers:
        # Without this the guard degrades to "no producer is declared, so
        # nothing is checked" the first time the criterion is reworded, which
        # is the failure mode of every declaration-driven check.
        raise FullControlSpecError("FULL_CONTROL_SOURCE_PRODUCER_GRAPH_IS_EMPTY")
    return SourceProducerGraph(
        producers={
            control_id: frozenset(values)
            for control_id, values in sorted(producers.items())
        },
        ancestors={task: _transitive_ancestors(task, edges) for task in edges},
        tasks=frozenset(edges),
    )


def _task_ids(body: str) -> list[str]:
    found: list[str] = []
    for line in body.splitlines():
        candidate = line.strip().lstrip("-").strip().strip("'\"")
        if _TASK_ID.fullmatch(candidate):
            found.append(candidate)
    return found


def assert_owner_descends_from_source_producers(
    control_id: str, owning_task: str, graph: SourceProducerGraph
) -> None:
    """AC7/AC8: an owner may not precede a declared source producer.

    The ordering verdict is computed from real dependency ancestry and is
    reported BEFORE the allocation verdict, because those are two different
    defects and collapsing them would let the ordering check be satisfied by a
    table comparison that never looked at an edge. An owner that descends from
    the producer but is not the producer is misallocated, not misordered, and
    says so.
    """
    declared = graph.producers.get(control_id, frozenset())
    if owning_task == FULL_ABSENCE_OWNER_TASK:
        # An honest-absence row is asserted, not materialised. A feature task
        # claiming to produce its sources would mean the absence is being
        # evidenced by the very behaviour it denies.
        if declared:
            raise FullControlSpecError(
                "FULL_ABSENCE_CONTROL_HAS_A_DECLARED_SOURCE_PRODUCER:"
                f"{control_id}:{','.join(sorted(declared))}"
            )
        return
    if not declared:
        raise FullControlSpecError(
            f"FULL_CONTROL_HAS_NO_DECLARED_SOURCE_PRODUCER:{control_id}"
        )
    if owning_task not in graph.tasks:
        raise FullControlSpecError(
            f"FULL_CONTROL_OWNER_IS_NOT_IN_THE_TASK_GRAPH:{control_id}:{owning_task}"
        )
    reachable = graph.ancestors[owning_task]
    preceding = sorted(
        producer
        for producer in declared
        if producer != owning_task and producer not in reachable
    )
    if preceding:
        raise FullControlSpecError(
            "FULL_CONTROL_OWNER_PRECEDES_SOURCE_PRODUCER:"
            f"{control_id}:{owning_task}:{','.join(preceding)}"
        )
    if owning_task not in declared:
        raise FullControlSpecError(
            "FULL_CONTROL_OWNER_IS_NOT_A_DECLARED_SOURCE_PRODUCER:"
            f"{control_id}:{owning_task}:{','.join(sorted(declared))}"
        )


def full_only_wrong_behaviour_sources(
    spec: Mapping[str, Any], sources: Mapping[str, bytes], fault: str
) -> dict[str, bytes]:
    """Build the "route exists but its behaviour is wrong" negative capture.

    The route conjunct stays satisfied in every variant here. Only the admitted
    behaviour is wrong, which is the case that route existence alone would have
    let through.
    """
    import json

    def _jcs(value: Any) -> bytes:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    path = admitted_route_path(spec)
    mutated = dict(sources)
    admitted = json.loads(mutated[ADMITTED_OUTCOME_SLOT].decode("utf-8"))
    if fault == "WRONG_DECISION":
        admitted["decision"] = "BLOCK"
    elif fault == "WRONG_ROUTE":
        admitted["route_path"] = path + "/other"
    elif fault == "PARENT_PROFILE":
        admitted["profile_id"] = "onboarding-synthetic-v1"
    elif fault == "NO_ADMITTED_EFFECT":
        journal = json.loads(mutated["EFFECT_JOURNAL"].decode("utf-8"))
        journal["events"] = [
            event
            for event in journal.get("events", [])
            if event.get("event_type") != ADMITTED_EFFECT_EVENT_TYPE
        ]
        mutated["EFFECT_JOURNAL"] = _jcs(journal)
        return mutated
    else:
        raise FullControlSpecError(f"FULL_ONLY_UNKNOWN_BEHAVIOUR_FAULT:{fault}")
    mutated[ADMITTED_OUTCOME_SLOT] = _jcs(admitted)
    return mutated


FULL_ONLY_BEHAVIOUR_FAULTS = (
    "NO_ADMITTED_EFFECT",
    "PARENT_PROFILE",
    "WRONG_DECISION",
    "WRONG_ROUTE",
)

__all__ = [
    "ADMITTED_EFFECT_EVENT_TYPE",
    "ADMITTED_OUTCOME_SLOT",
    "FULL_ABSENCE_OWNER_TASK",
    "FULL_CONTROL_PRIMARY_TASK",
    "FULL_ONLY_BEHAVIOUR_FAULTS",
    "FullControlSpecError",
    "RUN1_OWNER_TASKS",
    "SourceProducerGraph",
    "admitted_route_path",
    "apply_full_only_definitions",
    "apply_selected_full_precondition",
    "assert_accepted_full_owner",
    "assert_full_only_predicate_closure",
    "assert_owner_descends_from_source_producers",
    "full_only_predicate",
    "full_only_wrong_behaviour_sources",
    "full_owning_task",
    "full_selector",
    "selected_full_precondition_leaves",
    "source_producer_graph",
]
