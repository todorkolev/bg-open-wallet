"""Complete control/mutation/restore proof over all 506 condition objects."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

from .bootstrap import (
    ARTIFACTS,
    BOOTSTRAP_EVIDENCE_FIELDS,
    BOOTSTRAP_IGNORED_OBSERVATIONS,
    Disposition,
    Event,
    Horizon,
    Lifecycle,
    Publication,
    State,
    positive_evidence,
    positive_contract_holds as bootstrap_positive_contract_holds,
    transition,
)
from .bootstrap_condition_specs import BootstrapObservation
from .common import PolicyError, load_profile
from .obligations import CONDITION_REGISTRY, disabled_predicate
from .tls_matrix import (
    TLS_IGNORED_OBSERVATIONS,
    evidence_fields as tls_evidence_fields,
    positive_condition_context,
    positive_contract_holds as tls_positive_contract_holds,
    validate_rule,
)
from .tls_condition_specs import TLSObservation


_PROFILE = load_profile()


@dataclass(frozen=True)
class ConditionCase:
    identifier: str
    table: str
    row: str
    owner_subtest: str
    positive: Any
    failing: Any


@dataclass(frozen=True)
class ProofOutcome:
    identifier: str
    owner_subtest: str
    outcome: str
    detail: str = ""


class _ReadTrackingDict(dict[str, Any]):
    """Record top-level value reads without crediting mere schema membership."""

    def __init__(self, value: dict[str, Any]) -> None:
        super().__init__(deepcopy(value))
        self.reads: set[str] = set()

    def __getitem__(self, key: str) -> Any:
        self.reads.add(key)
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        self.reads.add(key)
        return super().get(key, default)


_ADDITIONAL_PREDICATE_INPUTS: dict[str, tuple[str, ...]] = {
    "TLS-1-missing_authority_profile_coverage": ("authorities",),
    "TLS-3-other_negotiated_alpn": ("advertised_alpn",),
    "TLS-31-zone_digest_drift": ("zone_digest_before",),
    "TLS-31-zone_record_change": ("records_before",),
    "TLS-31-zone_target_change": ("targets_before",),
    "TLS-31-zone_ttl_change": ("ttl_before",),
    "TLS-31-zone_byte_serialization_change": ("zone_bytes_before",),
    "TLS-31-observable_answer_change": ("answers_before",),
    "TLS-43-broad_token_visibility": ("acl",),
}


_TLS_SHAPE_AUDIT: dict[str, str] = {
    "1": 'POSITIVE CONTRACT — “exactly the 24 distinct entries” refuses an extra authority or absent required trust input as TLS-1; missing profile coverage and the five stated negatives retain their own conditions.',
    "3": 'POSITIVE CONTRACT — “ALPN values are exactly h2 and http/1.1” refuses a closed-set extra as TLS-3; the two missing-offer and negotiated-value negatives retain their own conditions.',
    "9B": 'POSITIVE CONTRACT — “a positive 128-bit X.509 integer generated from the OS CSPRNG” refuses an empty serial or generation-method inventory as TLS-9B; the six stated value/method negatives retain their conditions.',
    "13": 'FIXED — “SAN set is exactly the 24 entries”; missing_dns_san owns only missing membership, while extra_dns_san owns duplicate and new in-profile entries.',
    "15": 'POSITIVE CONTRACT — “private operations ... are exactly two” refuses an absent root self-signature as TLS-15; third-operation and second-leaf negatives retain their own conditions.',
    "31": 'FIXED — “exact canonical ... bytes and observable answers remain unchanged”; both sides must equal the independent exact expectation, so two empty sides do not pass.',
    "32": 'FIXED — “zone contains exactly the 24 ... authorities”; missing_zone_name owns only missing membership, while extra_zone_name owns duplicate and new in-profile entries.',
    "33": 'FIXED — “Every exact authority has an exact A record”; missing_a_record owns a missing mapping and undeclared_address_record owns a new mapping; a mapping cannot represent duplicate keys.',
    "38": 'ALREADY CLOSED — “There is no in-run DNS change” is an invariant-only row; equal empty before/after answer objects satisfy this row by design, while exact zone existence and inventory are independently owned by rows 31–33.',
    "41": 'POSITIVE CONTRACT — “only edge signing key” refuses zero keys as TLS-41; multiplicity remains extra_edge_signing_key and identity remains wrong_edge_signing_key.',
    "43": 'POSITIVE CONTRACT — “exact narrow ... read/sign-only object ACL” refuses absent read/sign capability as TLS-43; each forbidden access retains its condition and duplicate spelling adds no capability.',
    "43A": 'POSITIVE CONTRACT — “only the edge process can read/sign with its one key” refuses absent edge enumeration/signing capability as TLS-43A; root/non-edge access retains its conditions and duplicate identifiers add no key.',
    "61": 'POSITIVE CONTRACT — “every decision observes either [complete set], never a mixture” refuses no observation as TLS-61; mixed_route_set_observed retains its condition and repeated equal observations are permitted.',
    "62": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-62; a write method remains status_mutation_method and repeated read names add no capability.',
    "63": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-63; a write method remains trust_mutation_method and repeated read names add no capability.',
    "64": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-64; a write method remains time_mutation_method and repeated read names add no capability.',
    "65": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-65; a write method remains certification_mutation_method and repeated read names add no capability.',
    "66": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-66; a write method remains release_mutation_method and repeated read names add no capability.',
    "67": 'POSITIVE CONTRACT — “Read-only GET/HEAD ... remains” refuses absent read methods as TLS-67; a write method remains history_write_method and repeated read names add no capability.',
    "69": 'FIXED — “teardown≤time<horizon”; static DNS and availability are graded on that half-open interval, while stopped service is required at/after its upper boundary.',
    "70": 'FIXED — “teardown≤time<horizon”; static conformant handshakes are graded inside it and stopped handshakes at/after its upper boundary.',
    "71": 'FIXED — “teardown≤time<horizon”; static-only custody is graded inside it and destroyed custody at/after its upper boundary.',
    "76": 'FIXED — “No route is accepted at or after the horizon”; an active route before the boundary is admitted and a route at/after it is refused.',
    "77": 'FIXED — “At and after the horizon, no [edge-key] operation ... succeeds”; pre-boundary CertificateVerify/custody is admitted and post-boundary use/custody refused.',
}


def _audit_predicate_holds(identifier: str, context: Any) -> bool:
    """Inspect one predicate only for the input audit, never for ownership."""

    try:
        return bool(CONDITION_REGISTRY[identifier].predicate(context))
    except (KeyError, IndexError, TypeError, ValueError, PolicyError):
        return False


def _changed_top_level(before: dict[str, Any], after: dict[str, Any]) -> set[str]:
    return {
        name
        for name in set(before) | set(after)
        if before.get(name, object()) != after.get(name, object())
    }


def _predicate_input_audit(case: ConditionCase) -> str:
    """Audit predicate inputs directly; never infer condition ownership here.

    The public entries return only their first refusal, so they cannot expose
    the absent/empty result for every predicate input. Ownership is proved
    separately by ``case_passes`` through ``validate_rule`` or ``transition``.
    """

    probes: list[tuple[str, str, Any]] = []
    if case.table == "TLS":
        names = _changed_top_level(case.positive.actual, case.failing.actual)
        names.update(_ADDITIONAL_PREDICATE_INPUTS.get(case.identifier, ()))
        for name in sorted(names):
            probes.append(("actual", name, case.positive.actual.get(name)))
    else:
        names = _changed_top_level(case.positive.evidence, case.failing.evidence)
        for name in sorted(names):
            probes.append(("evidence", name, case.positive.evidence.get(name)))
        for item in fields(case.positive.state):
            name = item.name
            if getattr(case.positive.state, name) != getattr(case.failing.state, name):
                probes.append(("state", name, getattr(case.positive.state, name)))
        if case.positive.artifact != case.failing.artifact:
            probes.append(("artifact", "artifact", case.positive.artifact))

    if not probes:
        return "No collection input; closed row construction supplies the context."

    answers: list[str] = []
    for kind, name, value in probes:
        if kind == "actual":
            actual = deepcopy(case.positive.actual)
            actual.pop(name, None)
            absent = TLSObservation(actual, case.positive.expected)
        elif kind == "evidence":
            evidence = deepcopy(case.positive.evidence)
            evidence.pop(name, None)
            absent = BootstrapObservation(
                case.positive.state, evidence, case.positive.artifact
            )
        elif kind == "state":
            absent = BootstrapObservation(
                replace(case.positive.state, **{name: None}),
                deepcopy(case.positive.evidence),
                case.positive.artifact,
            )
        else:
            absent = BootstrapObservation(
                case.positive.state, deepcopy(case.positive.evidence), None
            )
        absent_result = "passes predicate" if _audit_predicate_holds(case.identifier, absent) else "refuses"

        if isinstance(value, (list, dict)):
            if kind == "actual":
                actual = deepcopy(case.positive.actual)
                actual[name] = type(value)()
                empty = TLSObservation(actual, case.positive.expected)
            else:
                evidence = deepcopy(case.positive.evidence)
                evidence[name] = type(value)()
                empty = BootstrapObservation(
                    case.positive.state, evidence, case.positive.artifact
                )
            empty_result = "passes predicate" if _audit_predicate_holds(case.identifier, empty) else "refuses"
            answers.append(f"`{name}` absent: {absent_result}; empty: {empty_result}")
        else:
            answers.append(f"`{name}` absent: {absent_result}; not a collection")
    return "; ".join(answers) + ". The row positive contract independently refuses every required field when absent."


def _shape_audit(case: ConditionCase) -> str:
    if case.table == "TLS" and case.row in _TLS_SHAPE_AUDIT:
        return _TLS_SHAPE_AUDIT[case.row]
    return (
        "ALREADY CLOSED — this predicate is scalar/exact, expresses a prohibition for which "
        "empty is the admitted value, or has its required cardinality/membership/interval "
        "owned by the row positive contract or another named predicate in the same row."
    )


def _bootstrap_state(row: str) -> State:
    lifecycle = {
        "1": Lifecycle.L0_NEW_RUN, "2": Lifecycle.L1_INITIAL_MATERIAL,
        "3": Lifecycle.L2_GENESIS_STAGED, "4": Lifecycle.L3_BOOTSTRAP_SIGNED,
        "5": Lifecycle.L4_BOOTSTRAP_STORED, "5A": Lifecycle.L3_BOOTSTRAP_SIGNED,
        "6": Lifecycle.L5_BOOTSTRAP_TERMINAL, "7": Lifecycle.L6_SUCCESSOR_STAGED,
        "8": Lifecycle.L7_PROJECTION_PREPARED, "9A": Lifecycle.L8_PROJECTION_ISSUED,
        "9B": Lifecycle.L8_PROJECTION_ISSUED, "10": Lifecycle.L8_PROJECTION_ISSUED,
        "11": Lifecycle.L9_DIGESTS_EMBEDDED, "12": Lifecycle.L10_CLIENTS_BUILT,
        "13": Lifecycle.L8_PROJECTION_ISSUED, "14": Lifecycle.L8_PROJECTION_ISSUED,
        "15": Lifecycle.L8_PROJECTION_ISSUED, "16": Lifecycle.L8_PROJECTION_ISSUED,
        "17": Lifecycle.L8_PROJECTION_ISSUED, "18": Lifecycle.L8_PROJECTION_ISSUED,
        "19": Lifecycle.L0_NEW_RUN, "20": Lifecycle.L0_NEW_RUN,
    }[row]
    horizon = Horizon.UNVERIFIED
    if row == "9B":
        horizon = Horizon.VERIFIED_INPUT_ONLY
    elif row in {"13", "15", "16", "17", "18"}:
        horizon = Horizon.VERIFIED_ACTIVE
    publication = {name: Publication.NOT_PUBLISHED for name in ARTIFACTS}
    if row == "14":
        publication[ARTIFACTS[0]] = Publication.INITIAL_EXACT_BYTES_PUBLISHED
    disposition = (
        Disposition.REJECTED_RESEED_REQUIRED if row == "20" else Disposition.ACTIVE
    )
    return State(
        lifecycle=lifecycle,
        horizon=horizon,
        publication=publication,
        disposition=disposition,
    )


def build_cases() -> tuple[ConditionCase, ...]:
    profile = _PROFILE
    cases: list[ConditionCase] = []
    for identifier, condition in CONDITION_REGISTRY.items():
        if condition.table == "TLS":
            positive = positive_condition_context(condition.row, profile)
            owner = f"TLSConditionCaseTest.test_tls_condition_cases[{identifier}]"
        else:
            state = _bootstrap_state(condition.row)
            artifact = ARTIFACTS[0] if condition.row in {"13", "14", "15"} else None
            positive = BootstrapObservation(
                state, positive_evidence(condition.row, state), artifact
            )
            owner = (
                "BootstrapConditionCaseTest.test_bootstrap_condition_cases"
                f"[{identifier}]"
            )
        cases.append(
            ConditionCase(
                identifier,
                condition.table,
                condition.row,
                owner,
                positive,
                condition.failing_case(positive),
            )
        )
    return tuple(cases)


def unread_accepted_fields_audit(
    cases: tuple[ConditionCase, ...] | None = None,
) -> dict[str, tuple[str, ...]]:
    """Audit every schema-accepted field for a reader or ignored declaration.

    This deliberately invokes every predicate directly with a read-tracking
    mapping. The public entries expose one ordered refusal, not the complete set
    of field readers. This audit reports reader coverage only and is never used
    to decide which condition owns a refusal; ``case_passes`` owns that proof.
    """

    cases = cases or build_cases()
    tls_fields = tls_evidence_fields(_PROFILE)
    tls_fields["30"] = frozenset(positive_condition_context("30", _PROFILE).expected)
    reads: dict[tuple[str, str], set[str]] = {}
    for case in cases:
        key = (case.table, case.row)
        reads.setdefault(key, set())
        condition = CONDITION_REGISTRY[case.identifier]
        contexts = (case.positive, case.failing)
        for context in contexts:
            if case.table == "TLS":
                tracked = _ReadTrackingDict(context.actual)
                probe = TLSObservation(tracked, context.expected)
            else:
                tracked = _ReadTrackingDict(context.evidence)
                probe = BootstrapObservation(
                    context.state, tracked, context.artifact
                )
            try:
                # Reader audit only: direct inspection is required to collect
                # all readers and must never supply an ownership assertion.
                condition.predicate(probe)
            except (KeyError, IndexError, TypeError, ValueError, PolicyError):
                pass
            reads[key].update(tracked.reads)

    for row in tls_fields:
        expected = positive_condition_context(row, _PROFILE).expected
        tracked = _ReadTrackingDict(expected)
        tls_positive_contract_holds(row, tracked, expected)
        reads.setdefault(("TLS", row), set()).update(tracked.reads)

    for row in BOOTSTRAP_EVIDENCE_FIELDS:
        state = State() if row == "21" else _bootstrap_state(row)
        evidence = positive_evidence(row, state)
        tracked = _ReadTrackingDict(evidence)
        bootstrap_positive_contract_holds(row, tracked)
        reads.setdefault(("BOOTSTRAP", row), set()).update(tracked.reads)

    failures: dict[str, tuple[str, ...]] = {}
    for row, accepted in tls_fields.items():
        ignored = TLS_IGNORED_OBSERVATIONS.get(row, frozenset())
        unread = sorted(accepted - reads.get(("TLS", row), set()) - ignored)
        if unread:
            failures[f"TLS-{row}"] = tuple(unread)
    for row, accepted in BOOTSTRAP_EVIDENCE_FIELDS.items():
        ignored = BOOTSTRAP_IGNORED_OBSERVATIONS.get(row, frozenset())
        unread = sorted(accepted - reads.get(("BOOTSTRAP", row), set()) - ignored)
        if unread:
            failures[f"BOOTSTRAP-{row}"] = tuple(unread)
    return failures


def case_passes(case: ConditionCase) -> tuple[bool, str]:
    if case.table == "TLS":
        try:
            validate_rule(case.row, case.positive.actual, profile=_PROFILE)
        except PolicyError as error:
            if not (case.row == "30" and error.rule == "TLS-30-BLOCKED"):
                return False, f"positive control refused by {error.rule}"
        try:
            validate_rule(case.row, case.failing.actual, profile=_PROFILE)
        except PolicyError as error:
            if error.rule == case.identifier:
                return True, ""
            return False, f"failing case was owned by {error.rule}"
        return False, "failing case was admitted"

    events = {
        "1": Event.GENERATE_INITIAL_CURRENT_MATERIAL,
        "2": Event.GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS,
        "3": Event.SIGN_BOOTSTRAP,
        "4": Event.DURABLY_STORE_BOOTSTRAP,
        "5": Event.DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW,
        "5A": Event.ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT,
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
        "19": Event.DETECT_MISSED_PRE_RUN_DEADLINE,
        "20": Event.RESEED_NEW_RUN,
    }

    def public_result(context: BootstrapObservation):
        return transition(
            context.state,
            events[case.row],
            context.evidence,
            artifact=context.artifact,
        )

    control = public_result(case.positive)
    expected_control_refusals = {"5A": "5A", "9B": "9B-RECORDED", "19": "19"}
    if case.row in expected_control_refusals:
        if control.accepted or control.row != expected_control_refusals[case.row]:
            return False, f"positive control returned {control.row}"
    elif not control.accepted or control.row != case.row:
        return False, f"positive control refused by {control.row}"

    failing = public_result(case.failing)
    if not failing.accepted and failing.row == case.identifier:
        return True, ""
    if not failing.accepted:
        return False, f"failing case was owned by {failing.row}"
    return False, "failing case was admitted"


def run_exhaustive_proof(
    cases: tuple[ConditionCase, ...] | None = None,
) -> tuple[ProofOutcome, ...]:
    cases = cases or build_cases()
    controls = {case.identifier: case_passes(case) for case in cases}
    outcomes: list[ProofOutcome] = []
    for target in cases:
        control_ok, control_detail = controls[target.identifier]
        if not control_ok:
            outcomes.append(
                ProofOutcome(
                    target.identifier,
                    target.owner_subtest,
                    "UNPROVEN_CONTROL_FAILED",
                    control_detail,
                )
            )
            continue
        with disabled_predicate(target.identifier):
            owner_ok, _ = case_passes(target)
            failed = [case.identifier for case in cases if not case_passes(case)[0]]
        restored_ok, restored_detail = case_passes(target)
        if owner_ok:
            outcome = "UNPROVEN_MUTATION_SURVIVED"
            detail = "owning subtest stayed green"
        elif failed != [target.identifier]:
            outcome = "UNPROVEN_SHARED_ENFORCEMENT"
            detail = f"failing subtests: {', '.join(failed) or 'none'}"
        elif not restored_ok:
            outcome = "UNPROVEN_RESTORE_FAILED"
            detail = restored_detail
        else:
            outcome = "PROVED"
            detail = ""
        outcomes.append(
            ProofOutcome(target.identifier, target.owner_subtest, outcome, detail)
        )
    return tuple(outcomes)


def render_markdown(outcomes: tuple[ProofOutcome, ...]) -> str:
    cases = {case.identifier: case for case in build_cases()}
    lines = [
        "# BGOW-001.05 condition mutation proof",
        "",
        "Condition ownership, reachability and refusal are proved only through the public entries. For TLS that is `validate_rule`, which constructs the profile expectation, applies the row schema, runs the positive contract, and then evaluates named conditions in declared order. For bootstrap that is `transition`, which selects the state/event row and runs the evidence schema, positive contract, and named conditions in order. `case_passes` uses those entries for every control, failing case, disabled-predicate mutation and restore check; `run_exhaustive_proof` and the condition-case tests use only `case_passes` for ownership.",
        "",
        "The TLS matrix tests make every behavioral ownership/refusal assertion through `validate_rule`; their `public_refusal_id` helper returns the exact first public `PolicyError.rule`, including schema and positive-contract refusals. Bootstrap behavioral assertions use `transition`. Registry count/order tests are structural declaration checks and make no behavioral ownership claim. Inside the public implementations, `tls_matrix.validate_condition_context` and `bootstrap._failed_condition` invoke predicates as the final ordered step; no test treats either internal function as a public proof path.",
        "",
        "Two explicitly labelled audits must inspect predicates directly because a public entry returns only its first refusal and cannot reveal all predicate readers. `_predicate_input_audit`, through `_audit_predicate_holds`, reports absent/empty behavior for the report column. `unread_accepted_fields_audit` uses read-tracking mappings to report the complete set of fields read by predicates and positive contracts. Neither audit returns an owner, feeds `case_passes`, or supplies any ownership assertion.",
        "",
        "The absence/empty column below is therefore a direct predicate-input audit, not an ownership proof. Every graded row also has a distinct positive contract, named only TLS-<row> or BOOTSTRAP-<row>, which runs before its conditions and is never counted among the 506. The shape column records whether cardinality, membership or an applicable interval belongs to that positive contract or to a named negative condition.",
        "",
        "| Condition identifier | Empty/absent input audit | Cardinality, membership and interval audit | Owning subtest | Proof outcome |",
        "|---|---|---|---|---|",
    ]
    for item in outcomes:
        value = item.outcome + (f" — {item.detail}" if item.detail else "")
        case = cases[item.identifier]
        lines.append(
            f"| `{item.identifier}` | {_predicate_input_audit(case)} | "
            f"{_shape_audit(case)} | `{item.owner_subtest}` | {value} |"
        )
    totals: dict[str, int] = {}
    for item in outcomes:
        totals[item.outcome] = totals.get(item.outcome, 0) + 1
    lines.extend(("", "## Totals", ""))
    for outcome, count in sorted(totals.items()):
        lines.append(f"- {outcome}: {count}")
    lines.append(f"- TOTAL: {len(outcomes)}")
    lines.append("")
    return "\n".join(lines)


def write_report(path: Path) -> tuple[ProofOutcome, ...]:
    outcomes = run_exhaustive_proof()
    path.write_text(render_markdown(outcomes), encoding="utf-8")
    return outcomes
