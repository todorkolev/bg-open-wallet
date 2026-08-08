"""Mutation proofs for materialised, deferred, and boundary enforcements."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Callable

import yaml

from .artifacts import (
    ArtifactImage,
    RANGE_BOUNDARY_ARTEFACTS,
    SCRATCH_ROOT,
    identical_byte_cases,
    mutate_condition,
    remove_materialisation,
    template_image,
    write_image,
)
from .policy import (
    CONDITION_REGISTRY,
    PIN_CONDITION_REGISTRY,
    Decision,
    admit_active_runtime,
    disabled_boundary_enforcement,
    disabled_canon_source_enforcement,
    disabled_deferral_enforcement,
    disabled_pin_predicate,
    disabled_predicate,
    disabled_runtime_enforcement,
    evaluate,
    evaluate_component_definitions,
    evaluate_deferrals,
    iam_pin_status_from_lock,
)


@dataclass(frozen=True)
class Case:
    identifier: str
    range_id: str
    control: ArtifactImage
    failing: ArtifactImage


@dataclass(frozen=True)
class Outcome:
    identifier: str
    result: str
    detail: str = ""


@dataclass(frozen=True)
class PinCase:
    identifier: str
    control: ArtifactImage
    failing: ArtifactImage


@dataclass(frozen=True)
class BoundaryCase:
    identifier: str
    range_id: str | None
    control: ArtifactImage
    failing: ArtifactImage | object


@dataclass(frozen=True)
class CanonSourceCase:
    identifier: str
    control: dict[str, Any]
    failing: dict[str, Any]


@dataclass(frozen=True)
class DeferralCase:
    identifier: str
    control: list[dict[str, Any]]
    failing: list[dict[str, Any]]


def build_cases() -> tuple[Case, ...]:
    control = template_image()
    cases: list[Case] = []
    for condition in CONDITION_REGISTRY.values():
        if condition.status != "OBSERVED":
            continue
        failing = control.clone()
        mutate_condition(failing, condition.identifier)
        cases.append(Case(condition.identifier, condition.range_id, control, failing))
    return tuple(cases)


def identical_bytes_errors(cases: tuple[Case, ...] | None = None) -> tuple[str, ...]:
    cases = build_cases() if cases is None else cases
    return tuple(case.identifier for case in cases if identical_byte_cases(case.control, case.failing))


def _case_roots(identifier: str) -> tuple[Path, Path]:
    stem = identifier.lower().replace("iam-", "", 1).replace("_", "-")
    base = SCRATCH_ROOT / "iam-attempt-15-cases" / stem
    return base / "control", base / "failing"


def case_passes(case: Case) -> tuple[bool, str]:
    control_root, failing_root = _case_roots(case.identifier)
    try:
        write_image(case.control, control_root)
        control = evaluate(case.range_id, control_root)
        if not control.accepted:
            return False, f"control refused by {control.refusal_id}"
        write_image(case.failing, failing_root)
        failing = evaluate(case.range_id, failing_root)
        if failing.accepted:
            return False, "isolated failing artefact was admitted"
        if failing.refusal_id != case.identifier:
            return False, f"isolated failing artefact owned by {failing.refusal_id}"
        return True, ""
    finally:
        remove_materialisation(control_root)
        remove_materialisation(failing_root)


def build_pin_cases() -> tuple[PinCase, ...]:
    control = template_image()
    failing = control.clone()
    compose = yaml.safe_load(failing.files["rendered-compose.yaml"])
    service = next(
        service for service in compose["services"].values()
        if str(service.get("image", "")).split(":", 1)[0] == "quay.io/keycloak/keycloak"
    )
    service["image"] = "quay.io/keycloak/keycloak:9.9.9-fabricated"
    failing.files["rendered-compose.yaml"] = yaml.safe_dump(compose, sort_keys=False).encode()
    return (PinCase("IAM-PIN-KEYCLOAK-COMPOSE-IMAGE", control, failing),)


def pin_case_passes(case: PinCase) -> tuple[bool, str]:
    control_root, failing_root = _case_roots(case.identifier)
    try:
        write_image(case.control, control_root)
        control = evaluate_component_definitions(control_root)
        if not control.accepted:
            return False, f"control refused by {control.refusal_id}"
        write_image(case.failing, failing_root)
        failing = evaluate_component_definitions(failing_root)
        if failing.accepted:
            return False, "fabricated Keycloak version was admitted"
        if failing.refusal_id != case.identifier:
            return False, f"fabricated version owned by {failing.refusal_id}"
        return True, ""
    finally:
        remove_materialisation(control_root)
        remove_materialisation(failing_root)


def _encode_structured(artefact: str, value: Any) -> bytes:
    if artefact.endswith((".yaml", ".yml")):
        return yaml.safe_dump(value, sort_keys=False).encode()
    if artefact.endswith(".jsonl"):
        return b"\n".join(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() for row in value) + b"\n"
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _decode_structured(artefact: str, payload: bytes) -> Any:
    if artefact.endswith((".yaml", ".yml")):
        return yaml.safe_load(payload)
    if artefact.endswith(".jsonl"):
        return [json.loads(line) for line in payload.decode().splitlines()]
    return json.loads(payload)


def build_boundary_cases() -> tuple[BoundaryCase, ...]:
    control = template_image()
    cases: list[BoundaryCase] = []
    for range_id in (str(item) for item in range(1, 14)):
        artefact = RANGE_BOUNDARY_ARTEFACTS[range_id]
        malformed = control.clone()
        malformed.files[artefact] = b"[]\n"
        missing = control.clone()
        missing.files.pop(artefact)
        cases.extend(
            (
                BoundaryCase(f"IAM-{range_id}-SCHEMA-TYPE", range_id, control, malformed),
                BoundaryCase(f"IAM-{range_id}-POSITIVE", range_id, control, missing),
            )
        )
    cases.extend(
        (
            BoundaryCase("IAM-SCHEMA-RANGE", "99", control, control),
            BoundaryCase("IAM-PIN-SCHEMA-TYPE", None, control, object()),
            BoundaryCase("IAM-PIN-SCHEMA-COMPONENTS", None, control, _component_mutation(control, "missing-controller")),
            BoundaryCase("IAM-PIN-KEYCLOAK-SCHEMA", None, control, _component_mutation(control, "bad-controller")),
            BoundaryCase("IAM-PIN-SPIRE-SCHEMA", None, control, _component_mutation(control, "spire")),
            BoundaryCase("IAM-PIN-APACHE_GUACAMOLE-SCHEMA", None, control, _component_mutation(control, "guacamole")),
            BoundaryCase("IAM-UNIVERSAL-PRIVILEGE-ABSENT", "13", control, _universal_privilege_mutation(control)),
        )
    )
    return tuple(cases)


def _component_mutation(control: ArtifactImage, mutation: str) -> ArtifactImage:
    failing = control.clone()
    compose = yaml.safe_load(failing.files["rendered-compose.yaml"])
    if mutation == "missing-controller":
        key = next(key for key, service in compose["services"].items() if service.get("image") == "quay.io/keycloak/keycloak:26.6.2")
        compose["services"].pop(key)
    elif mutation == "bad-controller":
        service = next(service for service in compose["services"].values() if service.get("image") == "quay.io/keycloak/keycloak:26.6.2")
        service["read_only"] = False
    else:
        image = "ghcr.io/spiffe/spire-server" if mutation == "spire" else "guacamole/guacamole"
        service = next(service for service in compose["services"].values() if service.get("image") == image)
        service["read_only"] = False
    failing.files["rendered-compose.yaml"] = yaml.safe_dump(compose, sort_keys=False).encode()
    return failing


def _universal_privilege_mutation(control: ArtifactImage) -> ArtifactImage:
    failing = control.clone()
    realm = json.loads(failing.files["keycloak-realm.json"])
    realm["roles"]["realm"].append({
        "name": "ROOT",
        "composite": True,
        "composites": {
            "realm": [
                "MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR",
                "WITNESS_RELEASE_OPERATOR_ADMIN",
                "WITNESS_INDEPENDENT_REVIEW_ADMIN",
                "WITNESS_AUDIT_ADMIN",
            ]
        },
    })
    failing.files["keycloak-realm.json"] = (json.dumps(realm, indent=2) + "\n").encode()
    return failing


def boundary_case_passes(case: BoundaryCase) -> tuple[bool, str]:
    control_root, failing_root = _case_roots(case.identifier)
    try:
        if case.identifier == "IAM-SCHEMA-RANGE":
            failing = evaluate("99", failing_root)
        elif case.identifier == "IAM-PIN-SCHEMA-TYPE":
            failing = evaluate_component_definitions(case.failing)  # type: ignore[arg-type]
        elif case.range_id is None:
            write_image(case.control, control_root)
            control = evaluate_component_definitions(control_root)
            if not control.accepted:
                return False, f"control refused by {control.refusal_id}"
            assert isinstance(case.failing, ArtifactImage)
            write_image(case.failing, failing_root)
            failing = evaluate_component_definitions(failing_root)
        else:
            write_image(case.control, control_root)
            control = evaluate(case.range_id, control_root)
            if not control.accepted:
                return False, f"control refused by {control.refusal_id}"
            assert isinstance(case.failing, ArtifactImage)
            write_image(case.failing, failing_root)
            failing = evaluate(case.range_id, failing_root)
        if failing.accepted:
            return False, "isolated malformed input was admitted"
        if failing.refusal_id != case.identifier:
            return False, f"isolated malformed input owned by {failing.refusal_id}"
        return True, ""
    finally:
        remove_materialisation(control_root)
        remove_materialisation(failing_root)


def build_canon_source_cases() -> tuple[CanonSourceCase, ...]:
    control = {"technology_product": [{"id": "iam-secrets-and-keys", "selection": "Keycloak, SPIRE, Apache Guacamole, OpenBao", "exact_pin_status": "PENDING"}]}
    duplicate = deepcopy(control)
    duplicate["technology_product"].append(deepcopy(duplicate["technology_product"][0]))
    no_spire = deepcopy(control)
    no_spire["technology_product"][0]["selection"] = "Keycloak, Apache Guacamole, OpenBao"
    no_guacamole = deepcopy(control)
    no_guacamole["technology_product"][0]["selection"] = "Keycloak, SPIRE, OpenBao"
    no_status = deepcopy(control)
    no_status["technology_product"][0].pop("exact_pin_status")
    return (
        CanonSourceCase("IAM-PIN-CANON-ROW-EXACTLY-ONCE", control, duplicate),
        CanonSourceCase("IAM-PIN-CANON-SPIRE-SELECTION", control, no_spire),
        CanonSourceCase("IAM-PIN-CANON-GUACAMOLE-SELECTION", control, no_guacamole),
        CanonSourceCase("IAM-PIN-CANON-STATUS-TYPE", control, no_status),
    )


def canon_source_case_passes(case: CanonSourceCase) -> tuple[bool, str]:
    try:
        if iam_pin_status_from_lock(case.control) != "PENDING":
            return False, "control did not resolve canonical PENDING state"
    except ValueError as exc:
        return False, f"control refused: {exc}"
    try:
        iam_pin_status_from_lock(case.failing)
    except ValueError:
        return True, ""
    return False, "isolated malformed canonical source was admitted"


def build_deferral_cases() -> tuple[DeferralCase, ...]:
    path = Path(__file__).resolve().parents[1] / "fixtures/materialized/deferred-conditions.json"
    control = json.loads(path.read_text(encoding="utf-8"))["conditions"]
    cases: list[DeferralCase] = []
    for row in control:
        failing = deepcopy(control)
        next(item for item in failing if item["condition"] == row["condition"])["owner"] = ""
        cases.append(DeferralCase(row["condition"], control, failing))
    return tuple(cases)


def deferral_case_passes(case: DeferralCase) -> tuple[bool, str]:
    control = evaluate_deferrals(case.control)
    if not control.accepted:
        return False, f"control refused by {control.refusal_id}"
    failing = evaluate_deferrals(case.failing)
    if failing.accepted:
        return False, "ownerless deferral was admitted"
    if failing.refusal_id != case.identifier:
        return False, f"ownerless deferral owned by {failing.refusal_id}"
    return True, ""


def _prove(
    identifier: str,
    case_check: Callable[[], tuple[bool, str]],
    disable: Callable[[], Any],
) -> Outcome:
    control_ok, detail = case_check()
    if not control_ok:
        return Outcome(identifier, "UNPROVEN_CONTROL_FAILED", detail)
    with disable():
        mutated_ok, _ = case_check()
    restored_ok, restored_detail = case_check()
    if mutated_ok:
        return Outcome(identifier, "UNPROVEN_MUTATION_SURVIVED", "owning case stayed green")
    if not restored_ok:
        return Outcome(identifier, "UNPROVEN_RESTORE_FAILED", restored_detail)
    return Outcome(identifier, "PROVED")


def run_exhaustive_proof(
    cases: tuple[Case, ...] | None = None,
    *,
    decision_entry: Callable[[str, Path], Any] = evaluate,
) -> tuple[Outcome, ...]:
    cases = build_cases() if cases is None else cases
    if decision_entry is not evaluate:
        outcomes: list[Outcome] = []
        for case in cases:
            _, root = _case_roots(case.identifier)
            try:
                write_image(case.failing, root)
                result = decision_entry(case.range_id, root)
                outcomes.append(Outcome(case.identifier, "UNPROVEN_MUTATION_SURVIVED" if getattr(result, "accepted", False) else "PROVED"))
            finally:
                remove_materialisation(root)
        return tuple(outcomes)
    return tuple(
        _prove(case.identifier, lambda case=case: case_passes(case), lambda case=case: disabled_predicate(case.identifier))
        for case in cases
    )


def run_deferred_proof() -> tuple[Outcome, ...]:
    return tuple(
        _prove(case.identifier, lambda case=case: deferral_case_passes(case), lambda case=case: disabled_deferral_enforcement(case.identifier))
        for case in build_deferral_cases()
    )


def runtime_admission_case_passes() -> tuple[bool, str]:
    decision = admit_active_runtime(object())
    if decision.accepted:
        return False, "untyped caller was admitted without the real OPS-KEYS broker"
    return (decision.refusal_id == "IAM-ACTIVE-OPS-KEYS-ABSENT", str(decision.refusal_id))


def run_uncounted_enforcement_proof() -> tuple[Outcome, ...]:
    outcomes: list[Outcome] = []
    for case in build_pin_cases():
        outcomes.append(_prove(case.identifier, lambda case=case: pin_case_passes(case), lambda case=case: disabled_pin_predicate(case.identifier)))
    for case in build_boundary_cases():
        outcomes.append(_prove(case.identifier, lambda case=case: boundary_case_passes(case), lambda case=case: disabled_boundary_enforcement(case.identifier)))
    for case in build_canon_source_cases():
        outcomes.append(_prove(case.identifier, lambda case=case: canon_source_case_passes(case), lambda case=case: disabled_canon_source_enforcement(case.identifier)))
    identifier = "IAM-ACTIVE-OPS-KEYS-ABSENT"
    outcomes.append(_prove(identifier, runtime_admission_case_passes, lambda: disabled_runtime_enforcement(identifier)))
    return tuple(outcomes)
