#!/usr/bin/env python3
"""Compile a deterministic release-scope closure from a normalized snapshot.

The compiler is intentionally independent from ``automation``.  It accepts the
normalized schema-version 2 catalog surface emitted by the specification
bridge and returns a content-addressed obligation set.  It never invents an
atomic control or resolves a conditional release-profile row on behalf of a
human owner.

Catalog collections may be represented as arrays or as ID-keyed objects.  This
keeps the consumer stable while the JSON representation is finalized, without
weakening required-field or referential-integrity checks.
"""

from __future__ import annotations

import argparse
from functools import lru_cache
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIRECTORY = ROOT / "tools"
if str(TOOLS_DIRECTORY) not in sys.path:
    # Direct script execution otherwise exposes only ``tools/spec_bridge``.
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import json_schema as checked_json_schema  # noqa: E402


SNAPSHOT_DIRECTORY = ROOT / "backlog/snapshots"
SCOPE_DIRECTORY = ROOT / "backlog/scopes"
SNAPSHOT_SCHEMA_PATH = ROOT / "backlog/schemas/spec-snapshot.schema.json"
RELEASE_SCOPE_SCHEMA_PATH = ROOT / "backlog/schemas/release-scope.schema.json"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CAPABILITY_RE = re.compile(r"^CAP-[0-9]{3}$")
CONTROL_RE = re.compile(
    r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2,3}$"
)
ACCEPTANCE_RE = re.compile(r"^ACC-[0-9]{3}$")
CONTRACT_RE = re.compile(r"^CTR-[0-9]{3}$")
REQUIREMENT_RE = re.compile(
    r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}$"
)
QUESTION_RE = re.compile(r"^Q-[0-9]{2}$")
DECISION_RE = re.compile(r"^DEC-[0-9]{3}$")
GATE_RE = re.compile(r"^(?:DOR|DOD)-[0-9]{3}$")

IMPLEMENT_CONTROL = "IMPLEMENT_CONTROL"
VERIFY_ACCEPTANCE = "VERIFY_ACCEPTANCE"
ENFORCE_DISABLED = "ENFORCE_DISABLED"
WHOLE_RELEASE_GATE = "WHOLE_RELEASE_GATE"
OBLIGATION_KINDS = {
    IMPLEMENT_CONTROL,
    VERIFY_ACCEPTANCE,
    ENFORCE_DISABLED,
    WHOLE_RELEASE_GATE,
}

READY_CONTROL_STATES = {
    "PLANNED",
    "IMPLEMENTED",
    "VERIFIED",
    "COMPLIANT",
    "DEVIATION",
}
ACCEPTED_DISPOSITIONS = {"IMPLEMENT", "ENFORCE_DISABLED"}
UNRESOLVED_DISPOSITIONS = {"CONDITIONAL", "PENDING", "UNRESOLVED"}


def canonical_json(value: object) -> str:
    """Return the canonical JSON encoding used for all scope digests."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _unique_strings(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    if not all(isinstance(item, str) and item for item in value):
        return None
    if len(value) != len(set(value)):
        return None
    return sorted(value)


def _catalog_rows(raw: object, label: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize an array or ID-keyed object to sorted catalog rows."""

    errors: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    if isinstance(raw, list):
        values: Iterable[object] = raw
        keyed = False
    elif isinstance(raw, Mapping):
        values = raw.items()
        keyed = True
    else:
        return [], [
            _blocker(
                "CATALOG_SHAPE_INVALID",
                f"catalogs.{label}",
                f"{label} must be an array or an ID-keyed object",
            )
        ]

    for index, value in enumerate(values):
        key: object | None = None
        item: object
        if keyed:
            key, item = value  # type: ignore[misc]
        else:
            item = value
        if isinstance(item, str):
            row: dict[str, Any] = {"id": item}
        elif isinstance(item, Mapping):
            row = dict(item)
        else:
            errors.append(
                _blocker(
                    "CATALOG_ROW_INVALID",
                    f"catalogs.{label}[{index}]",
                    "catalog row must be an object or an identifier string",
                )
            )
            continue
        if keyed:
            if not isinstance(key, str) or not key:
                errors.append(
                    _blocker(
                        "CATALOG_KEY_INVALID",
                        f"catalogs.{label}[{index}]",
                        "catalog key must be a non-empty string",
                    )
                )
                continue
            if "id" in row and row["id"] != key:
                errors.append(
                    _blocker(
                        "CATALOG_ID_MISMATCH",
                        f"catalogs.{label}.{key}",
                        f"object id {row['id']!r} differs from catalog key",
                    )
                )
                continue
            row.setdefault("id", key)
        rows.append(row)

    identifiers = [row.get("id") for row in rows]
    valid_ids = [identifier for identifier in identifiers if isinstance(identifier, str)]
    duplicate_ids = sorted({identifier for identifier in valid_ids if valid_ids.count(identifier) > 1})
    if duplicate_ids:
        errors.append(
            _blocker(
                "CATALOG_IDS_DUPLICATE",
                f"catalogs.{label}",
                "duplicate IDs: " + ", ".join(duplicate_ids),
            )
        )
    return sorted(rows, key=lambda row: str(row.get("id", ""))), errors


def _blocker(code: str, scope: str, detail: str, ids: Iterable[str] = ()) -> dict[str, Any]:
    result = {"code": code, "scope": scope, "detail": detail}
    normalized_ids = sorted(set(ids))
    if normalized_ids:
        result["ids"] = normalized_ids
    return result


def _snapshot_blockers(value: object) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        return [_blocker("SNAPSHOT_BLOCKERS_INVALID", "snapshot.blockers", "blockers must be an array")]
    blockers: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if isinstance(item, str) and item:
            blockers.append(_blocker("SNAPSHOT_BLOCKER", "snapshot", item))
            continue
        if not isinstance(item, Mapping):
            blockers.append(
                _blocker(
                    "SNAPSHOT_BLOCKER_INVALID",
                    f"snapshot.blockers[{index}]",
                    "blocker must be an object or non-empty string",
                )
            )
            continue
        code = item.get("code")
        scope = item.get("scope", "snapshot")
        detail = item.get("detail")
        ids = item.get("ids", [])
        if not isinstance(code, str) or not code or not isinstance(scope, str) or not scope:
            blockers.append(
                _blocker(
                    "SNAPSHOT_BLOCKER_INVALID",
                    f"snapshot.blockers[{index}]",
                    "blocker code and scope must be non-empty strings",
                )
            )
            continue
        if not isinstance(detail, str) or not detail:
            detail = code
        if not isinstance(ids, list) or not all(isinstance(identifier, str) for identifier in ids):
            ids = []
        blockers.append(_blocker(code, scope, detail, ids))
    return blockers


def _row_map(
    rows: list[dict[str, Any]],
    *,
    label: str,
    pattern: re.Pattern[str],
    blockers: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows):
        identifier = row.get("id")
        if not isinstance(identifier, str) or not pattern.fullmatch(identifier):
            blockers.append(
                _blocker(
                    "CATALOG_ID_INVALID",
                    f"catalogs.{label}[{index}]",
                    f"invalid {label} identifier: {identifier!r}",
                )
            )
            continue
        if identifier in result:
            continue
        result[identifier] = row
    return result


def _profile_disposition(row: Mapping[str, Any]) -> str | None:
    explicit = row.get("disposition")
    if isinstance(explicit, str):
        return explicit
    state = row.get("pilot_state", row.get("state"))
    if state == "ENABLED":
        return "IMPLEMENT"
    if state == "DISABLED":
        return "ENFORCE_DISABLED"
    if isinstance(state, str):
        return state
    return None


def _profile_rows(
    raw: object,
    release_profile_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select one profile while accepting the two supported normalized layouts."""

    if isinstance(raw, Mapping) and release_profile_id in raw:
        selected = raw[release_profile_id]
        if isinstance(selected, Mapping) and "capabilities" in selected:
            rows, errors = _catalog_rows(selected["capabilities"], "release_profiles")
            whole = selected.get("whole_release_gate_ids")
            for row in rows:
                row.setdefault("release_profile", release_profile_id)
                if whole is not None:
                    row.setdefault("whole_release_gate_ids", whole)
            return rows, errors
    rows, errors = _catalog_rows(raw, "release_profiles")
    tagged = [
        row
        for row in rows
        if row.get("release_profile", row.get("profile_id", "PILOT")) == release_profile_id
    ]
    if not tagged:
        errors.append(
            _blocker(
                "RELEASE_PROFILE_UNKNOWN",
                f"release-profile:{release_profile_id}",
                "requested release profile has no rows",
            )
        )
    return tagged, errors


def _derive_controls(
    traceability_rows: list[dict[str, Any]],
    blockers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Derive normalized controls from exact traceability control IDs.

    This is a compatibility path for early snapshot-v2 producers.  ``PENDING``
    is never promoted to a control and an enabled capability with no resulting
    atomic controls remains blocked.
    """

    aggregate: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(traceability_rows):
        control_ids = _unique_strings(row.get("control_ids"))
        if control_ids is None:
            blockers.append(
                _blocker(
                    "TRACEABILITY_CONTROL_IDS_INVALID",
                    f"catalogs.traceability[{index}]",
                    "control_ids must be a unique string array",
                )
            )
            continue
        component_ids = _unique_strings(row.get("component_ids"))
        test_ids = _unique_strings(row.get("test_ids"))
        requirement_id = row.get("requirement_id")
        row_digest = row.get("row_digest")
        for control_id in control_ids:
            if control_id == "PENDING":
                continue
            target = aggregate.setdefault(
                control_id,
                {
                    "id": control_id,
                    "parent_requirement_ids": [],
                    "component_ids": [],
                    "acceptance_ids": [],
                    "test_ids": [],
                    "status": row.get("status"),
                    "row_digests": [],
                },
            )
            if isinstance(requirement_id, str):
                target["parent_requirement_ids"].append(requirement_id)
            if component_ids is not None:
                target["component_ids"].extend(component_ids)
            if test_ids is not None:
                target["acceptance_ids"].extend(test_ids)
                target["test_ids"].extend(test_ids)
            if isinstance(row_digest, str):
                target["row_digests"].append(row_digest)
            if target.get("status") != row.get("status"):
                target["status"] = "MIXED"
    for row in aggregate.values():
        for key in (
            "parent_requirement_ids",
            "component_ids",
            "acceptance_ids",
            "test_ids",
            "row_digests",
        ):
            row[key] = sorted(set(row[key]))
    return sorted(aggregate.values(), key=lambda row: row["id"])


def _ids(
    row: Mapping[str, Any],
    key: str,
    *,
    scope: str,
    pattern: re.Pattern[str] | None,
    blockers: list[dict[str, Any]],
    required: bool = False,
) -> list[str]:
    if key not in row and not required:
        return []
    value = _unique_strings(row.get(key))
    if value is None or (required and not value):
        blockers.append(
            _blocker(
                "FIELD_INVALID",
                scope,
                f"{key} must be a {'non-empty ' if required else ''}unique string array",
            )
        )
        return []
    if pattern is not None:
        invalid = [identifier for identifier in value if not pattern.fullmatch(identifier)]
        if invalid:
            blockers.append(
                _blocker(
                    "FIELD_IDS_INVALID",
                    scope,
                    f"{key} contains invalid IDs",
                    invalid,
                )
            )
            return [identifier for identifier in value if pattern.fullmatch(identifier)]
    return value


def _obligation(
    kind: str,
    identifier: str,
    *,
    capability_id: str | None = None,
    control_id: str | None = None,
    acceptance_id: str | None = None,
    gate_id: str | None = None,
    component_id: str | None = None,
    work_package: str | None = None,
    requirement_ids: Iterable[str] = (),
    contract_ids: Iterable[str] = (),
    decision_ids: Iterable[str] = (),
    baseline_inputs: Iterable[str] = (),
) -> dict[str, Any]:
    return {
        "id": f"{kind}:{identifier}",
        "kind": kind,
        "capability_id": capability_id,
        "control_id": control_id,
        "acceptance_id": acceptance_id,
        "gate_id": gate_id,
        "component_id": component_id,
        "work_package": work_package,
        "requirement_ids": sorted(set(requirement_ids)),
        "contract_ids": sorted(set(contract_ids)),
        "decision_ids": sorted(set(decision_ids)),
        "baseline_inputs": sorted(set(baseline_inputs)),
    }


def compile_scope(snapshot: object, release_profile_id: str = "PILOT") -> dict[str, Any]:
    """Compile one exact release profile into obligations and blockers."""

    blockers: list[dict[str, Any]] = []
    if not isinstance(snapshot, Mapping):
        snapshot = {}
        blockers.append(_blocker("SNAPSHOT_INVALID", "snapshot", "snapshot must be an object"))
    if snapshot.get("schema_version") != 2 or snapshot.get("kind") != "spec-snapshot":
        blockers.append(
            _blocker(
                "SNAPSHOT_VERSION_UNSUPPORTED",
                "snapshot",
                "scope compilation requires a normalized schema-version 2 spec snapshot",
            )
        )
    snapshot_digest = snapshot.get("snapshot_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        blockers.append(
            _blocker(
                "SNAPSHOT_DIGEST_INVALID",
                "snapshot.snapshot_digest",
                "snapshot_digest must be a canonical sha256 digest",
            )
        )
        snapshot_digest = "sha256:" + "0" * 64

    blockers.extend(_snapshot_blockers(snapshot.get("blockers")))
    catalogs = snapshot.get("catalogs")
    if not isinstance(catalogs, Mapping):
        catalogs = {}
        blockers.append(_blocker("CATALOGS_INVALID", "snapshot.catalogs", "catalogs must be an object"))

    capability_rows, errors = _catalog_rows(catalogs.get("capabilities"), "capabilities")
    blockers.extend(errors)
    capabilities = _row_map(
        capability_rows,
        label="capabilities",
        pattern=CAPABILITY_RE,
        blockers=blockers,
    )
    profile_rows, errors = _profile_rows(catalogs.get("release_profiles"), release_profile_id)
    blockers.extend(errors)
    profiles = _row_map(
        profile_rows,
        label="release_profiles",
        pattern=CAPABILITY_RE,
        blockers=blockers,
    )

    component_rows, errors = _catalog_rows(catalogs.get("components"), "components")
    blockers.extend(errors)
    components = {
        str(row["id"]): row
        for row in component_rows
        if isinstance(row.get("id"), str) and row.get("id")
    }

    contract_rows, errors = _catalog_rows(catalogs.get("contracts"), "contracts")
    blockers.extend(errors)
    contracts = _row_map(
        contract_rows,
        label="contracts",
        pattern=CONTRACT_RE,
        blockers=blockers,
    )
    question_rows, errors = _catalog_rows(catalogs.get("questions"), "questions")
    blockers.extend(errors)
    questions = _row_map(
        question_rows,
        label="questions",
        pattern=QUESTION_RE,
        blockers=blockers,
    )
    decision_rows, errors = _catalog_rows(catalogs.get("decisions"), "decisions")
    blockers.extend(errors)
    decisions = _row_map(
        decision_rows,
        label="decisions",
        pattern=DECISION_RE,
        blockers=blockers,
    )
    acceptance_rows, errors = _catalog_rows(
        catalogs.get("acceptance_criteria"), "acceptance_criteria"
    )
    blockers.extend(errors)
    acceptance = _row_map(
        acceptance_rows,
        label="acceptance_criteria",
        pattern=ACCEPTANCE_RE,
        blockers=blockers,
    )

    traceability_rows, errors = _catalog_rows(catalogs.get("traceability", []), "traceability")
    # Traceability rows are keyed by row digest rather than a domain ID.  Only
    # row-shape errors from normalization are relevant here.
    blockers.extend(errors)
    raw_controls = catalogs.get("controls")
    if raw_controls in (None, [], {}):
        control_rows = _derive_controls(traceability_rows, blockers)
    else:
        control_rows, errors = _catalog_rows(raw_controls, "controls")
        blockers.extend(errors)
    controls = _row_map(
        control_rows,
        label="controls",
        pattern=CONTROL_RE,
        blockers=blockers,
    )

    capability_ids = set(capabilities)
    profile_ids = set(profiles)
    if capability_ids != profile_ids:
        missing = sorted(capability_ids - profile_ids)
        unknown = sorted(profile_ids - capability_ids)
        if missing:
            blockers.append(
                _blocker(
                    "RELEASE_PROFILE_INCOMPLETE",
                    f"release-profile:{release_profile_id}",
                    "capabilities missing a release-profile disposition",
                    missing,
                )
            )
        if unknown:
            blockers.append(
                _blocker(
                    "RELEASE_PROFILE_CAPABILITY_UNKNOWN",
                    f"release-profile:{release_profile_id}",
                    "release-profile rows reference unknown capabilities",
                    unknown,
                )
            )

    whole_release_gates = _unique_strings(catalogs.get("whole_release_gates"))
    if whole_release_gates is None or not whole_release_gates:
        quality = snapshot.get("quality_gates")
        done = quality.get("definition_of_done") if isinstance(quality, Mapping) else None
        whole_release_gates = _unique_strings(done.get("ids")) if isinstance(done, Mapping) else None
    if whole_release_gates is None or not whole_release_gates:
        whole_release_gates = []
        blockers.append(
            _blocker(
                "WHOLE_RELEASE_GATES_MISSING",
                f"release-profile:{release_profile_id}",
                "the profile must select at least one whole-release gate",
            )
        )
    invalid_gates = [gate for gate in whole_release_gates if not GATE_RE.fullmatch(gate)]
    if invalid_gates:
        blockers.append(
            _blocker(
                "WHOLE_RELEASE_GATES_INVALID",
                f"release-profile:{release_profile_id}",
                "whole-release gate IDs are invalid",
                invalid_gates,
            )
        )
        whole_release_gates = [gate for gate in whole_release_gates if GATE_RE.fullmatch(gate)]

    obligations: list[dict[str, Any]] = []
    dispositions: list[dict[str, str]] = []
    for capability_id in sorted(capability_ids | profile_ids):
        capability = capabilities.get(capability_id)
        profile = profiles.get(capability_id)
        if capability is None or profile is None:
            continue
        disposition = _profile_disposition(profile)
        if disposition in UNRESOLVED_DISPOSITIONS or disposition is None:
            blockers.append(
                _blocker(
                    "RELEASE_DISPOSITION_UNRESOLVED",
                    capability_id,
                    f"release disposition is unresolved: {disposition!r}",
                )
            )
            dispositions.append({"capability_id": capability_id, "disposition": str(disposition)})
            continue
        if disposition not in ACCEPTED_DISPOSITIONS:
            blockers.append(
                _blocker(
                    "RELEASE_DISPOSITION_INVALID",
                    capability_id,
                    f"unsupported release disposition: {disposition!r}",
                )
            )
            dispositions.append({"capability_id": capability_id, "disposition": str(disposition)})
            continue
        dispositions.append({"capability_id": capability_id, "disposition": disposition})

        for source_name, row in (("profile", profile), ("capability", capability)):
            reasons = _unique_strings(row.get("blocker_reasons", []))
            if reasons is None:
                blockers.append(
                    _blocker(
                        "BLOCKER_REASONS_INVALID",
                        capability_id,
                        f"{source_name}.blocker_reasons must be a unique string array",
                    )
                )
            else:
                blockers.extend(
                    _blocker("CAPABILITY_BLOCKED", capability_id, reason) for reason in reasons
                )

        capability_acceptance = _ids(
            capability,
            "acceptance_ids",
            scope=capability_id,
            pattern=ACCEPTANCE_RE,
            blockers=blockers,
            required=disposition == "IMPLEMENT",
        )
        unknown_acceptance = sorted(set(capability_acceptance) - set(acceptance))
        if unknown_acceptance:
            blockers.append(
                _blocker(
                    "CAPABILITY_ACCEPTANCE_UNKNOWN",
                    capability_id,
                    "capability references unknown acceptance criteria",
                    unknown_acceptance,
                )
            )
        capability_contracts = sorted(
            set(_ids(capability, "contract_ids", scope=capability_id, pattern=CONTRACT_RE, blockers=blockers))
            | set(_ids(profile, "contract_ids", scope=capability_id, pattern=CONTRACT_RE, blockers=blockers))
        )
        capability_questions = sorted(
            set(_ids(capability, "question_ids", scope=capability_id, pattern=QUESTION_RE, blockers=blockers))
            | set(_ids(profile, "question_ids", scope=capability_id, pattern=QUESTION_RE, blockers=blockers))
        )
        capability_decisions = sorted(
            set(_ids(capability, "decision_ids", scope=capability_id, pattern=DECISION_RE, blockers=blockers))
            | set(_ids(profile, "decision_ids", scope=capability_id, pattern=DECISION_RE, blockers=blockers))
        )
        for contract_id in capability_contracts:
            contract = contracts.get(contract_id)
            if contract is None:
                blockers.append(_blocker("CONTRACT_UNKNOWN", capability_id, "unknown contract", [contract_id]))
            elif contract.get("status") != "READY":
                blockers.append(
                    _blocker(
                        "CONTRACT_NOT_READY",
                        capability_id,
                        f"contract {contract_id} status is {contract.get('status')!r}",
                        [contract_id],
                    )
                )
        for decision_id in capability_decisions:
            if decision_id not in decisions:
                blockers.append(
                    _blocker("DECISION_NOT_ACCEPTED", capability_id, "required decision is not accepted", [decision_id])
                )
        for question_id in capability_questions:
            question = questions.get(question_id)
            if question is None or question.get("status") != "DECIDED":
                blockers.append(
                    _blocker("QUESTION_NOT_DECIDED", capability_id, "required question is not DECIDED", [question_id])
                )
            elif question.get("decision_id") not in decisions:
                blockers.append(
                    _blocker(
                        "QUESTION_DECISION_NOT_ACCEPTED",
                        capability_id,
                        "DECIDED question does not point to an accepted decision",
                        [question_id],
                    )
                )

        requirement_ids = _ids(
            capability,
            "requirement_ids",
            scope=capability_id,
            pattern=REQUIREMENT_RE,
            blockers=blockers,
            required=True,
        )
        owner_component_id = capability.get("owner_component_id")
        if not isinstance(owner_component_id, str) or not owner_component_id:
            blockers.append(
                _blocker(
                    "CAPABILITY_OWNER_MISSING",
                    capability_id,
                    "capability must have one accountable owner_component_id",
                )
            )
            owner_component_id = None
        owner_component = components.get(owner_component_id) if owner_component_id else None
        if owner_component_id and owner_component is None:
            blockers.append(
                _blocker(
                    "CAPABILITY_COMPONENT_UNKNOWN",
                    capability_id,
                    "capability owner component is unknown",
                    [owner_component_id],
                )
            )
        owner_work_package = (
            owner_component.get("work_package")
            if isinstance(owner_component, Mapping)
            else None
        )
        if not isinstance(owner_work_package, str) or not owner_work_package:
            blockers.append(
                _blocker(
                    "CAPABILITY_WORK_PACKAGE_MISSING",
                    capability_id,
                    "owner component has no work_package",
                )
            )
            owner_work_package = None

        if disposition == "ENFORCE_DISABLED":
            disabled_acceptance = _unique_strings(profile.get("disabled_acceptance_ids"))
            if disabled_acceptance is None:
                disabled_acceptance = _unique_strings(capability.get("disabled_acceptance_ids"))
            if disabled_acceptance is None or not disabled_acceptance:
                blockers.append(
                    _blocker(
                        "DISABLED_GATE_MISSING",
                        capability_id,
                        "disabled capability requires explicit disabled_acceptance_ids",
                    )
                )
                continue
            for acceptance_id in disabled_acceptance:
                if not ACCEPTANCE_RE.fullmatch(acceptance_id) or acceptance_id not in acceptance:
                    blockers.append(
                        _blocker(
                            "DISABLED_ACCEPTANCE_UNKNOWN",
                            capability_id,
                            "disabled gate references unknown acceptance criterion",
                            [acceptance_id],
                        )
                    )
                    continue
                obligations.append(
                    _obligation(
                        ENFORCE_DISABLED,
                        f"{capability_id}:{acceptance_id}",
                        capability_id=capability_id,
                        acceptance_id=acceptance_id,
                        component_id=owner_component_id,
                        work_package=owner_work_package,
                        requirement_ids=requirement_ids,
                        contract_ids=capability_contracts,
                        decision_ids=capability_decisions,
                    )
                )
            continue

        explicit_control_ids = _unique_strings(capability.get("control_ids"))
        if explicit_control_ids is None:
            explicit_control_ids = []
        selected_controls = [controls[identifier] for identifier in explicit_control_ids if identifier in controls]
        if not explicit_control_ids:
            selected_controls = [
                control
                for control in controls.values()
                if set(control.get("parent_requirement_ids", [])) & set(requirement_ids)
            ]
        if not selected_controls:
            blockers.append(
                _blocker(
                    "CAPABILITY_CONTROLS_MISSING",
                    capability_id,
                    "enabled capability has no atomic controls",
                    requirement_ids,
                )
            )
        unknown_controls = sorted(set(explicit_control_ids) - set(controls))
        if unknown_controls:
            blockers.append(
                _blocker(
                    "CAPABILITY_CONTROLS_UNKNOWN",
                    capability_id,
                    "capability references unknown controls",
                    unknown_controls,
                )
            )
        for control in sorted(selected_controls, key=lambda row: str(row.get("id", ""))):
            control_id = control.get("id")
            if not isinstance(control_id, str):
                continue
            if control.get("status") not in READY_CONTROL_STATES:
                blockers.append(
                    _blocker(
                        "CONTROL_NOT_READY",
                        control_id,
                        f"control status is {control.get('status')!r}",
                    )
                )
            component_ids = _ids(
                control,
                "component_ids",
                scope=control_id,
                pattern=None,
                blockers=blockers,
                required=True,
            )
            if len(component_ids) != 1:
                blockers.append(
                    _blocker(
                        "CONTROL_OWNER_AMBIGUOUS",
                        control_id,
                        "atomic control must have exactly one accountable component",
                        component_ids,
                    )
                )
                component_id = component_ids[0] if component_ids else None
            else:
                component_id = component_ids[0]
            component = components.get(component_id) if component_id else None
            if component_id and component is None:
                blockers.append(
                    _blocker("CONTROL_COMPONENT_UNKNOWN", control_id, "control owner component is unknown", [component_id])
                )
            work_package = component.get("work_package") if isinstance(component, Mapping) else None
            if not isinstance(work_package, str) or not work_package:
                blockers.append(
                    _blocker("CONTROL_WORK_PACKAGE_MISSING", control_id, "owner component has no work_package")
                )
                work_package = None
            control_acceptance = _ids(
                control,
                "acceptance_ids",
                scope=control_id,
                pattern=ACCEPTANCE_RE,
                blockers=blockers,
                required=True,
            )
            control_requirement_ids = _ids(
                control,
                "parent_requirement_ids",
                scope=control_id,
                pattern=REQUIREMENT_RE,
                blockers=blockers,
                required=True,
            )
            requirements_outside_capability = sorted(
                set(control_requirement_ids) - set(requirement_ids)
            )
            if requirements_outside_capability:
                blockers.append(
                    _blocker(
                        "CONTROL_REQUIREMENT_OUTSIDE_CAPABILITY",
                        control_id,
                        "control requirement is not mapped by its capability",
                        requirements_outside_capability,
                    )
                )
            unmapped = sorted(set(control_acceptance) - set(capability_acceptance))
            if unmapped:
                blockers.append(
                    _blocker(
                        "CONTROL_ACCEPTANCE_OUTSIDE_CAPABILITY",
                        control_id,
                        "control acceptance is not mapped by its capability",
                        unmapped,
                    )
                )
            control_contracts = sorted(
                set(capability_contracts)
                | set(_ids(control, "contract_ids", scope=control_id, pattern=CONTRACT_RE, blockers=blockers))
            )
            control_decisions = sorted(
                set(capability_decisions)
                | set(_ids(control, "decision_ids", scope=control_id, pattern=DECISION_RE, blockers=blockers))
            )
            baseline_inputs = _ids(
                control,
                "baseline_inputs",
                scope=control_id,
                pattern=None,
                blockers=blockers,
            )
            obligations.append(
                _obligation(
                    IMPLEMENT_CONTROL,
                    f"{capability_id}:{control_id}",
                    capability_id=capability_id,
                    control_id=control_id,
                    component_id=component_id,
                    work_package=work_package,
                    requirement_ids=control_requirement_ids,
                    contract_ids=control_contracts,
                    decision_ids=control_decisions,
                    baseline_inputs=baseline_inputs,
                )
            )
        for acceptance_id in capability_acceptance:
            if acceptance_id not in acceptance:
                continue
            obligations.append(
                _obligation(
                    VERIFY_ACCEPTANCE,
                    f"{capability_id}:{acceptance_id}",
                    capability_id=capability_id,
                    acceptance_id=acceptance_id,
                    component_id=owner_component_id,
                    work_package=owner_work_package,
                    requirement_ids=requirement_ids,
                    contract_ids=capability_contracts,
                    decision_ids=capability_decisions,
                )
            )

    for gate_id in whole_release_gates:
        obligations.append(
            _obligation(WHOLE_RELEASE_GATE, gate_id, gate_id=gate_id)
        )

    obligations = sorted(obligations, key=lambda item: item["id"])
    duplicate_obligations = sorted(
        {item["id"] for item in obligations if [row["id"] for row in obligations].count(item["id"]) > 1}
    )
    if duplicate_obligations:
        blockers.append(
            _blocker(
                "OBLIGATIONS_DUPLICATE",
                f"release-profile:{release_profile_id}",
                "compiled obligations are not unique",
                duplicate_obligations,
            )
        )
        obligations = list({item["id"]: item for item in obligations}.values())
        obligations.sort(key=lambda item: item["id"])

    scope_material = {
        "schema_version": 1,
        "spec_snapshot_digest": snapshot_digest,
        "release_profile_id": release_profile_id,
        "capability_dispositions": dispositions,
        "obligations": obligations,
    }
    release_scope_digest = canonical_digest(scope_material)
    unique_blockers = {
        canonical_json(blocker): blocker for blocker in blockers
    }
    normalized_blockers = sorted(
        unique_blockers.values(),
        key=lambda item: (
            item["code"],
            item["scope"],
            item["detail"],
            tuple(item.get("ids", [])),
        ),
    )
    return {
        "schema_version": 1,
        "kind": "release-scope",
        "status": "BLOCKED" if normalized_blockers else "READY",
        "release_scope_digest": release_scope_digest,
        **scope_material,
        "blockers": normalized_blockers,
    }


def strict_json_loads(text: str) -> object:
    """Parse durable JSON without duplicate keys or non-finite numbers."""

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key: {key!r}")
            result[key] = value
        return result

    return json.loads(
        text,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )


def _load_json(path: Path) -> object:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"canonical JSON input must be a regular file: {path}")
    absolute = path.absolute()
    try:
        relative = absolute.relative_to(ROOT.absolute())
    except ValueError:
        relative = None
    if relative is not None:
        current = ROOT
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError(f"canonical JSON input traverses a symlink: {path}")
    return strict_json_loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _checked_schema(path: Path) -> object:
    """Load and audit one checked-in schema with the durable JSON decoder."""

    try:
        schema = strict_json_loads(path.read_text(encoding="utf-8"))
        checked_json_schema.check_schema(schema)
    except (OSError, ValueError, checked_json_schema.SchemaError) as exc:
        raise ValueError(f"checked-in schema {path.relative_to(ROOT)} is invalid: {exc}") from exc
    return schema


def _schema_issues(
    value: object,
    schema_path: Path,
) -> list[checked_json_schema.ValidationIssue]:
    try:
        return checked_json_schema.validate(value, _checked_schema(schema_path))
    except checked_json_schema.SchemaError as exc:
        raise ValueError(
            f"checked-in schema {schema_path.relative_to(ROOT)} is invalid: {exc}"
        ) from exc


def validate_snapshot_contract(value: object) -> None:
    """Enforce the public snapshot schema at file and CLI boundaries."""

    issues = _schema_issues(value, SNAPSHOT_SCHEMA_PATH)
    if issues:
        raise ValueError(
            "snapshot does not satisfy checked-in schema: "
            + "; ".join(str(issue) for issue in issues)
        )


def load_canonical_export_snapshot(path: Path) -> dict[str, Any]:
    """Load an export input only after replaying its canonical Git provenance.

    Diagnostic compilation may consume any schema-valid snapshot document, but
    durable scope export is restricted to the content-addressed snapshot store.
    This prevents a fabricated, internally consistent JSON document from
    becoming the provenance root of a stored release scope.
    """

    absolute = path.absolute()
    if absolute.parent != SNAPSHOT_DIRECTORY.absolute():
        raise ValueError(
            "scope export requires a canonical snapshot under backlog/snapshots"
        )
    # Reuse the compiler's canonical path/symlink boundary before the bridge
    # performs its stronger structural, digest and Git provenance replay.
    _load_json(absolute)
    from tools.spec_bridge import export_spec_snapshot as snapshot_exporter

    return snapshot_exporter.validate_snapshot_file(
        absolute,
        snapshot_exporter.GitReader(ROOT),
    )


def serialized_scope(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
        allow_nan=False,
    ) + "\n"


def validate_ready_scope(value: object, path: Path | None = None) -> dict[str, Any]:
    """Validate the immutable stored-scope envelope and its self digest."""

    schema_issues = _schema_issues(value, RELEASE_SCOPE_SCHEMA_PATH)
    if not isinstance(value, dict):
        raise ValueError("release scope must be an object")
    expected_keys = {
        "schema_version",
        "kind",
        "status",
        "release_scope_digest",
        "spec_snapshot_digest",
        "release_profile_id",
        "capability_dispositions",
        "obligations",
        "blockers",
    }
    if set(value) != expected_keys:
        raise ValueError("release scope has missing or unexpected top-level keys")
    if value.get("schema_version") != 1 or value.get("kind") != "release-scope":
        raise ValueError("release scope schema_version/kind is invalid")
    if value.get("status") != "READY" or value.get("blockers") != []:
        raise ValueError("only blocker-free READY release scopes may be stored")
    snapshot_digest = value.get("spec_snapshot_digest")
    scope_digest = value.get("release_scope_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        raise ValueError("release scope has an invalid spec_snapshot_digest")
    if not isinstance(scope_digest, str) or not DIGEST_RE.fullmatch(scope_digest):
        raise ValueError("release scope has an invalid release_scope_digest")
    profile = value.get("release_profile_id")
    if not isinstance(profile, str) or not re.fullmatch(r"[A-Z][A-Z0-9-]{1,63}", profile):
        raise ValueError("release scope has an invalid release_profile_id")
    dispositions = value.get("capability_dispositions")
    if not isinstance(dispositions, list) or not dispositions:
        raise ValueError("release scope capability_dispositions must be non-empty")
    normalized_dispositions: list[tuple[str, str]] = []
    for row in dispositions:
        if not isinstance(row, dict) or set(row) != {"capability_id", "disposition"}:
            raise ValueError("release scope capability disposition is malformed")
        capability_id = row.get("capability_id")
        disposition = row.get("disposition")
        if not isinstance(capability_id, str) or not CAPABILITY_RE.fullmatch(capability_id):
            raise ValueError("release scope capability disposition has an invalid ID")
        if disposition not in ACCEPTED_DISPOSITIONS:
            raise ValueError("stored release scope contains an unresolved disposition")
        normalized_dispositions.append((capability_id, str(disposition)))
    if normalized_dispositions != sorted(normalized_dispositions) or len(
        {item[0] for item in normalized_dispositions}
    ) != len(normalized_dispositions):
        raise ValueError("release scope capability dispositions must be sorted and unique")
    obligations = value.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        raise ValueError("release scope obligations must be non-empty")
    obligation_ids: list[str] = []
    for obligation in obligations:
        if not isinstance(obligation, dict):
            raise ValueError("release scope obligation must be an object")
        identifier = obligation.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("release scope obligation has no ID")
        if obligation.get("kind") not in OBLIGATION_KINDS:
            raise ValueError(f"release scope obligation {identifier} has an invalid kind")
        obligation_ids.append(identifier)
    if obligation_ids != sorted(obligation_ids) or len(set(obligation_ids)) != len(obligation_ids):
        raise ValueError("release scope obligations must be sorted and unique")
    material = {
        "schema_version": value["schema_version"],
        "spec_snapshot_digest": snapshot_digest,
        "release_profile_id": profile,
        "capability_dispositions": dispositions,
        "obligations": obligations,
    }
    if canonical_digest(material) != scope_digest:
        raise ValueError("release_scope_digest does not match canonical scope content")
    if path is not None and path.stem != scope_digest.removeprefix("sha256:"):
        raise ValueError("release scope filename does not match its digest")
    if schema_issues:
        raise ValueError(
            "release scope does not satisfy checked-in schema: "
            + "; ".join(str(issue) for issue in schema_issues)
        )
    return value


def validate_scope_file(
    path: Path,
    *,
    snapshot_directory: Path = SNAPSHOT_DIRECTORY,
    snapshot_reader: object | None = None,
) -> dict[str, Any]:
    """Replay one stored READY scope from its Git-verified snapshot/profile."""

    stored = validate_ready_scope(_load_json(path), path)
    snapshot_digest = str(stored["spec_snapshot_digest"])
    snapshot_path = snapshot_directory / (
        snapshot_digest.removeprefix("sha256:") + ".json"
    )
    from tools.spec_bridge import export_spec_snapshot as snapshot_exporter

    if snapshot_reader is None:
        snapshot_reader = snapshot_exporter.GitReader(ROOT)
    snapshot = snapshot_exporter.validate_snapshot_file(
        snapshot_path,
        snapshot_reader,
    )
    replayed = compile_scope(snapshot, str(stored["release_profile_id"]))
    if replayed.get("status") != "READY":
        raise ValueError("stored release scope no longer replays as READY")
    if replayed != stored:
        raise ValueError("stored release scope does not match deterministic replay")
    if path.read_text(encoding="utf-8") != serialized_scope(stored):
        raise ValueError("stored release scope bytes are not canonical")
    return stored


def write_ready_scope(value: object, output_directory: Path = SCOPE_DIRECTORY) -> Path:
    scope = validate_ready_scope(value)
    absolute_output = output_directory.absolute()
    try:
        relative_output = absolute_output.relative_to(ROOT.absolute())
    except ValueError:
        relative_output = None
    if relative_output is not None:
        cursor = ROOT.absolute()
        for part in relative_output.parts:
            cursor /= part
            if cursor.is_symlink():
                raise ValueError(
                    f"scope output path must not traverse a symlink: {cursor}"
                )
    if output_directory.is_symlink():
        raise ValueError(f"scope output directory must not be a symlink: {output_directory}")
    output_directory.mkdir(parents=True, exist_ok=True)
    path = output_directory / (
        str(scope["release_scope_digest"]).removeprefix("sha256:") + ".json"
    )
    serialized = serialized_scope(scope)
    if path.exists():
        if path.is_symlink() or path.read_text(encoding="utf-8") != serialized:
            raise ValueError(f"refusing to replace non-identical scope artifact: {path}")
        return path
    path.write_text(serialized, encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("compile", "export"):
        command_parser = subparsers.add_parser(command)
        command_parser.add_argument("snapshot", type=Path, help="schema-version 2 snapshot JSON")
        command_parser.add_argument("--release-profile", default="PILOT")
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("scope", help="scope digest or JSON path")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            candidate = Path(args.scope)
            if DIGEST_RE.fullmatch(args.scope):
                candidate = SCOPE_DIRECTORY / (args.scope.removeprefix("sha256:") + ".json")
            result = validate_scope_file(candidate)
            print(str(result["release_scope_digest"]))
            return 0
        if args.command == "export":
            snapshot = load_canonical_export_snapshot(args.snapshot)
        else:
            snapshot = _load_json(args.snapshot)
            validate_snapshot_contract(snapshot)
        result = compile_scope(snapshot, args.release_profile)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"compile-scope: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
    if result["status"] != "READY":
        return 1
    if args.command == "export":
        try:
            path = write_ready_scope(result, SCOPE_DIRECTORY)
        except (OSError, ValueError) as exc:
            print(f"compile-scope: {exc}", file=sys.stderr)
            return 2
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
