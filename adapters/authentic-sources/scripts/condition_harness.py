"""Disable/restore proofs for observed predicates and deferral metadata."""

from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
import base64
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Iterator

from contract_oracle import Decision, contract_schema, jcs
from condition_catalog import ROOT, catalogue, task_metadata


_DISABLED: set[str] = set()


@dataclass(frozen=True)
class ProofOutcome:
    identifier: str
    result: str
    detail: str = ""


@dataclass(frozen=True)
class ObservedCase:
    identifier: str
    control: Any
    failing: Any


@contextmanager
def disabled(identifier: str) -> Iterator[None]:
    _DISABLED.add(identifier)
    try:
        yield
    finally:
        _DISABLED.remove(identifier)


def _emitted_artifact() -> dict[str, Any]:
    output_path = os.environ.get("BGOW_CONDITION_OBSERVATION_OUTPUT")
    output_text = os.environ.get("BGOW_CONDITION_OBSERVATION_TEXT")
    if output_path is not None:
        output_text = Path(output_path).read_text(encoding="utf-8")
    if output_text is None:
        raise RuntimeError("adapter-emitted condition observation is unavailable")
    marker = "BGOW_CONDITION_OBSERVATION "
    matches = [line.removeprefix(marker) for line in output_text.splitlines() if line.startswith(marker)]
    if len(matches) != 1:
        raise RuntimeError(f"expected exactly one adapter-emitted condition observation, got {len(matches)}")
    carrier = json.loads(matches[0])
    if set(carrier) != {"request", "result", "snapshot_jcs_base64"}:
        raise RuntimeError("adapter-emitted condition observation has an unexpected carrier shape")
    return {
        "request": carrier["request"],
        "result": carrier["result"],
        "snapshot": base64.b64decode(carrier["snapshot_jcs_base64"], validate=True),
    }


def _failing(control: dict[str, Any], identifier: str) -> dict[str, Any]:
    failing = deepcopy(control)
    if identifier == "S-01":
        failing["request"]["payload"]["source_profile_id"] = "wrong-profile-v1"
    elif identifier == "S-03-RFC8785":
        failing["snapshot"] += b"\n"
    elif identifier == "S-03-UTF8":
        failing["snapshot"] = failing["snapshot"][:-1] + b"\xff}"
    elif identifier == "S-28-SHA256":
        failing["request"]["payload"]["source_snapshot_digest"] = "0" * 64
    elif identifier == "S-28-CANONICAL-JSON":
        failing["snapshot"] += b"\n"
        failing["request"]["payload"]["source_snapshot_digest"] = hashlib.sha256(failing["snapshot"]).hexdigest()
    elif identifier == "S-28-LOWERCASE-HEX":
        failing["request"]["payload"]["source_snapshot_digest"] = failing["request"]["payload"]["source_snapshot_digest"].upper()
    elif identifier == "S-30-PURPOSE-ENVELOPE":
        del failing["request"]["payload"]["purpose"]
    elif identifier == "S-30-AUTHORIZATION-ENVELOPE":
        del failing["request"]["payload"]["authorization_digest"]
    elif identifier == "S-30-TRANSACTION-ENVELOPE":
        del failing["result"]["payload"]["transaction_id"]
    else:
        raise KeyError(identifier)
    return failing


@lru_cache(maxsize=None)
def _payload_property(message_type: str, name: str) -> dict[str, Any] | None:
    for branch in contract_schema()["oneOf"]:
        properties = branch["properties"]
        if properties["message_type"].get("const") != message_type:
            continue
        payload = properties["payload"]
        if name not in payload.get("required", []):
            return None
        return payload.get("properties", {}).get(name)
    return None


def build_observed_cases() -> tuple[ObservedCase, ...]:
    control = _emitted_artifact()
    cases = {
        identifier: ObservedCase(identifier, deepcopy(control), _failing(control, identifier))
        for identifier in (
            "S-01",
            "S-03-RFC8785",
            "S-03-UTF8",
            "S-28-SHA256",
            "S-28-CANONICAL-JSON",
            "S-28-LOWERCASE-HEX",
            "S-30-PURPOSE-ENVELOPE",
            "S-30-AUTHORIZATION-ENVELOPE",
            "S-30-TRANSACTION-ENVELOPE",
        )
    }
    observed = [row["identifier"] for row in catalogue()["conditions"] if row["status"] == "OBSERVED"]
    return tuple(cases[identifier] for identifier in observed)


def evaluate_observation(identifier: str, artefact: Any) -> Decision:
    if identifier in _DISABLED:
        return Decision(True)
    try:
        request_payload = artefact["request"]["payload"]
        result_payload = artefact["result"]["payload"]
        snapshot = artefact["snapshot"]
        if identifier == "S-01":
            if _payload_property("lookup_pid_source", "source_profile_id") != {"const": "synthetic-registry-v1"}:
                return Decision(False)
            if request_payload.get("source_profile_id") != "synthetic-registry-v1":
                return Decision(False)
        elif identifier == "S-03-RFC8785":
            parsed = json.loads(snapshot.decode("utf-8"))
            if snapshot != jcs(parsed):
                return Decision(False)
        elif identifier == "S-03-UTF8":
            snapshot.decode("utf-8", errors="strict")
        elif identifier == "S-28-SHA256":
            if _payload_property("lookup_pid_source", "source_snapshot_digest") is None:
                return Decision(False)
            if request_payload.get("source_snapshot_digest", "").lower() != hashlib.sha256(snapshot).hexdigest():
                return Decision(False)
        elif identifier == "S-28-CANONICAL-JSON":
            if _payload_property("lookup_pid_source", "source_snapshot_digest") is None:
                return Decision(False)
            parsed = json.loads(snapshot.decode("utf-8"))
            if snapshot != jcs(parsed):
                return Decision(False)
        elif identifier == "S-28-LOWERCASE-HEX":
            if _payload_property("lookup_pid_source", "source_snapshot_digest") != {
                "pattern": "^[0-9a-f]{64}$", "type": "string",
            }:
                return Decision(False)
            if re.fullmatch(r"[0-9a-f]{64}", request_payload.get("source_snapshot_digest", "")) is None:
                return Decision(False)
        elif identifier == "S-30-PURPOSE-ENVELOPE":
            if _payload_property("lookup_pid_source", "purpose") is None:
                return Decision(False)
            if "purpose" not in request_payload:
                return Decision(False)
        elif identifier == "S-30-AUTHORIZATION-ENVELOPE":
            if _payload_property("lookup_pid_source", "authorization_digest") is None:
                return Decision(False)
            if "authorization_digest" not in request_payload:
                return Decision(False)
        elif identifier == "S-30-TRANSACTION-ENVELOPE":
            if (
                _payload_property("lookup_pid_source", "transaction_id") is None
                or _payload_property("source_decision", "transaction_id") is None
            ):
                return Decision(False)
            if "transaction_id" not in request_payload or "transaction_id" not in result_payload:
                return Decision(False)
        else:
            return Decision(False)
        return Decision(True)
    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return Decision(False)


def run_observed_proofs(entry: Callable[[str, Any], Decision] = evaluate_observation) -> tuple[ProofOutcome, ...]:
    outcomes: list[ProofOutcome] = []
    for case in build_observed_cases():
        control = entry(case.identifier, case.control)
        violated = entry(case.identifier, case.failing)
        with disabled(case.identifier):
            unenforced = entry(case.identifier, case.failing)
        restored = entry(case.identifier, case.failing)
        if not control.accepted:
            outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_CONTROL_REFUSED"))
        elif violated.accepted:
            outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_CASE_ADMITTED"))
        elif not unenforced.accepted:
            outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_DISABLE_FAILED"))
        elif restored.accepted:
            outcomes.append(ProofOutcome(case.identifier, "UNPROVEN_RESTORE_FAILED"))
        else:
            outcomes.append(ProofOutcome(case.identifier, "PROVED"))
    return tuple(outcomes)


def deferral_errors(document: dict[str, Any] | None = None) -> tuple[str, ...]:
    document = catalogue() if document is None else document
    errors: list[str] = []
    for row in document["conditions"]:
        if row["status"] != "DEFERRED" or row["identifier"] in _DISABLED:
            continue
        owner = row.get("owner")
        if not isinstance(owner, str) or not owner or owner == "BGOW-001.12":
            errors.append(row["identifier"])
            continue
        metadata = task_metadata(owner)
        if metadata is None or metadata.status not in {"To Do", "In Progress"}:
            errors.append(row["identifier"])
    return tuple(errors)


def run_deferral_proofs() -> tuple[ProofOutcome, ...]:
    control = catalogue()
    outcomes: list[ProofOutcome] = []
    control_errors = deferral_errors(control)
    negative_owners = (
        ("owner-exists", "BGOW-999.999"),
        ("owner-open", "BGOW-001.01"),
        ("owner-nonself", "BGOW-001.12"),
    )
    for row in control["conditions"]:
        if row["status"] != "DEFERRED":
            continue
        identifier = row["identifier"]
        for proof_name, invalid_owner in negative_owners:
            proof_id = f"{identifier}:{proof_name}"
            if control_errors:
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_CONTROL_FAILED"))
                continue
            failing = deepcopy(control)
            target = next(item for item in failing["conditions"] if item["identifier"] == identifier)
            target["owner"] = invalid_owner
            if identifier not in deferral_errors(failing):
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_CASE_ADMITTED"))
                continue
            with disabled(identifier):
                mutation_caught = identifier in deferral_errors(failing)
            restored = identifier in deferral_errors(failing)
            if mutation_caught:
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_MUTATION_SURVIVED"))
            elif not restored:
                outcomes.append(ProofOutcome(proof_id, "UNPROVEN_RESTORE_FAILED"))
            else:
                outcomes.append(ProofOutcome(proof_id, "PROVED"))
    return tuple(outcomes)


def canon_anchor_errors(document: dict[str, Any] | None = None) -> tuple[str, ...]:
    document = catalogue() if document is None else document
    errors: list[str] = []
    for row in document["conditions"]:
        anchor = row["canon"]
        lines = (ROOT / anchor["file"]).read_text(encoding="utf-8").splitlines()
        actual = "\n".join(lines[anchor["line"] - 1 : anchor["end_line"]])
        if actual != anchor["phrase"]:
            errors.append(row["identifier"])
    return tuple(errors)
