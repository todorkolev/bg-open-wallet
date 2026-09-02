"""Decisions derived only from parsed external-format artefacts."""

from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import csv
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re
import ssl
import subprocess
import tomllib
from typing import Any, Callable, Iterator, Mapping

from .artifacts import (
    ArtifactImage,
    published_schema_for,
    source_for,
    template_image,
    parse_observation,
    validate_artifact_formats,
    execute_keycloak_consumer,
)
from .catalog import RANGE_BY_ID, RANGES, locate_unique_phrase
from .yaml_support import anchor_value, load_compose, scalar, task_status_and_modified_files


@dataclass(frozen=True)
class Decision:
    accepted: bool
    refusal_id: str | None = None
    reason: str = ""


@dataclass(frozen=True)
class Condition:
    identifier: str
    range_id: str
    field: str
    refusal_reason: str
    canon_phrase: str
    canon_file: str
    canon_line: int
    status: str
    artefact: str | None
    owner: str | None
    artefact_needed: str | None
    disposition: str | None
    settlement_ledger: str | None
    settlement_oracle: str | None


@dataclass(frozen=True)
class PinCondition:
    identifier: str
    predicate: Callable[[Path], bool]
    refusal_reason: str


_ROOT = Path(__file__).resolve().parents[3]
def _roles(realm: Mapping[str, Any]) -> list[str]:
    return [str(row.get("name")) for row in realm["roles"]["realm"]]


def _universal_privilege_roles(realm: Mapping[str, Any]) -> set[str]:
    definitions = {
        str(row.get("name")): row
        for row in realm.get("roles", {}).get("realm", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }
    required = {
        "MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR",
        "WITNESS_RELEASE_OPERATOR_ADMIN",
        "WITNESS_INDEPENDENT_REVIEW_ADMIN",
        "WITNESS_AUDIT_ADMIN",
    }

    def grants(name: str, visiting: set[str]) -> set[str]:
        if name in visiting:
            return {name}
        row = definitions.get(name, {})
        direct = row.get("composites", {}).get("realm", []) if isinstance(row, Mapping) else []
        result = {name}
        if isinstance(direct, list):
            for child in direct:
                if isinstance(child, str):
                    result.update(grants(child, visiting | {name}))
        return result

    return {name for name in definitions if required.issubset(grants(name, set()))}


def _anchor_scalar(condition: Condition) -> Any:
    line = _canon_anchor_text(condition).splitlines()[0].strip()
    if line.startswith("- "):
        parsed = anchor_value(line[2:])
        if isinstance(parsed, Mapping) and len(parsed) == 1:
            return next(iter(parsed.values()))
        return parsed
    if ":" in line and condition.canon_file.endswith((".yaml", ".yml")):
        return scalar(line.split(":", 1)[1])
    if condition.identifier == "IAM-12-jose_es256":
        match = re.search(r"JOSE \`([^\`]+)\`", line)
        if match:
            return match.group(1)
    if condition.identifier == "IAM-12-cose_minus7":
        match = re.search(r"COSE algorithm \`(-?\d+)\`", line)
        if match:
            return int(match.group(1))
    raise ValueError(f"{condition.identifier}: anchor supplies no single comparable literal")


def _canon_anchor_text(condition: Condition) -> str:
    lines = (_ROOT / condition.canon_file).read_text(encoding="utf-8").splitlines()
    length = len(condition.canon_phrase.splitlines())
    return "\n".join(lines[condition.canon_line - 1 : condition.canon_line - 1 + length])


def _expected_literal(condition: Condition) -> Any:
    return _anchor_scalar(condition)


@dataclass(frozen=True)
class LiteralRule:
    observe: Callable[[Any], Any]
    compare: Callable[[Any, Any], bool] = lambda actual, expected: actual == expected


_ROLE_LITERAL_IDS = {
    "IAM-2-human_role_maker",
    "IAM-2-human_role_checker",
    "IAM-2-human_role_key_custodian",
    "IAM-2-human_role_auditor",
    "IAM-2-witness_role_release_operator_admin",
    "IAM-2-witness_role_independent_review_admin",
    "IAM-2-witness_role_audit_admin",
    "IAM-9-release_operator_admin_role",
    "IAM-9-independent_review_admin_role",
    "IAM-9-audit_admin_role",
}


def _literal_rule(identifier: str) -> LiteralRule | None:
    source = source_for(identifier)
    if identifier in _ROLE_LITERAL_IDS:
        return LiteralRule(_roles, lambda actual, expected: expected in actual)
    if source.parser == "rfc7517_jwks" and identifier != "IAM-12-jose_es256":
        return LiteralRule(
            lambda jwks: tuple(row["kid"] for row in jwks["keys"]),
            lambda actual, expected: expected in actual,
        )
    if identifier == "IAM-12-jose_es256":
        return LiteralRule(
            lambda jwks: tuple(
                row["alg"] for row in jwks["keys"] if row.get("kty") == "EC"
            ),
            lambda actual, expected: bool(actual) and all(value == expected for value in actual),
        )
    if identifier == "IAM-12-cose_minus7":
        return LiteralRule(lambda cose_key: cose_key[3])
    return None


def condition_has_canon_literal(identifier: str) -> bool:
    """Return whether the condition is decided by a parsed canon literal."""

    return _literal_rule(identifier) is not None



CONDITION_REGISTRY: dict[str, Condition] = {}
CONDITIONS_BY_RANGE: dict[str, tuple[Condition, ...]] = {}
for definition in RANGES:
    conditions: list[Condition] = []
    for blueprint in definition.blueprints:
        identifier = f"IAM-{definition.range_id}-{blueprint.name}"
        source = source_for(identifier)
        condition = Condition(
            identifier,
            definition.range_id,
            source.field or "DEFERRED",
            f"{blueprint.canon.file}:{blueprint.canon.line}: parsed artefact observation refused",
            blueprint.canon.phrase,
            blueprint.canon.file,
            blueprint.canon.line,
            source.status,
            source.artefact,
            source.owner,
            source.artefact_needed,
            source.disposition,
            source.settlement_ledger,
            source.settlement_oracle,
        )
        CONDITION_REGISTRY[identifier] = condition
        conditions.append(condition)
    CONDITIONS_BY_RANGE[definition.range_id] = tuple(conditions)


_DISABLED: set[str] = set()
_DISABLED_PIN_PREDICATES: set[str] = set()
_DISABLED_RUNTIME_ENFORCEMENTS: set[str] = set()
_DISABLED_BOUNDARY_ENFORCEMENTS: set[str] = set()
_DISABLED_CANON_SOURCE_ENFORCEMENTS: set[str] = set()
_DISABLED_DEFERRAL_ENFORCEMENTS: set[str] = set()


def canonical_iam_pin_status() -> str:
    lock = tomllib.loads((_ROOT / "baseline/versions.lock").read_text(encoding="utf-8"))
    return iam_pin_status_from_lock(lock)


def iam_pin_status_from_lock(lock: Mapping[str, Any]) -> Any:
    rows = [row for row in lock.get("technology_product", []) if row.get("id") == "iam-secrets-and-keys"]
    if len(rows) != 1 and "IAM-PIN-CANON-ROW-EXACTLY-ONCE" not in _DISABLED_CANON_SOURCE_ENFORCEMENTS:
        raise ValueError("canonical iam-secrets-and-keys row must occur exactly once")
    if not rows:
        return None
    row = rows[0]
    selection = row.get("selection", "")
    if "SPIRE" not in selection and "IAM-PIN-CANON-SPIRE-SELECTION" not in _DISABLED_CANON_SOURCE_ENFORCEMENTS:
        raise ValueError("canonical IAM selection does not contain SPIRE")
    if "Apache Guacamole" not in selection and "IAM-PIN-CANON-GUACAMOLE-SELECTION" not in _DISABLED_CANON_SOURCE_ENFORCEMENTS:
        raise ValueError("canonical IAM selection does not contain Apache Guacamole")
    status = row.get("exact_pin_status")
    if not isinstance(status, str) and "IAM-PIN-CANON-STATUS-TYPE" not in _DISABLED_CANON_SOURCE_ENFORCEMENTS:
        raise ValueError("canonical IAM exact_pin_status is missing")
    return status


def _compose(root: Path) -> Mapping[str, Any]:
    return load_compose(root / "rendered-compose.yaml")


PIN_CONDITION_REGISTRY = {
    item.identifier: item
    for item in (
        PinCondition(
            "IAM-PIN-KEYCLOAK-COMPOSE-IMAGE",
            lambda root: [service.get("image") for service in _compose(root)["services"].values()].count("quay.io/keycloak/keycloak:26.6.2") == 1,
            "Keycloak Compose image is not the canonical 26.6.2 line",
        ),
    )
}


def positive_artifact_image() -> ArtifactImage:
    return template_image()


def positive_contract(range_id: str, artefact_root: Path) -> Decision:
    try:
        validate_artifact_formats(artefact_root, run_keycloak_consumer=False)
    except FileNotFoundError as exc:
        identifier = f"IAM-{range_id}-POSITIVE"
        if identifier in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(True, reason="BOUNDARY_ENFORCEMENT_DISABLED")
        return Decision(False, identifier, str(exc))
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError, ssl.SSLError) as exc:
        identifier = f"IAM-{range_id}-SCHEMA-TYPE"
        if identifier in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(True, reason="BOUNDARY_ENFORCEMENT_DISABLED")
        return Decision(False, identifier, str(exc))
    return Decision(True)


def evaluate(range_id: str, artefact_root: Path) -> Decision:
    if range_id not in RANGE_BY_ID:
        if "IAM-SCHEMA-RANGE" in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(True)
        return Decision(False, "IAM-SCHEMA-RANGE", f"unknown range: {range_id}")
    if not isinstance(artefact_root, Path):
        identifier = f"IAM-{range_id}-SCHEMA-TYPE"
        if identifier in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(True)
        return Decision(False, identifier, "artefact root must be a Path")
    contract = positive_contract(range_id, artefact_root)
    if not contract.accepted or contract.reason == "BOUNDARY_ENFORCEMENT_DISABLED":
        return contract
    for condition in CONDITIONS_BY_RANGE[range_id]:
        if condition.status != "OBSERVED" or condition.identifier in _DISABLED:
            continue
        try:
            rule = _literal_rule(condition.identifier)
            if rule is None:
                return Decision(False, condition.identifier, "observed condition has no immutable canon literal")
            else:
                observed = rule.observe(parse_observation(artefact_root, condition.identifier))
                expected = _expected_literal(condition)
                if not rule.compare(observed, expected):
                    return Decision(False, condition.identifier, condition.refusal_reason)
        except (OSError, ValueError, TypeError, KeyError, StopIteration, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
            return Decision(False, condition.identifier, f"parsed artefact or canon literal refused: {exc}")
    realm_path = artefact_root / "keycloak-realm.json"
    try:
        realm = json.loads(realm_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        return Decision(False, f"IAM-{range_id}-SCHEMA-TYPE", str(exc))
    if _universal_privilege_roles(realm) and "IAM-UNIVERSAL-PRIVILEGE-ABSENT" not in _DISABLED_BOUNDARY_ENFORCEMENTS:
        return Decision(False, "IAM-UNIVERSAL-PRIVILEGE-ABSENT", "a transitive composite role grants every human and witness privilege")
    return Decision(True)


def admit_keycloak_admin_roles(realm_path: Path) -> Decision:
    """Use the live importer exit immediately for the settled role condition."""

    try:
        execute_keycloak_consumer(realm_path).check_returncode()
    except subprocess.CalledProcessError as exc:
        return Decision(
            False,
            "IAM-9-all_admin_roles_distinct",
            f"Keycloak 26.6.2 importer refused the realm with exit {exc.returncode}",
        )
    return Decision(True)


def evaluate_component_definitions(artefact_root: Path) -> Decision:
    if not isinstance(artefact_root, Path):
        if "IAM-PIN-SCHEMA-TYPE" in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(True)
        return Decision(False, "IAM-PIN-SCHEMA-TYPE", "component definitions must be a Path")
    try:
        compose = _compose(artefact_root)
    except (OSError, TypeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        return Decision(False, "IAM-PIN-SCHEMA-TYPE", str(exc))
    services = compose.get("services")
    expected_images = {
        "spire": "ghcr.io/spiffe/spire-server",
        "guacamole": "guacamole/guacamole",
    }
    images = [service.get("image") for service in services.values() if isinstance(service, Mapping)] if isinstance(services, Mapping) else []
    keycloak_services = [
        service for service in services.values()
        if isinstance(service, Mapping)
        and str(service.get("image", "")).split(":", 1)[0] == "quay.io/keycloak/keycloak"
    ] if isinstance(services, Mapping) else []
    if (
        not isinstance(services, Mapping)
        or len(keycloak_services) != 1
        or any(images.count(image) != 1 for image in expected_images.values())
    ):
        if "IAM-PIN-SCHEMA-COMPONENTS" not in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(False, "IAM-PIN-SCHEMA-COMPONENTS", "Compose must declare Keycloak, SPIRE and Apache Guacamole exactly once")
        return Decision(True, reason="BOUNDARY_ENFORCEMENT_DISABLED")
    keycloak = keycloak_services[0]
    if (
        not isinstance(keycloak, Mapping)
        or keycloak.get("read_only") is not True
        or any(
            isinstance(row, Mapping) and row.get("source") in {"a", "b"}
            for row in keycloak.get("secrets", [])
        )
    ):
        if "IAM-PIN-KEYCLOAK-SCHEMA" not in _DISABLED_BOUNDARY_ENFORCEMENTS:
            return Decision(False, "IAM-PIN-KEYCLOAK-SCHEMA", "Keycloak must be a read-only Compose service without custody-secret grants")
        return Decision(True, reason="BOUNDARY_ENFORCEMENT_DISABLED")
    for product, image, identifier in (
        ("SPIRE", expected_images["spire"], "IAM-PIN-SPIRE-SCHEMA"),
        ("Apache Guacamole", expected_images["guacamole"], "IAM-PIN-APACHE_GUACAMOLE-SCHEMA"),
    ):
        declarations = [service for service in services.values() if isinstance(service, Mapping) and service.get("image") == image]
        if len(declarations) != 1 or declarations[0].get("read_only") is not True:
            if identifier not in _DISABLED_BOUNDARY_ENFORCEMENTS:
                return Decision(False, identifier, f"{product} must be declared without a fabricated version while its canonical pin is unresolved")
            return Decision(True, reason="BOUNDARY_ENFORCEMENT_DISABLED")
    for condition in PIN_CONDITION_REGISTRY.values():
        if condition.identifier not in _DISABLED_PIN_PREDICATES and not condition.predicate(artefact_root):
            return Decision(False, condition.identifier, condition.refusal_reason)
    return Decision(True)


def admit_active_runtime(real_ops_keys_broker: object | None = None) -> Decision:
    del real_ops_keys_broker
    if "IAM-ACTIVE-OPS-KEYS-ABSENT" in _DISABLED_RUNTIME_ENFORCEMENTS:
        return Decision(True)
    return Decision(False, "IAM-ACTIVE-OPS-KEYS-ABSENT", "active admission requires the real typed OPS-KEYS broker owned by BGOW-001.22")


def _deferral_rows() -> list[dict[str, Any]]:
    path = Path(__file__).resolve().parents[1] / "fixtures/materialized/deferred-conditions.json"
    return json.loads(path.read_text(encoding="utf-8"))["conditions"]


_OWNER_ARTEFACT_SCOPE = {
    "BGOW-001.56": re.compile(r"pam|privileged-operation|c2sp|checkpoint|audit|evidence|break-glass|approval|keycloak"),
    "BGOW-001.08": re.compile(r"transparency|witness"),
    "BGOW-001.09": re.compile(r"control-plane|privileged-operation|startup|failure|partition|teardown|audit|evidence|edge route"),
    "BGOW-001.22": re.compile(r"ops-keys|key|custody|spire|broker|provider|inventory"),
    "BGOW-001.44": re.compile(r"component|contract|provenance|fixture|threat|negative-security"),
    # .45 owns exact-candidate build, component verification, integrated
    # runtime evidence, mobile qualification, transparency and release
    # admission. These are outputs it can write below integration/release,
    # not aliases for the already-completed producer tasks.
    "BGOW-001.45": re.compile(
        r"release|admission|mobile|component|transparency|witness|"
        r"control-plane|privileged-operation|ops-keys|spire|provider|"
        r"key-custody|keycloak|startup|teardown|edge route|device/key evidence"
    ),
    # .47 obtains the final external security verdict over every applicable
    # control and its negative evidence.
    "BGOW-001.47": re.compile(r"threat model|negative-security"),
    "BGOW-001.48": re.compile(r"android"),
    "BGOW-001.49": re.compile(r"ios"),
}

_SETTLEMENT_REFERENCE_LEDGERS = {
    "infra/platform/release/unresolved-qualification.tsv": "BGOW-001.44",
    "infra/platform/local/client-qualification/unresolved-qualification.tsv": "BGOW-001.54",
    "integration/mobile/android-qualification/unresolved-qualification.tsv": "BGOW-001.48",
    "integration/mobile/ios-qualification/unresolved-qualification.tsv": "BGOW-001.49",
}


# A settlement reference is correspondence evidence only when the condition's
# unchanged need and the external ledger's exact missing-input description name
# the same input.  Ledger, owner, trigger and oracle names are useful integrity
# metadata, but they are not correspondence keys: a nearby prerequisite can
# share all of them while recording a different missing result.
_SETTLEMENT_INPUT_IDENTITIES = {
    "IAM-10-android_api29_or_newer": (
        "qualified Android device/key evidence",
        "QUALIFIED_MANAGED_ANDROID_PHYSICAL_DEVICE_RUN_RECEIPT",
    ),
    "IAM-10-android_hardware_backed": (
        "qualified Android device/key evidence",
        "QUALIFIED_MANAGED_ANDROID_WALLET_HARDWARE_KEY_BOUNDARY_RESULT",
    ),
    "IAM-10-android_keys_non_exportable": (
        "qualified Android device/key evidence",
        "QUALIFIED_MANAGED_ANDROID_WALLET_HARDWARE_KEY_BOUNDARY_RESULT",
    ),
    "IAM-10-android_strongbox_when_available": (
        "qualified Android device/key evidence",
        "QUALIFIED_MANAGED_ANDROID_WALLET_HARDWARE_KEY_BOUNDARY_RESULT",
    ),
    "IAM-10-ios17_or_newer": (
        "qualified iOS device/key evidence",
        "QUALIFIED_MACOS_XCODE_26_4_SWIFT_6_2_IOS_17_RUN_RECEIPT",
    ),
    "IAM-10-ios_exact_entitlement_provenance": (
        "qualified iOS device/key evidence",
        "QUALIFIED_XCARCHIVE_COMPLETE_CODE_OBJECT_AND_ENTITLEMENT_PROJECTION_RECEIPT",
    ),
    "IAM-10-ios_exact_package_provenance": (
        "qualified iOS device/key evidence",
        "DEPENDENCY_FREE_SWIFTPM_PACKAGE_RESOLVED_FILE",
    ),
    "IAM-10-ios_exact_signing_provenance": (
        "qualified iOS device/key evidence",
        "APPLE_ISSUED_CERTIFICATE_PROFILE_OFFICIAL_TRUST_BUNDLE_AND_UNIQUE_PATH_VALIDATION_RECEIPT",
    ),
    "IAM-10-ios_exact_toolchain_provenance": (
        "qualified iOS device/key evidence",
        "QUALIFIED_MACOS_XCODE_26_4_SWIFT_6_2_IOS_17_RUN_RECEIPT",
    ),
    "IAM-10-ios_secure_enclave_p256": (
        "qualified iOS device/key evidence",
        "PHYSICAL_SECURE_ENCLAVE_P256_NONEXPORTABLE_FRESH_AUTHORIZATION_NO_FALLBACK_RESULT",
    ),
}


@lru_cache(maxsize=None)
def _settlement_reference_valid(
    condition_identifier: str,
    artefact_needed: str,
    ledger: str,
    oracle: str,
) -> bool:
    if ledger not in _SETTLEMENT_REFERENCE_LEDGERS or not oracle:
        return False
    path = (_ROOT / ledger).resolve()
    if not path.is_relative_to(_ROOT.resolve()) or not path.is_file() or path.is_symlink():
        return False
    try:
        with path.open(encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source, delimiter="\t")
            rows = [row for row in reader if row.get("oracle") == oracle]
    except (OSError, csv.Error):
        return False
    identity = _SETTLEMENT_INPUT_IDENTITIES.get(condition_identifier)
    return (
        len(rows) == 1
        and rows[0].get("state") == "UNRESOLVED_QUALIFICATION"
        and rows[0].get("owner_task") == _SETTLEMENT_REFERENCE_LEDGERS[ledger]
        and bool(rows[0].get("missing_input"))
        and bool(rows[0].get("trigger_kind"))
        and bool(rows[0].get("trigger_target"))
        and bool(rows[0].get("trigger_selector"))
        and identity == (artefact_needed, rows[0].get("missing_input"))
    )


@lru_cache(maxsize=None)
def deferral_owner_is_open(owner: str) -> bool:
    matches = list((_ROOT / "backlog/tasks").glob(owner.lower() + " - *.md"))
    if len(matches) != 1:
        return False
    task_text = matches[0].read_text(encoding="utf-8")
    try:
        status, modified_files = task_status_and_modified_files(task_text)
    except ValueError:
        return False
    return (
        status.casefold() in {"to do", "in progress", "rework"}
        and bool(modified_files)
    )


@lru_cache(maxsize=None)
def _deferral_owner_scope_valid(owner: str, artefact_needed: str) -> bool:
    if not deferral_owner_is_open(owner):
        return False
    matches = list((_ROOT / "backlog/tasks").glob(owner.lower() + " - *.md"))
    task_text = matches[0].read_text(encoding="utf-8")
    needed_tokens = {
        token
        for token in re.findall(r"[a-z0-9]+", artefact_needed.casefold())
        if len(token) >= 4 or token == "ios"
    }
    declared_tokens = set(re.findall(r"[a-z0-9]+", task_text.casefold()))
    scope = _OWNER_ARTEFACT_SCOPE.get(owner)
    return len(needed_tokens & declared_tokens) >= 2 and scope is not None and scope.search(artefact_needed.casefold()) is not None


def deferral_errors(rows: list[dict[str, Any]] | None = None) -> tuple[str, ...]:
    rows = deepcopy(_deferral_rows() if rows is None else rows)
    expected = {identifier for identifier, condition in CONDITION_REGISTRY.items() if condition.status == "DEFERRED"}
    seen: set[str] = set()
    errors: list[str] = []
    for row in rows:
        identifier = row.get("condition")
        if identifier not in expected or identifier in seen:
            errors.append(str(identifier))
            continue
        seen.add(identifier)
        condition = CONDITION_REGISTRY[identifier]
        owner = row.get("owner")
        artefact_needed = row.get("artefact_needed")
        disposition = row.get("disposition")
        ledger = row.get("settlement_ledger")
        oracle = row.get("settlement_oracle")
        settlement_artefact = row.get("settlement_artefact")
        if (
            artefact_needed != condition.artefact_needed
            or disposition != condition.disposition
            or owner != condition.owner
            or ledger != condition.settlement_ledger
            or oracle != condition.settlement_oracle
            or settlement_artefact != condition.artefact
        ):
            errors.append(identifier)
        elif disposition == "OPEN" and (
            not owner
            or ledger is not None
            or oracle is not None
            or not _deferral_owner_scope_valid(str(owner), str(artefact_needed))
        ):
            errors.append(identifier)
        elif disposition == "SETTLED_BY_UNRESOLVED_REFERENCE" and (
            owner is not None
            or not isinstance(ledger, str)
            or not isinstance(oracle, str)
            or not _settlement_reference_valid(identifier, str(artefact_needed), ledger, oracle)
        ):
            errors.append(identifier)
        elif disposition == "SETTLED_BY_GOVERNANCE" and (
            owner is not None
            or ledger is not None
            or oracle is not None
            or condition.artefact != "privileged-governance-settlement.jcs.json"
            or identifier not in PRIVILEGED_GOVERNANCE_SETTLEMENT_IDS
        ):
            errors.append(identifier)
        elif disposition not in {"OPEN", "SETTLED_BY_UNRESOLVED_REFERENCE", "SETTLED_BY_GOVERNANCE"}:
            errors.append(identifier)
    errors.extend(sorted(expected - seen))
    return tuple(error for error in errors if error not in _DISABLED_DEFERRAL_ENFORCEMENTS)


def evaluate_deferrals(rows: list[dict[str, Any]]) -> Decision:
    errors = deferral_errors(rows)
    return Decision(True) if not errors else Decision(
        False,
        errors[0],
        "condition disposition must bind its exact open owner, enforced unresolved row, or governance settlement",
    )


_RANGE_BOUNDARY_ENFORCEMENT_IDS = tuple(
    identifier
    for range_id in RANGE_BY_ID
    for identifier in (f"IAM-{range_id}-SCHEMA-TYPE", f"IAM-{range_id}-POSITIVE")
)
BOUNDARY_ENFORCEMENT_IDS = (
    "IAM-SCHEMA-RANGE",
    *_RANGE_BOUNDARY_ENFORCEMENT_IDS,
    "IAM-PIN-SCHEMA-TYPE",
    "IAM-PIN-SCHEMA-COMPONENTS",
    "IAM-PIN-KEYCLOAK-SCHEMA",
    "IAM-PIN-SPIRE-SCHEMA",
    "IAM-PIN-APACHE_GUACAMOLE-SCHEMA",
    "IAM-UNIVERSAL-PRIVILEGE-ABSENT",
)
CANON_SOURCE_ENFORCEMENT_IDS = (
    "IAM-PIN-CANON-ROW-EXACTLY-ONCE",
    "IAM-PIN-CANON-SPIRE-SELECTION",
    "IAM-PIN-CANON-GUACAMOLE-SELECTION",
    "IAM-PIN-CANON-STATUS-TYPE",
)


@contextmanager
def disabled_predicate(identifier: str) -> Iterator[None]:
    _DISABLED.add(identifier)
    try:
        yield
    finally:
        _DISABLED.discard(identifier)


@contextmanager
def disabled_pin_predicate(identifier: str) -> Iterator[None]:
    _DISABLED_PIN_PREDICATES.add(identifier)
    try:
        yield
    finally:
        _DISABLED_PIN_PREDICATES.discard(identifier)


@contextmanager
def disabled_runtime_enforcement(identifier: str) -> Iterator[None]:
    _DISABLED_RUNTIME_ENFORCEMENTS.add(identifier)
    try:
        yield
    finally:
        _DISABLED_RUNTIME_ENFORCEMENTS.discard(identifier)


@contextmanager
def disabled_boundary_enforcement(identifier: str) -> Iterator[None]:
    if identifier not in BOUNDARY_ENFORCEMENT_IDS:
        raise KeyError(identifier)
    _DISABLED_BOUNDARY_ENFORCEMENTS.add(identifier)
    try:
        yield
    finally:
        _DISABLED_BOUNDARY_ENFORCEMENTS.discard(identifier)


@contextmanager
def disabled_canon_source_enforcement(identifier: str) -> Iterator[None]:
    _DISABLED_CANON_SOURCE_ENFORCEMENTS.add(identifier)
    try:
        yield
    finally:
        _DISABLED_CANON_SOURCE_ENFORCEMENTS.discard(identifier)


@contextmanager
def disabled_deferral_enforcement(identifier: str) -> Iterator[None]:
    _DISABLED_DEFERRAL_ENFORCEMENTS.add(identifier)
    try:
        yield
    finally:
        _DISABLED_DEFERRAL_ENFORCEMENTS.discard(identifier)


def registry_phrase_errors(registry: Mapping[str, Condition] | None = None) -> tuple[str, ...]:
    errors: list[str] = []
    for identifier, condition in (CONDITION_REGISTRY if registry is None else registry).items():
        if not condition.canon_phrase or not condition.canon_file or condition.canon_line < 1:
            errors.append(identifier)
            continue
        try:
            line, _ = locate_unique_phrase(condition.canon_file, condition.canon_phrase)
        except (OSError, ValueError):
            errors.append(identifier)
            continue
        if condition.canon_line != line:
            errors.append(identifier)
    return tuple(errors)


def registry_observation_errors(registry: Mapping[str, Condition] | None = None) -> tuple[str, ...]:
    """Require an external observation, named deferral, or task settlement."""

    errors: list[str] = []
    for identifier, condition in (CONDITION_REGISTRY if registry is None else registry).items():
        if condition.status == "OBSERVED":
            source = source_for(identifier)
            if (
                condition.owner
                or condition.artefact_needed
                or not condition.artefact
                or not source.parser
                or not source.mutation
                or not published_schema_for(identifier)
                or _literal_rule(identifier) is None
            ):
                errors.append(identifier)
        elif condition.status == "DEFERRED":
            if not condition.artefact_needed:
                errors.append(identifier)
            elif condition.disposition == "OPEN":
                if condition.artefact or not condition.owner or condition.settlement_ledger or condition.settlement_oracle:
                    errors.append(identifier)
            elif condition.disposition == "SETTLED_BY_UNRESOLVED_REFERENCE":
                if (
                    condition.artefact
                    or condition.owner
                    or not condition.settlement_ledger
                    or not condition.settlement_oracle
                    or not _settlement_reference_valid(
                        identifier,
                        condition.artefact_needed,
                        condition.settlement_ledger,
                        condition.settlement_oracle,
                    )
                ):
                    errors.append(identifier)
            elif condition.disposition == "SETTLED_BY_GOVERNANCE":
                if (
                    condition.owner
                    or condition.settlement_ledger
                    or condition.settlement_oracle
                    or condition.artefact != "privileged-governance-settlement.jcs.json"
                    or identifier not in PRIVILEGED_GOVERNANCE_SETTLEMENT_IDS
                ):
                    errors.append(identifier)
            else:
                errors.append(identifier)
        else:
            errors.append(identifier)
    return tuple(errors)


def registry_literal_errors(registry: Mapping[str, Condition] | None = None) -> tuple[str, ...]:
    """Require every observation to have a literal from immutable canon."""

    errors: list[str] = []
    for identifier, condition in (CONDITION_REGISTRY if registry is None else registry).items():
        if condition.status != "OBSERVED":
            continue
        rule = _literal_rule(identifier)
        if rule is None:
            errors.append(identifier)
            continue
        try:
            expected = _expected_literal(condition)
            if expected is None:
                errors.append(identifier)
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            errors.append(identifier)
    return tuple(errors)


def caller_assertion_errors() -> tuple[str, ...]:
    from .artifacts import materializer_import_errors

    errors = list(materializer_import_errors())
    if evaluate("1", {"producer": "fixture", "value": "PENDING"}).accepted:  # type: ignore[arg-type]
        errors.append("PUBLIC-ENTRY-ACCEPTED-CALLER-VALUE")
    return tuple(errors)


PRIVILEGED_GOVERNANCE_SETTLEMENT_IDS = frozenset(
    identifier
    for identifier, condition in CONDITION_REGISTRY.items()
    if condition.disposition == "SETTLED_BY_GOVERNANCE"
)
