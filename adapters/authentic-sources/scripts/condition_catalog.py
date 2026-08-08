"""Pinned 245-condition catalogue and conservative observation classification.

Canon anchors are report data and are checked for staleness only.  They never
select a parser, a path, a status, or an expected value.  Observed status comes
only from an external path authority.  Deferral settlement prose is
documentation and is never evaluated by the harness.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import re
from typing import Iterable


ROOT = Path(os.environ["BGOW_REPOSITORY_ROOT"]) if "BGOW_REPOSITORY_ROOT" in os.environ else next(
    (parent for parent in Path(__file__).resolve().parents if (parent / "backlog/tasks").is_dir()),
    Path("/workspace"),
)
ADAPTER_ROOT = Path(__file__).resolve().parents[1]
TASK = "backlog/tasks/bgow-001.12 - Implement-synthetic-authentic-source-adapter.md"
PROFILE = "baseline/test-profiles/onboarding-synthetic-v1.yaml"
COMPONENT = "docs/components/adp-reg.md"
DEC005 = "docs/governance/decisions/DEC-005.md"
DEC014 = "docs/governance/decisions/DEC-014.md"
INTERFACES = "docs/architecture/interfaces.md"
SERVICES = "docs/requirements/services.md"
EXT_AUTH = "docs/integrations/ext-auth-source.md"
EXT_TS11 = "docs/integrations/ext-ts11.md"
ACC = "docs/requirements/acceptance-criteria.md"
JOURNEYS = "docs/architecture/journeys.md"
RISKS = "docs/governance/risks.md"


@dataclass(frozen=True)
class Blueprint:
    identifier: str
    title: str
    file: str
    line: int
    end_line: int | None = None
    owner: str = "BGOW-001.17"
    artefact: str = "black-box onboarding transcript with ordered call/state/network observations"


@dataclass(frozen=True)
class TaskMetadata:
    status: str


@lru_cache(maxsize=None)
def task_metadata(identifier: str) -> TaskMetadata | None:
    matches = tuple((ROOT / "backlog/tasks").glob(f"{identifier.lower()} - *.md"))
    if len(matches) != 1:
        return None
    text = matches[0].read_text(encoding="utf-8")
    status_match = re.search(r"^status:\s*(.+)$", text, re.MULTILINE)
    if status_match is None:
        return None
    return TaskMetadata(status_match.group(1).strip())


def _rows(prefix: str, titles: Iterable[str], file: str, line: int, **kwargs: object) -> list[Blueprint]:
    return [Blueprint(f"{prefix}-{index:02d}", title, file, line, **kwargs) for index, title in enumerate(titles, 1)]


T = [
    Blueprint(
        f"T-{index:02d}", title, TASK, line, owner=owner,
        artefact=artefact,
    )
    for index, (title, line, owner, artefact) in enumerate(
        [
            ("accept only generated records", 58, "BGOW-001.17", "generator-to-adapter black-box provenance transcript"),
            ("accept only reserved SYN identifiers", 58, "BGOW-001.17", "black-box non-SYN admission attempt"),
            ("bind exact version", 58, "BGOW-001.14", "SVC-PID consumption evidence exposing the bound source/schema/record versions"),
            ("bind exact source authority", 58, "BGOW-001.14", "SVC-PID binding-preimage evidence for authenticated source authority"),
            ("bind exact purpose", 58, "BGOW-001.17", "CTR-003 producer/consumer transcript proving result-to-request purpose binding"),
            ("bind exact audience", 58, "BGOW-001.14", "SVC-PID authorization and issuance-binding preimage evidence exposing audience"),
            ("bind exact issuance transaction", 58, "BGOW-001.17", "cross-transaction substitution transcript through real components"),
            ("bind exact source time", 58, "BGOW-001.14", "SVC-PID snapshot-consumption evidence exposing retrieval and validity times"),
            ("bind exact provenance", 58, "BGOW-001.14", "producer/consumer snapshot and provenance-digest evidence"),
            ("partial result fails closed", 59, "BGOW-001.17", "real-component partial-result fault transcript"),
            ("ambiguous result fails closed", 59, "BGOW-001.17", "real-component duplicate-candidate fault transcript"),
            ("stale result fails closed", 59, "BGOW-001.17", "clocked stale-result black-box transcript"),
            ("wrong authority fails closed", 59, "BGOW-001.17", "wrong-authority black-box transcript with authenticated source identity"),
            ("wrong schema fails closed", 59, "BGOW-001.17", "schema-skew black-box transcript"),
            ("wrong binding fails closed", 59, "BGOW-001.17", "result substitution black-box transcript"),
            ("no operator free-text override", 59, "BGOW-001.17", "route and request-surface inventory plus override attempt"),
            ("no real endpoint", 60, "BGOW-001.45", "release-candidate image, configuration and route inventory"),
            ("no real credential", 60, "BGOW-001.45", "release-candidate image and secret inventory"),
            ("no PII-derived fixture", 60, "BGOW-001.45", "release-candidate fixture provenance inventory"),
            ("no external egress", 60, "BGOW-001.17", "runtime packet capture over the composed topology"),
            ("no production source fallback", 60, "BGOW-001.17", "source-outage route and effect transcript"),
            ("catalogue rejects before fetch", 61, "BGOW-001.17", "ordered catalogue-attempt network/effect transcript"),
            ("catalogue rejects before state", 61, "BGOW-001.17", "ordered catalogue-attempt state transcript"),
            ("reproducible contract evidence", 61, "BGOW-001.23", "typed immutable evidence batch over repeated CTR-003 runs"),
            ("deletion behavior", 61, "BGOW-001.36", "teardown purge and non-resurrection evidence"),
        ],
        1,
    )
]


S = [
    Blueprint("S-01", "select synthetic-registry-v1", PROFILE, 356, owner="BGOW-001.17", artefact="CTR-003 lookup envelope"),
    Blueprint("S-02", "snapshot domain is BGOW_PID_SOURCE_PROFILE_SNAPSHOT_V1", PROFILE, 2448, owner="BGOW-001.14", artefact="SVC-PID-consumed source snapshot under a published snapshot schema"),
    Blueprint("S-03-RFC8785", "snapshot uses RFC 8785 canonical serialization", PROFILE, 2449, owner="BGOW-001.17", artefact="stored source snapshot bytes"),
    Blueprint("S-03-UTF8", "snapshot uses UTF-8", PROFILE, 2449, owner="BGOW-001.17", artefact="stored source snapshot bytes"),
]
for number, title, line in [
    (4, "snapshot has domain", 2451), (5, "snapshot has source profile", 2452),
    (6, "snapshot has source record version", 2453), (7, "snapshot has canonical PID record", 2454),
    (8, "record has source ID", 2456), (9, "record has retrieval time", 2457),
    (10, "record has valid-from time", 2458), (11, "record has valid-until time", 2459),
    (12, "record has match result", 2460), (13, "record has claims", 2461),
    (14, "record has provenance", 2462), (15, "record has family name", 2464),
    (16, "record has given name", 2465), (17, "record has birth date", 2466),
    (18, "record has birth place", 2467), (19, "record has nationality", 2468),
    (20, "record has issuing authority claim", 2469), (21, "record has issuing country", 2470),
    (22, "record has portrait", 2471), (23, "optional PAN uses canonical member", 2472),
    (24, "absent optional claim is absent rather than null", 2473),
    (25, "provenance keys equal present claim keys", 2474),
    (26, "provenance entry has source field", 2476),
    (27, "provenance entry has source record version", 2477),
]:
    S.append(Blueprint(f"S-{number:02d}", title, PROFILE, line, owner="BGOW-001.14", artefact="SVC-PID-consumed source snapshot under a published snapshot schema"))
S.extend(
    [
        Blueprint("S-28-SHA256", "snapshot digest uses SHA-256", PROFILE, 2478, owner="BGOW-001.23", artefact="typed hash-operation transcript binding algorithm and exact input bytes"),
        Blueprint("S-28-CANONICAL-JSON", "snapshot digest input is canonical JSON", PROFILE, 2478, owner="BGOW-001.23", artefact="typed hash-operation transcript binding exact input bytes"),
        Blueprint("S-28-LOWERCASE-HEX", "snapshot digest is lowercase hexadecimal", PROFILE, 2478, owner="BGOW-001.17", artefact="CTR-003 lookup envelope"),
        Blueprint("S-29-SVC-PID", "snapshot scope is SVC-PID only", PROFILE, 2479, owner="BGOW-001.14", artefact="SVC-PID payload and route inventory"),
        Blueprint("S-29-PROTECTED", "snapshot is protected", PROFILE, 2479, owner="BGOW-001.23", artefact="protected evidence-store access transcript"),
        Blueprint("S-29-INTERNAL-EVIDENCE", "snapshot is internal evidence only", PROFILE, 2479, owner="BGOW-001.23", artefact="evidence route and payload inventory"),
        Blueprint("S-29-NO-GRANT", "snapshot never enters a grant", PROFILE, 2479, owner="BGOW-001.15", artefact="PoA grant payload under its published schema"),
        Blueprint("S-29-NO-CROSS-SERVICE", "snapshot never crosses service boundary", PROFILE, 2479, owner="BGOW-001.17", artefact="cross-service payload inventory"),
        Blueprint("S-30-PURPOSE-ENVELOPE", "purpose is an envelope field", INTERFACES, 641, 643, owner="BGOW-001.17", artefact="CTR-003 producer/consumer envelopes"),
        Blueprint("S-30-AUTHORIZATION-ENVELOPE", "authorization is an envelope field", INTERFACES, 641, 643, owner="BGOW-001.17", artefact="CTR-003 producer/consumer envelopes"),
        Blueprint("S-30-TRANSACTION-ENVELOPE", "opaque transaction binding is an envelope field", INTERFACES, 641, 643, owner="BGOW-001.17", artefact="CTR-003 producer/consumer envelopes"),
        Blueprint("S-31-NO-PURPOSE-SNAPSHOT", "purpose is absent from source snapshot", INTERFACES, 641, 643, owner="BGOW-001.14", artefact="snapshot validated by a published closed schema"),
        Blueprint("S-31-NO-AUTHORIZATION-SNAPSHOT", "authorization is absent from source snapshot", INTERFACES, 641, 643, owner="BGOW-001.14", artefact="snapshot validated by a published closed schema"),
        Blueprint("S-31-NO-TRANSACTION-SNAPSHOT", "transaction binding is absent from source snapshot", INTERFACES, 641, 643, owner="BGOW-001.14", artefact="snapshot validated by a published closed schema"),
        Blueprint("S-32-LAWFUL-BASIS-POLICY", "lawful basis remains in policy contract", INTERFACES, 643, 644, owner="BGOW-001.14", artefact="policy and snapshot payload comparison"),
        Blueprint("S-32-CONTROLLER-POLICY", "controller data remains in policy contract", INTERFACES, 643, 644, owner="BGOW-001.14", artefact="policy and snapshot payload comparison"),
        Blueprint("S-33-NO-LAWFUL-BASIS-PROVENANCE", "lawful basis is not registry provenance", INTERFACES, 643, 645, owner="BGOW-001.14", artefact="snapshot provenance under a published schema"),
        Blueprint("S-33-NO-CONTROLLER-PROVENANCE", "controller data is not registry provenance", INTERFACES, 643, 645, owner="BGOW-001.14", artefact="snapshot provenance under a published schema"),
        Blueprint("S-34-CURRENT-RECORD", "bind the current record", SERVICES, 22, owner="BGOW-001.14", artefact="SVC-PID binding-preimage and current-record state"),
        Blueprint("S-34-OPAQUE-REFERENCE", "bind through opaque references", SERVICES, 22, owner="BGOW-001.17", artefact="cross-service payload and store inventory"),
        Blueprint("S-35-WALLET-UNIT", "bind target Wallet Unit", SERVICES, 22, owner="BGOW-001.14", artefact="SVC-PID authorization/binding preimage"),
        Blueprint("S-35-TARGET-KEY", "bind target key", SERVICES, 22, owner="BGOW-001.14", artefact="SVC-PID authorization/binding preimage"),
        Blueprint("S-36", "canonical dates are ISO YYYY-MM-DD", DEC005, 81, owner="BGOW-001.14", artefact="source snapshot under published claim schema"),
        Blueprint("S-37-COUNTRY", "country is ISO 3166-1 alpha-2", DEC005, 81, 82, owner="BGOW-001.14", artefact="source snapshot under published claim schema"),
        Blueprint("S-37-NATIONALITY", "nationality is ISO 3166-1 alpha-2", DEC005, 81, 82, owner="BGOW-001.14", artefact="source snapshot under published claim schema"),
        Blueprint("S-38", "strings are Unicode NFC", DEC005, 82, owner="BGOW-001.14", artefact="decoded snapshot string values plus normalization transcript"),
        Blueprint("S-39-LOCALE-PROJECTION", "transliteration is a separate locale projection", DEC005, 82, 83, owner="BGOW-001.14", artefact="source and locale-projection pair"),
        Blueprint("S-39-PROVENANCE", "locale projection has provenance", DEC005, 82, 83, owner="BGOW-001.14", artefact="locale projection under its producer schema"),
        Blueprint("S-39-SOURCE-SPELLING", "locale projection never overwrites source spelling", DEC005, 82, 83, owner="BGOW-001.14", artefact="source and locale-projection comparison"),
    ]
)


F = [
    Blueprint("F-03", "missing mandatory field fails", DEC005, 84, owner="BGOW-001.17", artefact="missing-claim black-box transcript"),
    Blueprint("F-04", "invalid encoding fails", DEC005, 84, owner="BGOW-001.17", artefact="invalid-encoding black-box transcript"),
    Blueprint("F-08", "stale discovery fails", COMPONENT, 64, owner="BGOW-001.17", artefact="clocked discovery transcript"),
    Blueprint("F-09", "unavailable source fails", COMPONENT, 64, owner="BGOW-001.17", artefact="source-outage transcript"),
    Blueprint("F-10", "failed signature fails", COMPONENT, 65, owner="BGOW-001.17", artefact="signed discovery/provenance carrier plus invalid-signature transcript"),
    Blueprint("F-11", "missing authorization fails", COMPONENT, 65, owner="BGOW-001.17", artefact="CTR-003 missing-authorization request transcript"),
    Blueprint("F-12-MISSING", "missing transaction binding fails", COMPONENT, 65, 66, owner="BGOW-001.17", artefact="CTR-003 missing-binding transcript"),
    Blueprint("F-14-SOURCE", "unknown source fails", COMPONENT, 43, owner="BGOW-001.17", artefact="unknown-source black-box transcript"),
    Blueprint("F-14-PROFILE", "unknown profile fails", COMPONENT, 43, owner="BGOW-001.17", artefact="unknown-profile black-box transcript"),
    Blueprint("F-15", "failed provenance blocks before issuance", COMPONENT, 43, owner="BGOW-001.17", artefact="ordered provenance-failure/issuance transcript"),
    Blueprint("F-16", "unofficial cache is not equivalent", EXT_AUTH, 42, 43, owner="BGOW-001.17", artefact="outage and cache-substitution transcript"),
    Blueprint("F-17", "manual database query is not equivalent", EXT_AUTH, 42, 43, owner="BGOW-001.45", artefact="release route/admin/image inventory and negative attempt"),
    Blueprint("F-18", "cached result does not outlive source policy", COMPONENT, 83, 84, owner="BGOW-001.17", artefact="clocked cache-consumption transcript"),
    Blueprint("F-19", "retry is bounded", COMPONENT, 66, 67, owner="BGOW-001.17", artefact="fault transcript with call cardinality"),
    Blueprint("F-20", "retry is idempotent", COMPONENT, 66, 67, owner="BGOW-001.17", artefact="retry state/effect transcript"),
    Blueprint("F-21", "manual remediation cannot silently convert ambiguity", COMPONENT, 67, 68, owner="BGOW-001.17", artefact="authenticated remediation transition transcript"),
    Blueprint("F-23", "audit references omit attribute values", COMPONENT, 31, owner="BGOW-001.07", artefact="allowlisted audit stream and attribute canary"),
    Blueprint("F-24", "remediation references omit attribute values", COMPONENT, 31, owner="BGOW-001.13", artefact="remediation payload under its published schema"),
    Blueprint("F-25-LOGS", "logs omit raw PID attributes", DEC005, 126, owner="BGOW-001.07", artefact="runtime logs and PID canary scan"),
    Blueprint("F-25-EVIDENCE", "evidence omits raw PID attributes", DEC005, 126, owner="BGOW-001.23", artefact="typed evidence batch and PID canary scan"),
    Blueprint("F-26", "bulk population copies are prohibited", EXT_AUTH, 36, 37, owner="BGOW-001.17", artefact="runtime stores and traffic inventory"),
    Blueprint("F-27", "unrelated attributes are prohibited", EXT_AUTH, 36, 37, owner="BGOW-001.17", artefact="request/result attribute allowlist transcript"),
    Blueprint("F-28", "durable identity hashes are prohibited", EXT_AUTH, 36, 37, owner="BGOW-001.23", artefact="durable store schema/content inventory"),
]


B_NAMES = [
    "real data prohibited", "production-like personal data prohibited", "production-derived fixtures prohibited",
    "pseudonymised real data prohibited", "anonymised production extracts prohibited", "no external-source call",
    "reject real-source attempt before egress", "no authentic-source claim", "no real-identity claim", "no LoA High claim",
    "no bypass of ADP-REG", "attribute values are transient", "durable record contains source ID",
    "transient raw state is at most 15 minutes", "purge completes within 24 hours", "application-domain backup prohibited",
    "bounded evidence retained at most 180 days", "audit/evidence uses only run-scoped opaque references",
    "account/person mapping cannot be reconstructed", "non-synthetic input stops environment",
    "shared public environment stops environment", "real endpoint stops environment", "real root stops environment",
    "ambiguous provenance stops environment", "real connector flag requires scoped expiring immutable approval",
    "no catalogue resolver", "no external catalogue fetch surface", "no catalogue cache", "no catalogue service deployment",
    "no catalogue state", "TS11 ingestion executable-disabled", "TS11 resolution executable-disabled",
    "TS11 external fetch executable-disabled", "accept exact PID manifest version", "accept local PID manifest only", "accept pinned PID manifest only",
    "no SVC-CATALOG client", "deterministic no-route result", "reject before process call", "reject before endpoint call",
    "reject before credential use", "reject before queue", "exact-result fixture exists", "missing-transaction fixture exists",
    "non-SYN rejection test exists", "ambiguous-provenance rejection test exists", "network-traffic absence test exists",
    "real-credential absence test exists", "authentic-source-claim absence test exists", "component ownership information exists",
    "all dossier references exist", "COMPONENT manifest exists", "COMPONENT manifest is unique", "COMPONENT manifest is regular",
    "COMPONENT manifest is tracked", "COMPONENT manifest is JCS-canonicalizable", "COMPONENT schema-version field exists",
    "COMPONENT has no extra fields", "COMPONENT validates", "COMPONENT uses indexed schema", "COMPONENT schema has no remote refs",
    "COMPONENT ID matches registry", "COMPONENT path matches registry", "COMPONENT activation matches registry",
    "generated registry is deterministic", "shared endpoint rejects", "shared root rejects", "state persists only until teardown",
    "TS11 request rejects", "payload-leakage canary", "identifier-leakage canary", "operational logs expire after 30 days",
    "validation reports are not stored",
]
assert len(B_NAMES) == 73


def _b_anchor(index: int) -> tuple[str, int, int | None, str, str]:
    if index <= 2: return (PROFILE, 28 + index - 1, None, "BGOW-001.45", "release-candidate admission and fixture provenance inventory")
    if index <= 5: return (DEC014 if index == 5 else PROFILE, 45 if index == 5 else 264 + index, None, "BGOW-001.45", "release-candidate fixture provenance inventory")
    if index == 6: return (COMPONENT, 16, 18, "BGOW-001.17", "composed-runtime route and network transcript")
    if index == 7: return (EXT_AUTH, 43, 45, "BGOW-001.17", "ordered real-source-attempt network transcript")
    if index == 8: return (COMPONENT, 17, 18, "BGOW-001.17", "composed-runtime output/log/evidence claim inventory")
    if index == 9: return (COMPONENT, 18, None, "BGOW-001.17", "composed-runtime output/log/evidence claim inventory")
    if index == 10: return (SERVICES, 22, None, "BGOW-001.17", "composed-runtime output/log/evidence claim inventory")
    if index == 11: return (EXT_AUTH, 57, 58, "BGOW-001.17", "composed-runtime route transcript")
    if index <= 13: return (COMPONENT, 54, 56, "BGOW-001.23", "typed store schema and lifecycle evidence")
    if index == 14: return (PROFILE, 269, None, "BGOW-001.17", "clocked raw-state store transcript")
    if index <= 16: return (DEC014, 59, 61, "BGOW-001.36", "teardown purge/restore evidence")
    if index <= 19: return (DEC014, 62, 65, "BGOW-001.23", "typed evidence retention and re-identification transcript")
    if index <= 24: return (DEC014, 70, 72, "BGOW-001.17", "fail-closed environment admission transcript")
    if index == 25: return (RISKS, 34, None, "BGOW-001.45", "release admission configuration and approval inventory")
    if index <= 30: return (INTERFACES, 180, None, "BGOW-001.45", "release image/configuration/state inventory")
    if index <= 33: return (SERVICES, 46, None, "BGOW-001.17", "black-box TS11 invocation transcript")
    if index <= 36: return (SERVICES, 46, None, "BGOW-001.45", "release-bound local PID manifest and consumer transcript")
    if index == 37: return (COMPONENT, 44, None, "BGOW-001.45", "release dependency/image inventory")
    if index <= 42: return (JOURNEYS, 1025, 1029, "BGOW-001.17", "ordered no-route effect transcript")
    if index <= 49: return (COMPONENT, 80, 86, "BGOW-001.52", "portable contract-suite execution evidence")
    if index <= 64: return (ACC, 63, None, "BGOW-001.45", "exact release candidate filesystem/schema/registry verification")
    if index == 65: return (ACC, 64, None, "BGOW-001.17", "two byte-identical generated registry executions")
    if index <= 67: return (ACC, 64, None, "BGOW-001.17", "shared endpoint/root admission transcript")
    if index == 68: return (ACC, 64, None, "BGOW-001.36", "teardown state disappearance evidence")
    if index == 69: return (ACC, 75, None, "BGOW-001.17", "black-box TS11 request transcript")
    if index <= 71: return (DEC014, 54, 56, "BGOW-001.07", "runtime canary capture")
    if index == 72: return (PROFILE, 271, None, "BGOW-001.07", "clocked operational-log lifecycle evidence")
    return (PROFILE, 273, None, "BGOW-001.23", "evidence/store inventory showing no validation report")


B: list[Blueprint] = []
for index, title in enumerate(B_NAMES, 1):
    file, line, end, owner, artefact = _b_anchor(index)
    B.append(Blueprint(f"B-{index:02d}", title, file, line, end, owner, artefact))


G_NAMES = [
    "security audit retained at most 180 days", "optional claims excluded by default", "optional claim requires versioned policy",
    "identifier has no EGN/LNCh structure", "identifier has no EGN/LNCh checksum", "identifier is not confusable with national ID",
    "durable record contains schema version", "durable record contains policy version", "durable record contains opaque request reference",
    "durable record contains purpose reference", "durable record contains transaction reference", "durable record contains timestamps",
    "durable record contains verifiable provenance", "no catalogue image", "no TS11 source worker", "no TS11 endpoint",
    "no TS11 credential", "not-found fixture exists", "partial fixture exists", "ambiguous fixture exists", "schema-drift fixture exists",
    "replay fixture exists", "expired-authorization fixture exists", "source-outage fixture exists", "provenance-tamper fixture exists",
    "log-attribute-absence fixture exists", "substituted-transaction fixture exists", "cross-session-transaction fixture exists",
    "missing-purpose fixture exists", "substituted-purpose fixture exists", "cross-session-purpose fixture exists",
    "retention/deletion evidence exists", "external connector absence evidence exists", "credential absence evidence exists",
    "endpoint and network absence evidence exists", "dossier has interface information", "dossier has data information",
    "dossier has key information", "dossier has trust information", "dossier has dependency information",
    "dossier has verification information", "dossier has threat-model information", "dossier has deployment information",
    "dossier has deviation information", "manifest has component ID", "manifest has profile ID", "manifest has execution overlays",
    "manifest has implementation-lock rows", "implementation-lock rows are sorted", "implementation-lock rows are unique",
    "implementation-lock rows are native", "synthetic source is labelled SYNTHETIC_ONLY", "no generic source dump", "no public event",
    "route only through approved connector/profile version", "connector/profile version is immutable", "validate discovery metadata",
    "validate endpoint choice", "record discovery metadata", "record endpoint choice", "verify authorization before source access",
    "cache only signed discovery material", "cache only approved discovery material", "missing workload authority fails closed",
    "telemetry outside allowlist rejects", "do not infer issuer authority", "no future catalogue/adapter route process",
]
assert len(G_NAMES) == 67


def _g_anchor(index: int) -> tuple[str, int, int | None, str, str]:
    if index == 1: return (RISKS, 38, None, "BGOW-001.07", "clocked immutable audit-store evidence")
    if index <= 3: return (DEC005, 48, 50, "BGOW-001.14", "claim/policy producer transcript")
    if index <= 6: return (DEC005, 77, 80, "BGOW-001.17", "identifier generation and admission transcript")
    if index <= 13: return (COMPONENT, 54, 56, "BGOW-001.23", "typed durable-store schema and content")
    if index <= 17: return (EXT_TS11, 18, 19, "BGOW-001.45", "release image/process/route/secret inventory")
    if index <= 31: return (COMPONENT, 80, 86, "BGOW-001.52", "portable contract-suite execution evidence")
    if index <= 35: return (EXT_AUTH, 49, 53, "BGOW-001.45", "release evidence and runtime absence inventory")
    if index <= 51: return (ACC, 63, None, "BGOW-001.45", "release candidate dossier/manifest verification")
    if index == 52: return (ACC, 24, None, "BGOW-001.17", "cross-component outcome under consumer schema")
    if index == 53: return (INTERFACES, 152, None, "BGOW-001.14", "closed source snapshot/result schema and payload")
    if index == 54: return (INTERFACES, 152, None, "BGOW-001.17", "event/topic/runtime inventory")
    if index <= 56: return (COMPONENT, 27, None, "BGOW-001.45", "release route/profile inventory")
    if index <= 60: return (COMPONENT, 28, None, "BGOW-001.17", "discovery/endpoint decision and state transcript")
    if index == 61: return (COMPONENT, 29, None, "BGOW-001.17", "ordered source-access transcript")
    if index <= 63: return (COMPONENT, 35, 36, "BGOW-001.17", "discovery cache content and signature transcript")
    if index <= 65: return (COMPONENT, 45, None, "BGOW-001.17", "workload-authority and telemetry negative transcript")
    if index == 66: return (COMPONENT, 100, 101, "BGOW-001.17", "source/issuer authority comparison transcript")
    return (JOURNEYS, 26, None, "BGOW-001.45", "release process/image/route inventory")


G: list[Blueprint] = []
for index, title in enumerate(G_NAMES, 1):
    file, line, end, owner, artefact = _g_anchor(index)
    G.append(Blueprint(f"G-{index:02d}", title, file, line, end, owner, artefact))


BLUEPRINTS = tuple(T + S + F + B + G)
def pinned_counts_from_plan() -> dict[str, int]:
    text = (ROOT / TASK).read_text(encoding="utf-8")
    rows = re.findall(r"^\| ([TSFBG]) \| [^|]+ \| (\d+) \|$", text, re.MULTILINE)
    counts = {block: int(count) for block, count in rows}
    if set(counts) != {"T", "S", "F", "B", "G"}:
        raise ValueError("BGOW-001.12 Plan does not contain all pinned block totals")
    return counts


DECLARED_COUNTS = pinned_counts_from_plan()
ACTUAL_COUNTS = {"T": len(T), "S": len(S), "F": len(F), "B": len(B), "G": len(G)}
assert ACTUAL_COUNTS == DECLARED_COUNTS
assert len(BLUEPRINTS) == 245
assert len({row.identifier for row in BLUEPRINTS}) == 245


OBSERVED_SOURCES = {
    "S-01": {
        "artefact": "adapter-emitted CTR-003 lookup request",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/source_profile_id",
        "expected": "synthetic-registry-v1",
        "predicate": "schema-fixed /payload/source_profile_id equals the immutable profile literal synthetic-registry-v1",
    },
    "S-03-RFC8785": {
        "artefact": "adapter-emitted snapshot_jcs",
        "schema": "RFC 8785 JCS canonicalisation",
        "publisher": "IETF RFC 8785",
        "path": "whole document bytes",
        "expected": "RFC8785_JCS_UTF8",
        "predicate": "parsed emitted snapshot re-canonicalises byte-identically under RFC 8785",
    },
    "S-03-UTF8": {
        "artefact": "adapter-emitted snapshot_jcs",
        "schema": "RFC 8785 section 3.2.4 UTF-8 generation",
        "publisher": "IETF RFC 8785",
        "path": "whole document bytes",
        "expected": "RFC8785_JCS_UTF8",
        "predicate": "emitted snapshot bytes decode as strict UTF-8",
    },
    "S-28-SHA256": {
        "artefact": "adapter-emitted CTR-003 lookup request and snapshot_jcs",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/source_snapshot_digest",
        "expected": "SHA256_CANONICAL_JSON_LOWERCASE_HEX",
        "predicate": "schema-fixed digest equals an independent SHA-256 recomputation over the emitted snapshot bytes",
    },
    "S-28-CANONICAL-JSON": {
        "artefact": "adapter-emitted CTR-003 lookup request and snapshot_jcs",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "snapshot_jcs exact digest input bytes",
        "expected": "SHA256_CANONICAL_JSON_LOWERCASE_HEX",
        "predicate": "emitted digest input parses and re-canonicalises byte-identically before independent recomputation",
    },
    "S-28-LOWERCASE-HEX": {
        "artefact": "adapter-emitted CTR-003 lookup request",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/source_snapshot_digest",
        "expected": "SHA256_CANONICAL_JSON_LOWERCASE_HEX",
        "predicate": "schema-fixed snapshot digest is exactly 64 lowercase hexadecimal digits",
    },
    "S-30-PURPOSE-ENVELOPE": {
        "artefact": "adapter-emitted CTR-003 lookup request",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/purpose",
        "expected": "required CTR-003 request envelope member",
        "predicate": "schema-fixed required /payload/purpose member is present in the emitted request envelope",
    },
    "S-30-AUTHORIZATION-ENVELOPE": {
        "artefact": "adapter-emitted CTR-003 lookup request",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/authorization_digest",
        "expected": "required CTR-003 request envelope member",
        "predicate": "schema-fixed required /payload/authorization_digest member is present in the emitted request envelope",
    },
    "S-30-TRANSACTION-ENVELOPE": {
        "artefact": "adapter-emitted CTR-003 lookup request and result",
        "schema": "packages/contracts/authentic-source/v1/contract.schema.json",
        "publisher": "BGOW-001.01 generated contract",
        "path": "/payload/transaction_id in request and result",
        "expected": "required CTR-003 request/result envelope member",
        "predicate": "schema-fixed required /payload/transaction_id member is present in both emitted envelopes",
    },
}


def _phrase(row: Blueprint) -> str:
    lines = (ROOT / row.file).read_text(encoding="utf-8").splitlines()
    end = row.end_line or row.line
    if row.line < 1 or end > len(lines):
        raise ValueError(f"stale canon range: {row.identifier}")
    return "\n".join(lines[row.line - 1 : end])


def catalogue() -> dict[str, object]:
    conditions: list[dict[str, object]] = []
    for row in BLUEPRINTS:
        observed = OBSERVED_SOURCES.get(row.identifier)
        status = "OBSERVED" if observed else "DEFERRED"
        predicate = (
            observed["predicate"]
            if observed
            else "deferred; owner must name an existing open non-self backlog task"
        )
        conditions.append(
            {
                "identifier": row.identifier,
                "block": row.identifier[0],
                "title": row.title,
                "canon": {
                    "file": row.file,
                    "line": row.line,
                    "end_line": row.end_line or row.line,
                    "phrase": _phrase(row),
                },
                "status": status,
                "predicate": predicate,
                "isolated_failing_case": (
                    f"mutate only {observed['path']}"
                    if observed
                    else "point only this row at a nonexistent, Done, or self owner"
                ),
                **(
                    {"observation": observed}
                    if observed
                    else {
                        "owner": row.owner,
                        "artefact_description": row.artefact,
                    }
                ),
            }
        )
    return {"schema_version": 1, "pinned_counts": DECLARED_COUNTS, "conditions": conditions}


def write_catalogue(path: Path) -> None:
    path.write_text(json.dumps(catalogue(), ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_catalogue(ADAPTER_ROOT / "condition-catalog.json")
