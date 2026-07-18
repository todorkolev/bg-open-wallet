# OPS-EVIDENCE — Assurance Evidence Repository

[← Component catalog](README.md) · [Evidence model](../evidence/README.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/evidence/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-038`; preservation evidence boundary `CTR-041` |

## Purpose and boundary

`OPS-EVIDENCE` stores immutable or versioned assurance artefacts and their
metadata. It does not decide compliance, replace specialist/final review or
permit application components to dump arbitrary runtime/business data.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-EVIDENCE-001` | authorised evidence or conformance-result submission | content-addressed artefact, enabled/disabled profile verdict and integrity result are recorded | `GOV-003`, `GOV-004`, `SUP-001`, `SRV-030` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-058` |
| `CAP-OPS-EVIDENCE-002` | source/licence disposition, provenance, SBOM, test, review, approval or qualified-preservation proof metadata | versioned metadata and retention state are linked to the artefact without turning this repository into the qualified service | `GOV-001`, `GOV-003`, `SUP-001`, `SRV-030`, `SRV-032` | `ACC-026`, `ACC-041`, `ACC-042`, `ACC-058`, `ACC-061` |
| `CAP-OPS-EVIDENCE-003` | authorised reviewer access | isolated legal, technical, security or CAB workspace view is produced | `GOV-003`, `SRV-030` | `ACC-041`, `ACC-042`, `ACC-058` |
| `CAP-OPS-EVIDENCE-004` | hold, supersession or export action | audited lifecycle state or independently verifiable assurance/preservation evidence pack is produced | `GOV-003`, `SUP-001`, `SRV-030`, `SRV-032` | `ACC-041`, `ACC-042`, `ACC-058`, `ACC-061` |
| `CAP-OPS-EVIDENCE-005` | traceability reference resolution | safe immutable URI resolves to the pinned object/version and access outcome | `GOV-003`, `SUP-001`, `SRV-030` | `ACC-041`, `ACC-042`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-EVIDENCE-001` | Ingestion and integrity gateway | authorises producer, validates metadata and verifies content digest | protected ingestion service |
| `ELM-OPS-EVIDENCE-002` | Evidence object store | preserves encrypted, replicated, write-protected artefact bytes | content-addressed immutable/versioned storage |
| `ELM-OPS-EVIDENCE-003` | Metadata and access service | owns provenance, classification, review workspace and access history | versioned metadata/access store |
| `ELM-OPS-EVIDENCE-004` | Lifecycle and export service | enforces hold/supersession/deletion and builds verifiable packs | protected workflow/export workers |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-038` | ingest/read | CI, components and review processes | `001`–`005` | unknown producer, digest mismatch, unsafe URI or retention conflict rejects the action or records visible pending state |
| `CTR-041` | bounded evidence refs/read | `ADP-QTSP`, `SVC-VAL` | `002`, `004`, `005` | missing qualification, validation or export proof remains explicit and cannot become a qualified-preservation claim; this repository never calls the external qualified service directly |

`PKG-TESTKIT` and release pipelines produce signed result manifests.
Traceability stores immutable evidence URIs/status, while this component owns
artefact bytes, integrity and access history.

## State, data and trust

Evidence is classified before ingestion. Personal/business payloads are rejected
unless an explicit evidence requirement, authority and protected retention exist.
Every object carries digest, producer identity, timestamp, source/version,
classification, owner and supersession state.

## Security, privacy and failure handling

Digest mismatch, unknown producer, unsafe URI, missing metadata, retention
conflict or storage outage rejects ingestion or leaves a visible pending state.
An uploaded artefact is never automatically treated as reviewed or compliant.

## Deployment and operations

Uses encrypted, replicated, write-protected storage with separate administration,
auditor access and tested restore. Deletion/hold actions require policy and audit;
immutable does not mean unlimited retention.

## Verification and traceability

Tests cover tampering, producer spoofing, access isolation, supersession, export
reproducibility, legal hold/deletion, restore and traceability-link integrity.

Primary coverage: `GOV-001`, `GOV-003`, `GOV-004`, `SUP-001`, `SRV-030`,
`SRV-032`, `ACC-002`, `ACC-017`, `ACC-026`, `ACC-032`, `ACC-036`,
`ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-058`, `ACC-061`, `J-22`,
`J-26`, `CTR-038` and `CTR-041`.

## Decisions, risks and deviations

- `OPEN`: evidence classes, producer authorities, reviewer roles, retention,
  legal-hold and independent export-verification profiles require approval.
- Risk: immutable storage can conflict with minimisation/deletion obligations;
  classification and lawful retention are mandatory before ingestion.
- This repository stores bounded assurance artefacts only; qualified
  preservation remains an external qualified-service responsibility.

## Upstream references

- [Functional conformance assessment](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)
- [E2E testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)

No full production assurance-evidence repository is provided upstream.
