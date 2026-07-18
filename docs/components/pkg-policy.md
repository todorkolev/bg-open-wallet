# PKG-POLICY — Shared Policy Models

[← Component catalog](README.md) · [Controlled requirements](../requirements/README.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/policy-model/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-019` |

## Purpose and boundary

`PKG-POLICY` contains versioned machine-readable policy vocabularies and schemas.
It does not make legal decisions, authenticate actors or execute lifecycle
changes. A schema being available does not mean a policy value is approved.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-POLICY-001` | approved intended-use/disclosure vocabulary change | versioned attribute, purpose, disclosure and RP-policy models are released | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-POLICY-002` | approved lifecycle vocabulary change | credential, wallet-unit and provider lifecycle/reason models are released | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-POLICY-003` | approved governance, institutional-role or administrative-control metadata change | role/approval, retention, classification, risk and evidence metadata remain machine-readable and versioned | `GOV-002`, `GOV-003`, `SRV-015`, `SRV-030` | `ACC-040`, `ACC-041`, `ACC-058` |
| `CAP-PKG-POLICY-004` | consuming service supplies an approved catalogue projection/material reference | policy model preserves TS11 provenance and local approval state without resolving the catalogue | `SRV-025` | `ACC-053` |
| `CAP-PKG-POLICY-005` | policy validation or version migration | deterministic helper rejects unknown/lossy values and produces an explicit compatibility result | `SRV-015` | `ACC-041` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-POLICY-001` | Policy schema set | owns versioned vocabularies and metadata schemas | version-controlled package source |
| `ELM-PKG-POLICY-002` | Catalogue provenance model | carries approved projection/material references supplied by services | package model only; no catalogue client |
| `ELM-PKG-POLICY-003` | Validation helpers | validates applicability, enums and safe defaults | generated/runtime library |
| `ELM-PKG-POLICY-004` | Migration suite | provides deterministic compatibility and round-trip rules | package tests and release gate |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-019` | release/read | policy-consuming components | `001`–`005` | unknown digest, incompatible model or unresolved applicability blocks consumption |

`CTR-031` is **not** a `PKG-POLICY` runtime or package interface. It terminates
at the consuming services on the controlled `SVC-CATALOG` path. Those services
may supply an approved projection/material reference to the policy model, but
the package must not join, call or bypass `CTR-031`. Governing decisions and
source clauses remain linked metadata, never copied free-form interpretations.

## State, data and trust

The package contains no runtime personal data. Every model carries version,
owner, source/profile references, effective/applicability state and compatibility
classification. Consumers trust only approved digest-pinned releases.

## Security, privacy and failure handling

Unknown policy version, unresolved enum, source/applicability gap, silent default,
lossy migration or incompatible schema fail closed. Candidate and approved
states cannot be confused by serialization or API defaults.

## Deployment and operations

Released through the controlled artefact registry with immutable history.
Emergency policy changes still require review, signed release and explicit
consumer rollout/rollback; editing runtime database rows is not a substitute.

## Verification and traceability

Meta-schema, examples, backward compatibility, migration round-trip, unknown
value handling, source-link integrity and cross-platform generated-model tests
are mandatory.

Primary coverage: `GOV-003`, `SRV-015`, `SRV-025`, `ACC-041`, `ACC-053`,
and `CTR-019`. Catalogue provenance is related to `SRV-025`/`ACC-053`, while
runtime snapshot resolution remains with consuming services on `CTR-031`.

## Decisions, risks and deviations

- `OPEN`: approval authority, applicability states and migration/deprecation
  windows for each policy vocabulary require baseline approval.
- Deviation guard: `PKG-POLICY` has no catalogue client and must not become an
  alternate publication or resolution route around `SVC-CATALOG`/`CTR-031`.

## Upstream references

- [TS5 RP registration information](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts5-common-formats-and-api-for-rp-registration-information.md)
- [TS11 catalogue specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
- [Attestation rulebooks](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog)
