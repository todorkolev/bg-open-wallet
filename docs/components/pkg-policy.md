# PKG-POLICY — Shared Policy Models

[← Component catalog](README.md) · [Controlled requirements](../requirements/README.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/policy-model/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-019`, `CTR-042` |

## Purpose and boundary

`PKG-POLICY` contains versioned machine-readable policy vocabularies and schemas.
It does not make legal decisions, authenticate actors or execute lifecycle
changes. It also does not receive rights requests or build a cross-controller
subject graph. A schema being available does not mean a policy value, lawful
basis, retention exception or rights disposition is approved.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-POLICY-001` | approved intended-use/disclosure vocabulary change | versioned attribute, purpose, disclosure and RP-policy models are released. FULL DEC-030: typed proof-definition/state/deployment, eligibility and no-downgrade policy for AgeAtLeast18V1; no runtime arbitrary-predicate engine. | `GOV-003`, `SRV-015`, `DAT-002` | `ACC-041`, `ACC-063`, `ACC-067` |
| `CAP-PKG-POLICY-002` | approved lifecycle vocabulary change | credential, wallet-unit and provider lifecycle/reason models are released | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-POLICY-003` | approved governance, institutional-role, privacy or administrative-control metadata change | field owner/controller, purpose and lawful-basis category, mandatory/optional status, recipients/processors/transfers, identifier/linkability and observer exposure, telemetry, retention, backup/restore/deletion, rights and disposition metadata remain machine-readable and versioned | `GOV-002`, `GOV-003`, `SRV-015`, `SRV-030`, `SRV-033`, `DAT-003` | `ACC-040`, `ACC-041`, `ACC-058`, `ACC-062`, `ACC-065`, `ACC-068`, `ACC-069` |
| `CAP-PKG-POLICY-004` | consuming service supplies an approved catalogue projection/material reference | policy model preserves TS11 provenance and local approval state without resolving the catalogue | `SRV-025` | `ACC-053` |
| `CAP-PKG-POLICY-005` | policy validation or version migration | deterministic helper rejects unknown/lossy values, missing privacy metadata and unsafe defaults and produces an explicit compatibility result | `SRV-015` | `ACC-041` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-POLICY-001` | Policy schema set | owns versioned policy, privacy, controller-scoped rights and deletion-disposition vocabularies | version-controlled package source |
| `ELM-PKG-POLICY-002` | Catalogue provenance model | carries approved projection/material references supplied by services | package model only; no catalogue client |
| `ELM-PKG-POLICY-003` | Validation helpers | validates applicability, enums, purpose/basis separation, observer exposure and safe privacy defaults | generated/runtime library |
| `ELM-PKG-POLICY-004` | Migration suite | provides deterministic compatibility and round-trip rules without dropping retention, deletion, backup or rights semantics | package tests and release gate |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-019` | release/read | policy-consuming components | `001`–`005` | unknown digest, incompatible model or unresolved applicability blocks consumption |
| `CTR-042` | release/read | accountable controllers, wallet/self-care clients and `PKG-TESTKIT` | `002`, `003`, `005` | unknown rights/deletion state, controller or disposition remains explicit and blocks an unsafe success result |

On `CTR-042`, the package supplies only shared request, acknowledgement,
disposition, processor-confirmation, deletion-marker and restore-reconciliation
schemas. Each accountable controller remains the runtime endpoint and decision
maker; the package never receives subject data, routes a request or combines
outcomes across controllers.

`CTR-031` is **not** a `PKG-POLICY` runtime or package interface. Active
`SYNTHETIC_E2E_V1` has no `SVC-CATALOG` runtime/path at all: consumers use only
release-bound local PID/RP manifests through their owning contracts, while the
package consumes the resulting reviewed policy model through `CTR-019`. A
FULL synthetic `CTR-031` under DEC-022/DEC-030, and real-authority CTR-031 only after promotion, terminate at explicitly approved consuming
services; the package must not join, call or bypass them. Governing
decisions and source clauses remain linked metadata, never copied free-form
interpretations.

## State, data and trust

The package contains no runtime personal data. Every model carries version,
owner/controller, source/profile references, effective/applicability state and
compatibility classification. Identifiers used by the vocabulary are scoped to
the owning controller or processing purpose and do not define a global person,
wallet or activity key. Consumers trust only approved digest-pinned releases.

## Security, privacy and failure handling

Unknown policy version, unresolved enum, source/applicability gap, silent default,
lossy migration or incompatible schema fail closed. Candidate and approved
states cannot be confused by serialization or API defaults. Validation rejects
models that treat authorization or user interaction as a lawful basis, use
append-only storage or backups as a deletion exception, omit processor/restore
semantics, or permit stable cross-context identifiers without an approved
necessity and linkability assessment.

## Deployment and operations

Released as exact digest-pinned unsigned policy/profile bytes through the
controlled artefact registry with immutable history; the digest is bound by the
signed release manifest and there is no independent policy signer/JWS.
Emergency policy changes still require review, a new signed release manifest and explicit
consumer rollout/rollback; editing runtime database rows is not a substitute.

## Verification and traceability

Meta-schema, examples, backward compatibility, migration round-trip, unknown
value handling, source-link integrity and cross-platform generated-model tests
are mandatory. Negative tests cover missing controller/purpose/basis, accidental
global identifiers, incomplete processor or backup disposition, consent/basis
conflation and a false `COMPLETED` deletion result.

Primary coverage: `GOV-003`, `SRV-015`, `SRV-025`, `ACC-041`, `ACC-053`,
`J-27`, `CTR-019` and `CTR-042`. In `SYNTHETIC_E2E_V1`, `SRV-025`/`ACC-053` coverage is the
no-route/no-catalogue-state negative gate; FULL catalogue provenance and
snapshot resolution are tested at the DEC-022/DEC-030 `CTR-031` consumers, not this
package.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: the package is generated only from the
  reviewed baseline/profile and is admitted by the same exact-digest,
  provenance, portable-test and signed-release-manifest gate as
  `PKG-CONTRACTS`; it cannot approve policy or legal applicability itself.
  Runtime values are exactly `ACTIVE`, `INACTIVE`,
  `NOT_APPLICABLE_SYNTHETIC` and `PENDING_PROMOTION_APPROVAL`; unknown or
  pending values cannot authorise behavior. Consumers accept only the
  manifest-bound model digest, with no mixed-version or implicit migration
  window. Additive vocabulary changes require a new minor and explicit mapping;
  removal, meaning/default/applicability changes require a new major and a
  reviewed migration. Real actor, lawful-basis and national applicability
  approval remains a G4–G6 promotion gate, not a blocker for the synthetic
  package schema.
- Deviation guard: `PKG-POLICY` has no catalogue client. In `SYNTHETIC_E2E_V1`
  no `SVC-CATALOG`/`CTR-031` runtime exists; in FULL the package supplies reviewed policy models to the admitted consumers and
  cannot become an alternate publication or resolution route around the catalogue.

## Upstream references

- [TS5 RP registration information](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts5-common-formats-and-api-for-rp-registration-information.md)
- [TS11 catalogue specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
- [Attestation rulebooks](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog)

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
