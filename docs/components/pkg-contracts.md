# PKG-CONTRACTS — Shared Interface Contracts

[← Component catalog](README.md) · [Architecture contracts](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/contracts/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-018` |

## Purpose and boundary

`PKG-CONTRACTS` is the single versioned distribution point for cross-component
wire contracts. It contains schemas and generated test artefacts, not business
logic, runtime data, mutable environment configuration or provider secrets.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-CONTRACTS-001` | approved interface change | versioned OpenAPI 3.1, AsyncAPI or JSON Schema source is published. FULL DEC-030: versioned proof-profile definition/state/deployment, request/response and coarse-error contracts plus native wire/transcript vectors; no proprietary TS10 field. | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-002` | cross-component error, event or evidence-reference need | one canonical envelope/model is available to every consumer | `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-003` | approved schema release | deterministic generator metadata produces equivalent typed models | `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-004` | compatible, deprecated or breaking change | compatibility class, changelog and deprecation window are explicit | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-005` | G1 contract/profile verification run | valid, invalid, downgrade, replay and consumer/provider fixtures exercise the released schema and enabled/disabled profile gates; row/snapshot-bound readiness manifest covers every CTR exactly once and permits only evidence-backed `READY` contracts to be invoked | `GOV-003`, `GOV-004`, `SRV-015` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-CONTRACTS-001` | Schema source set | owns reviewed OpenAPI, AsyncAPI and JSON Schema sources | version-controlled package source |
| `ELM-PKG-CONTRACTS-002` | Model generator configuration | pins generators and language mappings | reproducible build toolchain |
| `ELM-PKG-CONTRACTS-003` | Compatibility gate | classifies changes and enforces release rules | CI release gate |
| `ELM-PKG-CONTRACTS-004` | Contract fixture set | supplies valid, negative and provider/consumer examples | signed package artefact |
| `ELM-PKG-CONTRACTS-005` | Contract-readiness manifest/validator | `contracts[]` joins each canonical CTR row digest to one execution disposition, exact profile/artifact/compatibility/test evidence and required reviewer role; separate `external_standard_dispositions[]` records standard implementation/promotion status, impacted CTRs and required evidence without overloading contract readiness. Effective readiness additionally requires the later exact-candidate `PASS` and G1 `Done` task evidence; the candidate never self-reports its future review. | versioned package source and signed manifest |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | release/read | all consuming components | `001`–`005` | unknown digest, unsupported major version or failed compatibility gate blocks consumption/release |

The package includes or references the exact schemas governed by
`CTR-001`–`CTR-044`; those contracts remain canonical in the interface register.
Normative profile/version decisions remain in the controlled baseline, not in
generator defaults.
The readiness schema lives under
`packages/contracts/readiness/contract-readiness/v1/`; the exact active instance
is `packages/contracts/readiness/synthetic-e2e-v1.json`. Canonical interface
status remains immutable planning state during the campaign. Any invoked
contract lacking a row/snapshot-bound `READY` entry is rejected before G2/G3.

## State, data and trust

The package contains no runtime or personal data. Published artefacts are signed,
hash-pinned and linked to source, build provenance and license report. Consumers
trust only an approved release digest and reject unknown major versions.

## Security, privacy and failure handling

Breaking changes without a major-version decision, generator drift, ambiguous
optional fields, unsafe URI schemes and stale examples block release. A contract
cannot be marked ready while its profile, owner or negative tests are unresolved.

## Deployment and operations

Distributed through the controlled artefact registry with reproducible builds.
Old supported versions remain immutable; revocation/blocked-version metadata is
published separately from semantic versioning.

## Verification and traceability

Lint, schema meta-validation, generated-code reproducibility, backward/
forward-compatibility, example validation, fuzz/negative fixtures and every
registered consumer/provider contract suite are mandatory.
The readiness validator additionally rejects missing/duplicate CTR entries,
canonical row/input-set drift, mutable or failing evidence, artifact/profile
digest mismatch, `READY` for a canonical blocked/pending boundary and any task
whose declared invoked contract is not `READY` for the exact execution profile.
An unresolved execution option/schema/decomposition or missing executable input
is `SPEC_FROZEN` in `contracts[]`; it does not block unrelated B10 work. A
licensed normative artefact with `artifact_checksum=PENDING` is instead
`LOCKED_PROJECT_PROFILE + PROMOTION_BLOCKED` in the separate standard entry when
the accepted project-only synthetic machine profile already fixes every invoked
wire option and test oracle: the affected contract can be `READY` only for that
exact profile, with an explicit no-conformance claim and independent
project-suite evidence. A disabled standard is `DISABLED_GATE + NOT_APPLICABLE`
when the exact profile proves only a no-route gate.

Primary coverage: `GOV-003`, `GOV-004`, `SRV-015`, `ACC-002`, `ACC-017`,
`ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-050` and `CTR-018`; released
schemas cover the controlled `CTR-001`–`CTR-044` register without redefining it.

## Decisions, risks and deviations

- `SELECTED`: OpenAPI Generator 7 produces deterministic Kotlin, Swift,
  TypeScript and Go bindings; the shared web SDK is a framework-neutral
  TypeScript/npm package. Exact generator patch/config digest and native runtime
  pins remain controlled lock entries.
- `DECIDED` for `SYNTHETIC_E2E_V1`: consumers load only the exact contract digest
  bound by the signed release manifest; mixed contract versions, an unknown
  digest and runtime negotiation/downgrade are rejected. Contract source,
  generated bindings and fixtures are one immutable provenance/SBOM unit. The
  ES256 `release-manifest-signer` authenticates its digest; a separate package
  signing identity is deliberately absent. Blocking or revocation uses the
  signed release manifest's `blocked_versions` and monotonic sequence, never a
  mutable registry flag. Future compatible additions are minor, clarifications
  are patch and breaking/semantic changes require a new major plus an explicit
  migration profile; the active synthetic runtime has no cross-version window.
  Exact generator patch/configuration and each produced digest are G1 build
  materialisation, not an unresolved product decision.
- Risk: a generated model can appear valid while drifting from its pinned schema;
  reproducibility and consumer/provider gates therefore remain release blockers.

## Upstream references

- [EUDI standards and technical specifications](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications)
- [Verifier OpenAPI reference](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint/blob/de66a3e311ed413838de240affef4511072b8687/src/main/resources/public/openapi.json)
- [Trust validator OpenAPI reference](https://github.com/eu-digital-identity-wallet/eudi-srv-trust-validator/blob/ac4b9f5e7dd019f63316733a95de99b458e36b73/src/main/resources/public/openapi.json)

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
