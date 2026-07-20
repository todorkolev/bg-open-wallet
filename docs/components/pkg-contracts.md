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
| `CAP-PKG-CONTRACTS-001` | approved interface change | versioned OpenAPI 3.1, AsyncAPI or JSON Schema source is published | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-002` | cross-component error, event or evidence-reference need | one canonical envelope/model is available to every consumer | `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-003` | approved schema release | deterministic generator metadata produces equivalent typed models | `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-004` | compatible, deprecated or breaking change | compatibility class, changelog and deprecation window are explicit | `GOV-003`, `SRV-015` | `ACC-041` |
| `CAP-PKG-CONTRACTS-005` | contract/profile verification run | valid, invalid, downgrade, replay and consumer/provider fixtures exercise the released schema and enabled/disabled profile gates | `GOV-003`, `GOV-004`, `SRV-015` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-CONTRACTS-001` | Schema source set | owns reviewed OpenAPI, AsyncAPI and JSON Schema sources | version-controlled package source |
| `ELM-PKG-CONTRACTS-002` | Model generator configuration | pins generators and language mappings | reproducible build toolchain |
| `ELM-PKG-CONTRACTS-003` | Compatibility gate | classifies changes and enforces release rules | CI release gate |
| `ELM-PKG-CONTRACTS-004` | Contract fixture set | supplies valid, negative and provider/consumer examples | signed package artefact |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | release/read | all consuming components | `001`–`005` | unknown digest, unsupported major version or failed compatibility gate blocks consumption/release |

The package includes or references the exact schemas governed by
`CTR-001`–`CTR-043`; those contracts remain canonical in the interface register.
Normative profile/version decisions remain in the controlled baseline, not in
generator defaults.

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

Primary coverage: `GOV-003`, `GOV-004`, `SRV-015`, `ACC-002`, `ACC-017`,
`ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-050` and `CTR-018`; released
schemas cover the controlled `CTR-001`–`CTR-043` register without redefining it.

## Decisions, risks and deviations

- `SELECTED`: OpenAPI Generator 7 produces deterministic Kotlin, Swift,
  TypeScript and Go bindings; the shared web SDK is a framework-neutral
  TypeScript/npm package. Exact generator patch/config digest and native runtime
  pins remain controlled lock entries.
- `OPEN`: compatibility window and package signing/revocation operating policy
  still require release-specific approval.
- Risk: a generated model can appear valid while drifting from its pinned schema;
  reproducibility and consumer/provider gates therefore remain release blockers.

## Upstream references

- [EUDI standards and technical specifications](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications)
- [Verifier OpenAPI reference](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint/blob/de66a3e311ed413838de240affef4511072b8687/src/main/resources/public/openapi.json)
- [Trust validator OpenAPI reference](https://github.com/eu-digital-identity-wallet/eudi-srv-trust-validator/blob/ac4b9f5e7dd019f63316733a95de99b458e36b73/src/main/resources/public/openapi.json)
