# ADP-MATCH — Cross-Border Identity Matching Adapter

[← Component catalog](README.md) · [Identity proofing](adp-idproof.md)

| Field | Value |
|---|---|
| Kind / ownership | identity-matching adapter / project-owned |
| Target path / work package | `adapters/identity-matching/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contract | future/disabled `CTR-032` |

## Purpose and boundary

`ADP-MATCH` is the selected future boundary that isolates the cross-border person-matching profile from PID issuance
and relying-party business logic. It applies the approved Regulation 2025/846
data set and decision rules but does not invent missing attributes or resolve an
ambiguous identity without an authorised remediation process.

В `SYNTHETIC_E2E_V1` `CAP-007` е `DISABLED`: няма matching engine,
remediation process, deployment, external route или durable matching state.
Допустими са само contract/schema models и negative no-route fixture/stub;
следващите capability и element таблици описват бъдещия target след promotion,
а не active implementation scope.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-MATCH-001` | Input is validated and routed only to an approved country/profile endpoint. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-002` | Transliteration and normalisation preserve original values and provenance. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-003` | The result is deterministically exact, no-match, ambiguous or insufficient. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-004` | Replay/duplicate requests are rejected and ambiguity enters an authorised remediation route. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-005` | Interoperability metrics contain no match values or reusable subject identifier. | `SRV-027`, `ACC-054` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-MATCH-001` | Country/profile router | Selects an approved endpoint and versioned matching profile. |
| `ELM-ADP-MATCH-002` | Comparison engine | Normalises inputs and applies deterministic profile rules. |
| `ELM-ADP-MATCH-003` | Remediation broker | Preserves the automated outcome and routes authorised human review. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-032` | future/disabled `SVC-PID/SVC-ATTEST ↔ ADP-MATCH ↔ EXT matching source` | negative gate only; future `001`–`005` | Active invocation rejects before call, egress, remediation or durable state. After promotion, no-match, ambiguity, unauthorised access, stale provenance or endpoint failure blocks continuation. |
| `CTR-003` | active source result from `ADP-REG` via issuer; no call into this adapter | negative separation gate | Source lookup remains an independent active decision and never implicitly enables matching. |
| `CTR-018`, `CTR-019` | `PKG-CONTRACTS`, `PKG-POLICY` | all | Unknown result or policy version fails closed. |

## State, data and trust

For the future promoted profile, inputs carry attribute identifiers, values only when required, country, source
and freshness provenance. Results contain classification, applied rules/version
and evidence reference. No reusable EU-wide subject index, derived identity hash
or population cache is created.

## Security, privacy and failure handling

Missing mandatory fields, incompatible country profile, stale provenance,
ambiguous result, endpoint outage or policy-version mismatch fail closed. A
manual result requires named authority, reason, four-eyes approval and an
immutable link to the original automated result.

## Deployment and operations

There is no active adapter deployment. Future country connectors are
independently deployable only after their legal and technical profiles are
approved; rate limits, purpose restriction, egress allowlists and retention
deletion jobs are then mandatory.

## Verification and traceability

The active test is a negative no-route fixture proving absence of engine,
egress, remediation and state. After promotion, country-pair fixtures cover
diacritics/transliteration, multiple names, date and place variations, homonyms,
missing fields, replay and ambiguous cases and prove no match-data leakage.

Primary active coverage: `ACC-054` disabled gate and `CTR-032` no-route fixture.
`SRV-027` and `J-19` describe the future promoted behavior.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: approve country-pair profiles, authorised endpoints, mandatory data,
  remediation authority and retention before enabling a route.
- No manual override may erase, mutate or be represented as the original
  automated matching result.

## Upstream references

- [ARF](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
- [Functional conformance material](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)

No direct upstream matching implementation is selected.
