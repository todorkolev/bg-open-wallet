# ADP-MATCH — Cross-Border Identity Matching Adapter

[← Component catalog](README.md) · [Identity proofing](adp-idproof.md)

| Field | Value |
|---|---|
| Kind / ownership | identity-matching adapter / project-owned |
| Target path / work package | `adapters/identity-matching/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-032` |

## Purpose and boundary

`ADP-MATCH` isolates the cross-border person-matching profile from PID issuance
and relying-party business logic. It applies the approved Regulation 2025/846
data set and decision rules but does not invent missing attributes or resolve an
ambiguous identity without an authorised remediation process.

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
| `CTR-032` | `SVC-PID/SVC-ATTEST ↔ ADP-MATCH ↔ EXT matching source` | `001`–`005` | No-match, ambiguity, unauthorised access, stale provenance or endpoint failure blocks automatic continuation. |
| `CTR-003` | source result from `ADP-REG` via issuer | `001`–`003` | Source lookup and matching remain separate decisions with separate provenance. |
| `CTR-018`, `CTR-019` | `PKG-CONTRACTS`, `PKG-POLICY` | all | Unknown result or policy version fails closed. |

## State, data and trust

Inputs carry attribute identifiers, values only when required, country, source
and freshness provenance. Results contain classification, applied rules/version
and evidence reference. No reusable EU-wide subject index, derived identity hash
or population cache is created.

## Security, privacy and failure handling

Missing mandatory fields, incompatible country profile, stale provenance,
ambiguous result, endpoint outage or policy-version mismatch fail closed. A
manual result requires named authority, reason, four-eyes approval and an
immutable link to the original automated result.

## Deployment and operations

Country connectors are independently deployable and disabled unless their legal
and technical profiles are approved. Rate limits, purpose restriction, egress
allowlists and retention deletion jobs are mandatory.

## Verification and traceability

Country-pair fixtures cover diacritics/transliteration, multiple names, date and
place variations, homonyms, missing fields, replay and ambiguous cases. Tests
prove deterministic output and no match-data leakage to telemetry.

Primary coverage: `SRV-027`, `ACC-054`, `J-19` and `CTR-032`.

## Decisions, risks and deviations

- `OPEN`: approve country-pair profiles, authorised endpoints, mandatory data,
  remediation authority and retention before enabling a route.
- No manual override may erase, mutate or be represented as the original
  automated matching result.

## Upstream references

- [ARF](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
- [Functional conformance material](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)

No direct upstream matching implementation is selected.
