# ADP-MATCH — Cross-Border Identity Matching Adapter

[← Component catalog](README.md) · [Identity proofing](adp-idproof.md)

| Field | Value |
|---|---|
| Kind / ownership | identity-matching adapter / project-owned |
| Target path / work package | `adapters/identity-matching/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contract | FULL active-synthetic `CTR-032` under `DEC-030`; E2E disabled |

## Purpose and boundary

`ADP-MATCH` is the selected FULL synthetic and future production boundary that isolates the cross-border person-matching profile from PID issuance
and relying-party business logic. It applies the approved Regulation 2025/846
data set and decision rules but does not invent missing attributes or resolve an
ambiguous identity without an authorised remediation process.

В `SYNTHETIC_E2E_V1` `CAP-007` е `DISABLED`: няма matching engine,
remediation process, deployment, external route или durable matching state.
Допустими са само contract/schema models и negative no-route fixture/stub;
следващите таблици пазят E2E gates и изрично добавят приетия FULL synthetic
branch по `DEC-030`; real-provider behavior остава promotion-only.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-MATCH-001` | Input is validated and routed only to an approved country/profile endpoint. FULL: route only to the pinned synthetic country-pair fixture source. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-002` | Transliteration and normalisation preserve original values and provenance. FULL: preserve original generated input and exact normalisation rules. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-003` | The result is deterministically exact, no-match, ambiguous or insufficient. FULL: MATCH requires exact match; NO_MATCH/AMBIGUOUS/INSUFFICIENT block issuance. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-004` | Replay/duplicate requests are rejected and ambiguity enters an authorised remediation route. FULL: remediation shows refusal/new independent proofing only; no manual outcome or merge. | `SRV-027`, `ACC-054` |
| `CAP-ADP-MATCH-005` | Interoperability metrics contain no match values or reusable subject identifier. FULL: prove no input/subject leakage, raw TTL≤15m and replay TTL≤24h/no backup. | `SRV-027`, `ACC-054` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-MATCH-001` | Country/profile router | Selects an approved endpoint and versioned matching profile. FULL: active generated country-pair endpoint/profile allowlist. |
| `ELM-ADP-MATCH-002` | Comparison engine | Normalises inputs and applies deterministic profile rules. FULL: active deterministic fixture comparison. |
| `ELM-ADP-MATCH-003` | Remediation broker | Preserves the automated outcome and routes authorised human review. FULL: refusal and new proofing hand-off only, no manual decision/merge control. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-032` | FULL `SVC-PID ↔ ADP-MATCH ↔ internal synthetic source`; SYNTHETIC_E2E_V1 disabled; real source/SVC-ATTEST matching only after promotion | FULL `001`–`005`; E2E negative gate | E2E rejects before call/remediation/state. FULL exact MATCH only may continue; NO_MATCH/AMBIGUOUS/INSUFFICIENT, wrong actor/purpose, stale provenance or outage blocks issuance. No manual result/merge; real matching remains promotion-gated. |
| `CTR-003` | active source result from `ADP-REG` via issuer; no call into this adapter | negative separation gate | Source lookup remains an independent active decision and never implicitly enables matching. |
| `CTR-018`, `CTR-019` | `PKG-CONTRACTS`, `PKG-POLICY` | all | Unknown result or policy version fails closed. |

## State, data and trust

FULL generated-fixture inputs, and real inputs only after promotion, carry minimum attribute identifiers/values, country, source
and freshness provenance. Results contain classification, applied rules/version
and evidence reference. No reusable EU-wide subject index, derived identity hash
or population cache is created.

## Security, privacy and failure handling

Missing mandatory fields, incompatible country profile, stale provenance,
ambiguous result, endpoint outage or policy-version mismatch fail closed. A future production
manual result requires named authority, reason, four-eyes approval and an
immutable link to the original automated result.

## Deployment and operations

There is no E2E adapter deployment. FULL deploys the scoped synthetic adapter. Future country connectors are
independently deployable only after their legal and technical profiles are
approved; rate limits, purpose restriction, egress allowlists and retention
deletion jobs are then mandatory.

## Verification and traceability

The E2E test is a negative no-route fixture proving absence of engine,
egress, remediation and state. In FULL, generated country-pair fixtures cover
diacritics/transliteration, multiple names, date and place variations, homonyms,
missing fields, replay and ambiguous cases and prove no match-data leakage.

Primary E2E coverage: `ACC-054` disabled gate and `CTR-032` no-route fixture.
`SRV-027` and `J-19` also require the FULL DEC-030 positive/negative matching suite; real national matching stays promotion-gated.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: approve country-pair profiles, authorised endpoints, mandatory data,
  remediation authority and retention before enabling a route.
- No manual override may erase, mutate or be represented as the original
  automated matching result.

## Upstream references

- [ARF](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
- [Functional conformance material](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)

No direct upstream matching implementation is selected.

## SYNTHETIC_FULL_V1 active boundary

`DEC-030` admits generated country-pair inputs from a separate .test source under synthetic-cross-border-match-v1; ambiguity never permits a manual result or merge.
The [FULL contract](../architecture/synthetic-full-v1.md) fixes actors, type/profile,
limits, privacy, failures and acceptance. All capabilities/elements above have
active synthetic implementation scope in FULL; E2E no-route fixtures and every
real authority/qualification/legal/promotion gate remain separate. Human demo,
automated smoke and all applicable negative tests are mandatory.
