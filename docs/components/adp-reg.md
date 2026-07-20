# ADP-REG — Authentic Source Adapter

[← Component catalog](README.md) · [External integration](../integrations/ext-auth-source.md)

| Field | Value |
|---|---|
| Kind / ownership | authentic-source adapter / project-owned |
| Target path / work package | `adapters/authentic-sources/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-003` for separately approved PID and generic-attestation source profiles |

## Purpose and boundary

`ADP-REG` is the provider-neutral boundary between PID/attestation issuance and
authoritative Bulgarian or cross-border sources. It discovers approved source
endpoints, translates source-specific records to a canonical verification
result and never becomes a new authentic source or long-term identity store.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-REG-001` | A source request is routed only through an approved, immutable connector/profile version. | `SRV-001`, `ACC-002` |
| `CAP-ADP-REG-002` | Discovery metadata and endpoint choice are validated, freshness-bounded and recorded. | `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046` |
| `CAP-ADP-REG-003` | Authorisation, purpose, opaque issuance-transaction binding, schema and provenance are verified before source access. | `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046` |
| `CAP-ADP-REG-004` | Source replies become deterministic exact, partial, ambiguous or not-found results bound to the same purpose and opaque issuance transaction. | `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046` |
| `CAP-ADP-REG-005` | Audit and remediation references are emitted without source attribute values. | `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-REG-001` | Connector runtime | Isolates source-specific transport, authentication and retry policy. |
| `ELM-ADP-REG-002` | Profile and endpoint cache | Holds only signed, approved and freshness-bounded discovery material. |
| `ELM-ADP-REG-003` | Result normaliser | Applies purpose/transaction/schema/provenance checks and produces the bound canonical result. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-003` | `SVC-PID/SVC-ATTEST ↔ ADP-REG ↔ EXT-AUTH-SOURCE` | `001`–`005` | Unknown source/profile, missing or wrong purpose/issuance-transaction binding, stale metadata, ambiguous result or failed provenance blocks the requesting issuer. |
| `CTR-031` | `SVC-CATALOG → SVC-PID/SVC-ATTEST` | dependency only | The caller pins the exact catalogue/schema snapshot; the adapter must not bypass `SVC-CATALOG`. |
| `CTR-035`, `CTR-037` | `OPS-IAM`, `OPS-OBS` | all | Missing workload authority fails closed; telemetry outside the allowlist is rejected. |

`CTR-003` names both issuer types, but does not make their authority, schema or
source profiles interchangeable. Every generic-attestation use remains blocked
until Q-22 selects a domain and its versioned source-specific contract is
reviewed.

## State, data and trust

Attribute values are transient. Durable records contain source ID, schema and
policy versions, opaque request/purpose/issuance-transaction reference, timestamps and a signed or otherwise
verifiable provenance result—not a replicated population register. Every source
has a separately approved controller/processor, lawful-purpose and retention map.

## Security, privacy and failure handling

Unknown schema, stale discovery data, unavailable source, ambiguous/partial
match, failed signature, missing authorisation or wrong/missing transaction
binding fails closed. Retry is bounded
and idempotent; manual remediation cannot silently convert an ambiguous result
to a positive match.

## Deployment and operations

Connectors run in isolated network/security domains with per-source credentials,
egress allowlists, circuit breakers and independent rotation. Real-data mode is
disabled until the relevant DPIA and institutional authority are approved.

## Verification and traceability

Contract fixtures cover exact/not-found/partial/ambiguous results, schema drift,
replay, expired authorisation, source outage, provenance tampering and absence of
attribute values in logs. Fixtures also reject missing, substituted or
cross-session issuance-transaction/purpose bindings. An independent test proves no cached result is treated
as fresh beyond its source policy.

Primary coverage: `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046`, `J-02`, `J-14`,
`CTR-003` and the caller's exact `CTR-031` catalogue snapshot.

## Decisions, risks and deviations

- `OPEN`: approve each authentic source, institutional authority, lawful
  purpose and source/profile-specific `CTR-003` schema before use.
- No source connector may infer issuer authority or replicate an authentic
  register merely because its transport has passed conformance tests.

## Upstream references

- [TS11 catalogue and authentic-source interfaces](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
- [EUDI issuing reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py)

No upstream repository supplies a production Bulgarian connector.
