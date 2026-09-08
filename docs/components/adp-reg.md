# ADP-REG — Authentic Source Adapter

[← Component catalog](README.md) · [External integration](../integrations/ext-auth-source.md)

| Field | Value |
|---|---|
| Kind / ownership | authentic-source adapter / project-owned |
| Target path / work package | `adapters/authentic-sources/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-003`; selected `synthetic-registry-v1` PID branch, with real and generic-attestation sources promotion-gated |

## Purpose and boundary

`ADP-REG` is the provider-neutral boundary between PID/attestation issuance and
the source selected by the execution profile. In `SYNTHETIC_E2E_V1` that source
is the isolated deterministic `synthetic-registry-v1` adapter over generated
`SYN-*` records; it performs no external-source call and makes no authentic-
source or real-identity claim. A Bulgarian or cross-border authentic source is
a replaceable promotion adapter. In either branch `ADP-REG` translates the
source-specific record to a canonical verification result and never becomes a
new authentic source or long-term identity store.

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
| `ELM-ADP-REG-001` | Connector runtime | Runs the selected isolated synthetic adapter or, only after promotion, a separately approved real-source transport/authentication/retry profile. |
| `ELM-ADP-REG-002` | Profile and endpoint cache | Holds only signed, approved and freshness-bounded discovery material. |
| `ELM-ADP-REG-003` | Result normaliser | Applies purpose/transaction/schema/provenance checks and produces the bound canonical result. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-003` | `SVC-PID ↔ ADP-REG ↔ EXT-AUTH-SOURCE` logical port implemented by `synthetic-registry-v1`; a real source provider only after promotion | `001`–`005` | Unknown source/profile, non-`SYN-*` input in the synthetic branch, missing or wrong purpose/issuance-transaction binding, stale metadata, ambiguous result or failed provenance blocks the requesting issuer before credential issuance. |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic catalogue consumer; SYNTHETIC_E2E_V1 no-route | FULL `001`–`005`; E2E negative gate | E2E consumes only the release-bound local PID source/schema manifest through `CTR-003`, with no runtime resolver/cache. FULL DEC-022/DEC-030 additionally consumes exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest, with authenticated provider projection where required; stale/unknown/rollback/type conflict rejects and never mutates inherited PID source semantics. No source fetch at presentation, new catalogue signer or real authoritative-source route; production remains promotion-gated |
| `CTR-035`, `CTR-037` | `OPS-IAM`, `OPS-OBS` | all | Missing workload authority fails closed; telemetry outside the allowlist is rejected. |

`CTR-003` names both issuer types, but does not make their authority, schema or
source profiles interchangeable. Every generic-attestation use remains blocked
until Q-22 selects a domain and its versioned source-specific contract is
reviewed.

## State, data and trust

Attribute values are transient. Durable records contain source ID, schema and
policy versions, opaque request/purpose/issuance-transaction reference,
timestamps and a signed or otherwise verifiable provenance result—not a
replicated population register. The selected synthetic branch accepts generated
reserved-namespace data only and follows the synthetic environment teardown,
purge and no-application-backup rules. Every real source separately requires an
approved controller/processor, lawful-purpose and retention map before promotion.

## Security, privacy and failure handling

Unknown schema, stale discovery data, unavailable source, ambiguous/partial
match, failed signature, missing authorisation or wrong/missing transaction
binding fails closed. Retry is bounded
and idempotent; manual remediation cannot silently convert an ambiguous result
to a positive match.

## Deployment and operations

The selected synthetic connector runs without external egress in its isolated
test domain. Future real connectors run in isolated network/security domains
with per-source credentials, egress allowlists, circuit breakers and independent
rotation. Real-data mode is disabled until the relevant DPIA and institutional
authority are approved.

## Verification and traceability

Contract fixtures cover exact/not-found/partial/ambiguous results, schema drift,
replay, expired authorisation, source outage, provenance tampering and absence of
attribute values in logs. Fixtures also reject missing, substituted or
cross-session issuance-transaction/purpose bindings. An independent test proves no cached result is treated
as fresh beyond its source policy. Synthetic tests additionally prove rejection
of non-`SYN-*` or ambiguous-provenance input and absence of external network
traffic, real-source credentials and authentic-source claims.

Primary coverage: `SRV-001`, `SRV-021`, `ACC-002`, `ACC-046`, `J-02`, `J-14`
and `CTR-003`; `CTR-031` remains a no-route negative in `SYNTHETIC_E2E_V1`.
`SYNTHETIC_FULL_V1` additionally tests exact catalogue/provider bindings, stale/unknown/rollback refusal and the DEC-022/DEC-030 synthetic consumer branch; real-source authority remains promotion-gated.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: `synthetic-registry-v1` is the deterministic
  PID source adapter; only generated `SYN-*` records and the exact
  purpose/transaction/provenance binding can produce a result.
- `OPEN — PROMOTION ONLY`: each real authentic source, institutional authority,
  lawful purpose and source/profile-specific `CTR-003` schema require approval
  before real-data use. This does not block the selected synthetic branch.
- No source connector may infer issuer authority or replicate an authentic
  register merely because its transport has passed conformance tests.

## Upstream references

- [TS11 catalogue and authentic-source interfaces](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
- [EUDI issuing reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py)

No upstream repository supplies a production Bulgarian connector.
