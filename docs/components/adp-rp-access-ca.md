# ADP-RP-ACCESS-CA — RP Access-Certificate Adapter

[← Component catalog](README.md) · [External CA](../integrations/ext-rp-access-ca.md)

| Field | Value |
|---|---|
| Kind / ownership | RP access-certificate adapter / project-owned |
| Target path / work package | `adapters/rp-access-ca/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-006` |

## Purpose and boundary

`ADP-RP-ACCESS-CA` is the provider-neutral boundary to the authority issuing and
revoking Wallet-Relying Party access certificates. It validates and brokers
certificate lifecycle operations without holding the external CA signing key or
merging certificate trust with RP registration policy.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-RP-ACCESS-CA-001` | CA, certificate profile and trust anchors are resolved from approved versions. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-ACCESS-CA-002` | Authorised CSR/application, renewal and revocation operations preserve registry approval. | `SRV-007`, `ACC-003`–`ACC-005`, `ACC-020` |
| `CAP-ADP-RP-ACCESS-CA-003` | Certificate/status ingestion produces signed, freshness-bounded and cacheable validation artefacts. | `SRV-007`, `SRV-022`, `ACC-047` |
| `CAP-ADP-RP-ACCESS-CA-004` | Every artefact binds the RP instance, certificate and registry record/version. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-ACCESS-CA-005` | Rollover and emergency revocation propagate without a presentation-time lookup. | `SRV-007`, `SRV-022`, `ACC-020`, `ACC-047` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-RP-ACCESS-CA-001` | Lifecycle broker | Submits approved lifecycle operations to the external CA. |
| `ELM-ADP-RP-ACCESS-CA-002` | Status ingestor | Validates CA status material and rejects rollback/staleness. |
| `ELM-ADP-RP-ACCESS-CA-003` | Artefact publisher | Publishes signed/cacheable validation material to wallets and verifiers. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-006` | `SVC-RPREG ↔ ADP-RP-ACCESS-CA ↔ EXT-RP-ACCESS-CA` | `001`–`005` | Invalid, revoked, unknown, stale or unavailable CA status never produces a valid artefact. |
| `CTR-006` | signed/status artefacts → `APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `003`–`005` | Wallet/verifier validates locally and fails closed; no per-presentation query or RP-use signal is sent to the adapter/CA. |
| `CTR-035`–`CTR-037` | `OPS-IAM`, `OPS-KEYS`, `OPS-OBS` | all | Unauthorised lifecycle calls, failed signing or disallowed telemetry are rejected. |

## State, data and trust

The adapter stores certificate/CSR fingerprints, RP and instance references,
status, validity and evidence URIs. RP private keys are generated and retained in
the RP-controlled or approved HSM boundary; downloaded provider-generated P12
keys are not the production default.

## Security, privacy and failure handling

Unknown issuer, invalid profile, registry mismatch, revoked/expired certificate,
stale status and CA outage fail closed when producing or consuming validation
material. No fallback to an unregistered certificate or cached `valid` state
beyond the freshness SLA is permitted.

## Deployment and operations

Lifecycle and artefact-signing credentials are separated. CA endpoint/anchor
rotation uses overlap, rollback and emergency denylisting. Presentation-time
validation uses local signed/cacheable artefacts and remains free of subject or
RP activity tracking by the adapter and external CA.

## Verification and traceability

Tests cover valid/expired/revoked/unknown chains, wrong RP/instance, key rollover,
registry cancellation, status outage, malformed profiles and proof that CA keys
never enter project custody.

Primary coverage: `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-020`,
`ACC-047`, `J-03`, `J-16` and `CTR-006`.

## Decisions, risks and deviations

- `OPEN`: approve the national CA actor/profile, exact freshness budget,
  artefact signing authority and emergency distribution path under `Q-10`.
- Any design that performs a CA/adapter lookup for each presentation is a
  privacy-impacting deviation and requires an explicit architecture decision.

## Upstream references

- [RP registration reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)
- [Trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator)

The registration reference combines Registrar and EJBCA concerns and is used
only as implementation evidence, not as the target trust boundary.
