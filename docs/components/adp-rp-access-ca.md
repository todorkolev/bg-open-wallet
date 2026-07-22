# ADP-RP-ACCESS-CA — RP Access-Certificate Adapter

[← Component catalog](README.md) · [External CA](../integrations/ext-rp-access-ca.md)

| Field | Value |
|---|---|
| Kind / ownership | RP access-certificate adapter / project-owned |
| Target path / work package | `adapters/rp-access-ca/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-006` |

## Purpose and boundary

`ADP-RP-ACCESS-CA` is the provider-neutral boundary to the selected issuer of
Wallet-Relying Party access certificates. `SYNTHETIC_E2E_V1` selects the isolated
`synthetic-rp-access-ca-v1` test CA; its test signing key remains in the dedicated
synthetic `OPS-KEYS` boundary and is rejected by every non-synthetic admission
path. A notified/mandated external CA is promotion-only, and its signing key
never enters project custody. Neither branch merges certificate trust with RP
registration policy or grants a broader intended use than the registry record.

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
| `ELM-ADP-RP-ACCESS-CA-001` | Lifecycle broker | Submits approved lifecycle operations to the selected isolated synthetic CA or, only after promotion, the approved external CA. |
| `ELM-ADP-RP-ACCESS-CA-002` | Status ingestor | Validates CA status material and rejects rollback/staleness. |
| `ELM-ADP-RP-ACCESS-CA-003` | Artefact publisher | Publishes signed/cacheable validation material to wallets and verifiers. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-006` | `SVC-RPREG ↔ ADP-RP-ACCESS-CA ↔ EXT-RP-ACCESS-CA` logical provider port implemented by `synthetic-rp-access-ca-v1`; a real CA only after promotion | `001`–`005` | Wrong profile/root/RP binding, invalid, revoked, unknown, stale or unavailable CA status never produces a valid artefact; no fallback crosses synthetic/real boundaries. |
| `CTR-006` | signed/status artefacts → `APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `003`–`005` | Wallet/verifier validates locally and fails closed; no per-presentation query or RP-use signal is sent to the adapter/CA. |
| `CTR-035`–`CTR-037` | `OPS-IAM`, `OPS-KEYS`, `OPS-OBS` | all | Unauthorised lifecycle calls, failed signing or disallowed telemetry are rejected. |

## State, data and trust

The adapter stores certificate/CSR fingerprints, RP and instance references,
status, validity and evidence URIs. RP ReaderAuth private keys are generated and
retained in the RP-controlled secure keystore or approved HSM boundary. In the
synthetic profile the separate test CA key stays behind the dedicated test
provider and is never delivered as P12 or copied into the RP application; a real
external CA key remains outside project custody.

## Security, privacy and failure handling

Unknown issuer, invalid profile, registry mismatch, revoked/expired certificate,
stale status and CA outage fail closed when producing or consuming validation
material. No fallback to an unregistered certificate or cached `valid` state
beyond the freshness SLA is permitted.

## Deployment and operations

Lifecycle and artefact-signing credentials are separated. The selected synthetic
CA, root and status endpoints are isolated, `.test`-scoped and absent from
production configuration. CA endpoint/anchor rotation uses overlap, rollback and
emergency denylisting. Presentation-time validation uses local signed/cacheable
artefacts and remains free of subject or RP activity tracking by the adapter or
either CA branch.

## Verification and traceability

Tests cover valid/expired/revoked/unknown chains, wrong RP/instance, key rollover,
registry cancellation, status outage and malformed profiles. They additionally
prove that the selected synthetic root/key/endpoints cannot pass non-synthetic
admission, the RP never receives the test CA key, and a future real CA key never
enters project custody.

Primary coverage: `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-020`,
`ACC-047`, `J-03`, `J-16` and `CTR-006`.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: isolated `synthetic-rp-access-ca-v1` and the
  exact `CTR-006` certificate/CRL profile; this is test trust only and creates no
  national, notified or production CA claim.
- `OPEN — PROMOTION ONLY`: national CA actor/profile, production trust anchors,
  freshness budget, artefact signing authority and emergency distribution path
  under `Q-10`.
- Any design that performs a CA/adapter lookup for each presentation is a
  privacy-impacting deviation and requires an explicit architecture decision.

## Upstream references

- [RP registration reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)
- [Trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator)

The registration reference combines Registrar and EJBCA concerns and is used
only as implementation evidence, not as the target trust boundary.
