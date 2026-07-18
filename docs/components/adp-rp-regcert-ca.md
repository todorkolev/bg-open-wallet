# ADP-RP-REGCERT-CA — RP Registration-Certificate Adapter

[← Component catalog](README.md) · [External provider](../integrations/ext-rp-regcert-ca.md)

| Field | Value |
|---|---|
| Kind / ownership | RP registration-certificate adapter / project-owned |
| Target path / work package | `adapters/rp-registration-ca/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-007` |

## Purpose and boundary

`ADP-RP-REGCERT-CA` integrates the optional national Provider of registration
certificates. It keeps signed registration facts distinct from RP access
certificates and from the authoritative online registry.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-RP-REGCERT-CA-001` | The approved profile determines whether a registration certificate is absent, optional or mandatory. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-002` | Authorised request, renewal and revocation operations preserve the registry decision. | `SRV-007`, `ACC-003`–`ACC-005`, `ACC-020` |
| `CAP-ADP-RP-REGCERT-CA-003` | Certificate/status ingestion produces signed, freshness-bounded and cacheable validation artefacts. | `SRV-007`, `SRV-022`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-004` | Intended-use, attribute and contact claims are checked against the exact `SVC-RPREG` record/version. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-005` | Issuer rollover and revocation history propagates without transaction lookup. | `SRV-007`, `SRV-022`, `ACC-020`, `ACC-047` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-RP-REGCERT-CA-001` | Lifecycle broker | Executes only nationally authorised certificate lifecycle operations. |
| `ELM-ADP-RP-REGCERT-CA-002` | Registry comparator | Binds certificate content to an exact RP registry record/version. |
| `ELM-ADP-RP-REGCERT-CA-003` | Artefact publisher | Emits signed/cacheable certificate and status validation material. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-007` | `SVC-RPREG ↔ ADP-RP-REGCERT-CA ↔ EXT-RP-REGCERT-CA` | `001`–`005` | Invalid, mismatched, revoked, stale or unavailable material never becomes valid. |
| `CTR-007` | signed/status artefacts → `APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `003`–`005` | Consumers validate locally; no transaction lookup or usage signal is sent to the adapter/provider. |
| `CTR-019`, `CTR-035`–`CTR-037` | `PKG-POLICY`, platform controls | all | Unknown comparison policy, unauthorised lifecycle calls, signing failure or disallowed telemetry fail closed. |

## State, data and trust

Stored data is limited to certificate bytes/reference, fingerprint, RP and
registry-version identifiers, validity/status and verification evidence. The
provider signing key remains outside the project. Certificate content cannot
grant a purpose or attribute absent from the authoritative registration record.

## Security, privacy and failure handling

Missing optional certificate is distinguishable from an invalid mandatory one.
Signature, trust, status, registry-version or semantic mismatch fails closed;
stale cached certificates do not override a newer suspension/cancellation.

## Deployment and operations

The adapter has separate read and lifecycle credentials, monitored trust-anchor
rotation and a bounded cache. Registry and provider outages use the explicitly
approved offline/freshness policy rather than best-effort acceptance.

## Verification and traceability

Tests cover absent/valid/expired/revoked certificates, wrong issuer/RP, registry
drift, intended-use expansion, rollover, outage and privacy-safe logging.

Primary coverage: `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-020`,
`ACC-047`, `J-03`, `J-16` and `CTR-007`.

## Decisions, risks and deviations

- `OPEN`: decide the national mandate, provider, profile, online-registry
  fallback and freshness budget under `Q-10` before baseline.
- A missing optional certificate is not an error; accepting an invalid or stale
  mandatory certificate is never an allowed fallback.

## Upstream references

- [ARF registration-certificate role](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/c03dc5a5b185d4f7582cec550d3797cdd3d3023a/docs/architecture-and-reference-framework-main.md)
- [RP registration reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)

No dedicated production registration-certificate provider is present upstream.
