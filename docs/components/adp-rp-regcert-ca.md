# ADP-RP-REGCERT-CA — RP Registration-Certificate Adapter

[← Component catalog](README.md) · [External provider](../integrations/ext-rp-regcert-ca.md)

| Field | Value |
|---|---|
| Kind / ownership | future optional RP registration-certificate adapter / project-owned; executable-disabled in active profile |
| Target path / work package | `adapters/rp-registration-ca/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-007` |

## Purpose and boundary

`ADP-RP-REGCERT-CA` is the future integration boundary for an optional national
Provider of registration certificates. Active `SYNTHETIC_E2E_V1` disables the
registration-certificate branch and retains only contract schema/models plus a
negative `CTR-007` no-route fixture. There is no adapter process, image,
endpoint, CA identity, credential, egress, cache, queue or state. The active RP
flow uses only the separate synthetic access certificate and signed RP registry
projection; absence of this disabled adapter never blocks that flow.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-RP-REGCERT-CA-001` | Active profile selects `DISABLED` and rejects invocation; a future promoted profile may determine absent/optional/mandatory semantics. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-002` | Future authorised request, renewal and revocation operations preserve the registry decision; none exists actively. | `SRV-007`, `ACC-003`–`ACC-005`, `ACC-020` |
| `CAP-ADP-RP-REGCERT-CA-003` | Future certificate/status ingestion produces signed, freshness-bounded and cacheable validation artefacts; active has no ingestion/cache. | `SRV-007`, `SRV-022`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-004` | Future claims are checked against exact `SVC-RPREG` version; active no-route fixture cannot supply claims. | `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-047` |
| `CAP-ADP-RP-REGCERT-CA-005` | Future rollover/revocation history propagates without transaction lookup; no active history/state exists. | `SRV-007`, `SRV-022`, `ACC-020`, `ACC-047` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-RP-REGCERT-CA-001` | Future lifecycle broker | Absent in active; after promotion executes only nationally authorised lifecycle operations. |
| `ELM-ADP-RP-REGCERT-CA-002` | Future registry comparator | Absent in active; after promotion binds certificate content to exact RP registry version. |
| `ELM-ADP-RP-REGCERT-CA-003` | Future artefact publisher | Absent in active; after promotion emits signed/cacheable validation material. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-007` | future/disabled `SVC-RPREG ↔ ADP-RP-REGCERT-CA ↔ EXT-RP-REGCERT-CA` | `001`–`005` | Active invocation rejects before call/state; future invalid/mismatched/revoked/stale/unavailable material never becomes valid. |
| `CTR-007` | future signed/status artefacts → consumers | `003`–`005` | No active artefact exists; after promotion consumers validate locally without transaction lookup/usage signal. |
| `CTR-019`, `CTR-035`–`CTR-037` | future `PKG-POLICY`/platform controls | all | No active workload identity/key/telemetry route; future unknown policy or unauthorized operation fails closed. |

## State, data and trust

No adapter data is stored in the active profile. After promotion, stored data
is limited to certificate bytes/reference, fingerprint, RP and registry-version
identifiers, validity/status and verification evidence. The provider signing
key remains outside the project. Certificate content cannot grant a purpose or
attribute absent from the authoritative registration record.

## Security, privacy and failure handling

Active invocation always returns the exact disabled/no-route outcome before any
external call or durable state. After promotion, missing optional certificate is distinguishable from an invalid mandatory one.
Signature, trust, status, registry-version or semantic mismatch fails closed;
stale cached certificates do not override a newer suspension/cancellation.

## Deployment and operations

There is no active deployment unit or runtime resource. A future promoted
adapter has separate read/lifecycle credentials, monitored trust-anchor
rotation and a bounded cache; registry/provider outages use an approved
offline/freshness policy rather than best-effort acceptance.

## Verification and traceability

Active tests cover schema/model validation and prove no process/image/endpoint,
CA identity, credential, egress, cache, queue or state plus immediate no-route
rejection. Future promotion tests cover absent/valid/expired/revoked
certificates, wrong issuer/RP, registry drift, intended-use expansion,
rollover, outage and privacy-safe logging.

Primary coverage: `SRV-007`, `SRV-022`, `ACC-003`–`ACC-005`, `ACC-020`,
`ACC-047`, `J-03`, `J-16` and `CTR-007`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: decide the national mandate, provider, profile, online-registry
  fallback and freshness budget under `Q-10` before baseline.
- A missing optional certificate is not an error; accepting an invalid or stale
  mandatory certificate is never an allowed fallback.

## Upstream references

- [ARF registration-certificate role](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/c03dc5a5b185d4f7582cec550d3797cdd3d3023a/docs/architecture-and-reference-framework-main.md)
- [RP registration reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)

No dedicated production registration-certificate provider is present upstream.
