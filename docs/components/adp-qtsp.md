# ADP-QTSP — Qualified Signature, Seal and Preservation Provider Adapter

[← Component catalog](README.md) · [External QTSP](../integrations/ext-qtsp.md)

| Field | Value |
|---|---|
| Kind / ownership | qualified signature/seal/preservation adapter / project-owned |
| Target path / work package | `adapters/qtsp/` / `WP-70` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-012`, `CTR-013`, `CTR-041` |

## Purpose and boundary

`ADP-QTSP` is the provider-neutral boundary for remote qualified signatures,
qualified seals and conditional external qualified preservation. Active
`V1-A UEP_ONLY` exposes no external-QES route. A future V1-B translates the
approved CSC/ETSI and preservation profiles plus transaction-bound user
authorisation to the provider explicitly selected by the user from at least two
independently accepted external providers. It never holds the qualified private key and
does not self-assert QTSP, rQSCD, signature, seal or preservation status.
Natural-person QES and legal-entity seal credentials, keys, mandates and legal
effects remain distinct in every request, result and evidence record.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-QTSP-001` | Before future V1-B activation, at least two exact-pinned external-provider capability profiles independently pass the same admission, trust, contract and conformance gates. | `WAL-011`, `WAL-021`, `WAL-035`, `SRV-032`, `ACC-009`, `ACC-037`, `ACC-060`, `ACC-061` |
| `CAP-ADP-QTSP-002` | Neutral discovery and explicit user choice precede provider-specific enrollment, credential listing and lifecycle operations; no provider is privileged or preselected, and natural-person versus legal-entity roles remain distinct. | `WAL-011`, `WAL-021`, `WAL-035`, `ACC-009`, `ACC-037`, `ACC-060` |
| `CAP-ADP-QTSP-003` | DTBS/R, evaluated SAD/SAM authorization, entity/capacity context and permitted count remain bound to one typed signature or seal transaction; optional legacy/project AER is evidence-only; when its typed `CAP-050` branch is enabled, this is the prepare-stage producer. | `WAL-012`, `WAL-027`, `WAL-035`, `SRV-018`, `ACC-010`, `ACC-011`, `ACC-037`, `ACC-060` |
| `CAP-ADP-QTSP-004` | A signature, seal or preservation response becomes an idempotent, independently verifiable result and evidence reference; enabled QES/qseal transparency finalizes the exact result hash before success. | `WAL-012`, `WAL-027`, `WAL-035`, `SRV-018`, `SRV-032`, `ACC-010`, `ACC-011`, `ACC-037`, `ACC-060`, `ACC-061` |
| `CAP-ADP-QTSP-005` | Suspension/revocation, preservation renewal/export and provider routing cannot weaken sole-control, qualification, retention or validation guarantees. | `WAL-011`, `WAL-021`, `WAL-035`, `SRV-032`, `ACC-009`, `ACC-037`, `ACC-060`, `ACC-061` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-QTSP-001` | Provider catalog/profile router | Resolves eligible exact capability, trust and endpoint versions after explicit user choice; never performs silent/default routing or automatic provider switching. |
| `ELM-ADP-QTSP-002` | Credential lifecycle client | Handles enrolment, listing, suspension and revocation. |
| `ELM-ADP-QTSP-003` | Signature/seal transaction broker | Binds typed credential, DTBS/R, entity/capacity, authorization and idempotent provider calls. |
| `ELM-ADP-QTSP-004` | Result/preservation normaliser | Produces validation input, renewal/export state and immutable evidence references. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-012` | `APP-AND/APP-IOS → ADP-QTSP ↔ EXT-QTSP` | `001`–`005` | Unknown capability, invalid/replayed authorization, hash mismatch, timeout or malformed receipt fails closed. |
| `CTR-013` | conditional typed QES/qseal flow → transparency service | `003`, `004` | Used only when the matching `CAP-050` event type is enabled; QES and qseal types cannot substitute for each other, and publication cannot substitute for independent validation. |
| `CTR-011` | wallet → `SVC-VAL` with the signed result/evidence returned by this adapter | `004` | This adapter does not call or own `CTR-011`; Wallet success is withheld when independent validation is unavailable or fails. |
| `CTR-015` | optional second channel via `ADP-NOTIF` | `004` | Disabled unless the governing decision and consent profile enable it. |
| `CTR-041` | `SVC-VAL/OPS-EVIDENCE ↔ ADP-QTSP ↔ EXT-QTSP` | `001`, `004`, `005` | `ADP-QTSP` is the sole external caller and provider-credential holder; unknown qualification, failed renewal/validation or incomplete export prevents a preservation-success claim. |

## State, data and trust

The adapter handles typed credential/key references, DTBS/R hashes, nonces,
audience, represented-entity/capacity context, authorisation and provider
receipt—not wallet credentials or document content unless the selected contract
strictly requires it. Provider identity, qualified-service status, algorithms,
TSA, preservation policy and evidence profile are exact-pinned.

## Security, privacy and failure handling

Unknown provider capability, wrong/expired/replayed authorisation, DTBS/R
mismatch, status uncertainty, timeout or malformed receipt fail closed. A retry
is bound to the same provider, transaction and hash and cannot create a second
signature, switch providers or downgrade QES to УЕП.

## Deployment and operations

Provider connectors have isolated credentials, rate/circuit limits and explicit
regional routing. Only this adapter's restricted-egress worker may call the
qualified preservation provider; `SVC-VAL` and `OPS-EVIDENCE` exchange bounded
requests/results or evidence references through `CTR-041` and have no provider
credential or direct egress. Sandbox and production identities, endpoints,
evidence and status are never interchangeable.

## Verification and traceability

Contract/simulator tests cover enrollment, signature, seal, preservation,
cancellation, replay, wrong audience/hash/entity/capacity, credential-role
substitution, provider timeout, duplicate callback, revoked credential, failed
renewal/export and independent final validation. Evidence distinguishes
simulator success from production sole-control or qualified-service enforcement.

Primary coverage: `WAL-011`, `WAL-012`, `WAL-021`, `WAL-027`, `WAL-035`,
`SRV-032`, `ACC-009`, `ACC-010`, `ACC-037`, `ACC-060`, `ACC-061`, `J-06`,
`J-25`, `J-26`, `CTR-012`, `CTR-013` and `CTR-041`.

## Decisions, risks and deviations

- `OPEN`: resolve `Q-11`, `Q-18` and `Q-20`, admit at least two external
  QTSP/provider profiles under equal criteria, and prove neutral user choice,
  sole control, rQSCD status and evidence retention before V1-B production use.
- Simulator or CSC interoperability success must never be represented as proof
  that a signature, service or device is qualified.

## Upstream references

- [Android rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core)
- [iOS CSC client](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift)
- [JVM CSC client](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt)
- [QTSP test service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
