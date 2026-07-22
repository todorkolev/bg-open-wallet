# ADP-QTSP — Qualified Signature, Seal and Preservation Provider Adapter

[← Component catalog](README.md) · [External QTSP](../integrations/ext-qtsp.md)

| Field | Value |
|---|---|
| Kind / ownership | future qualified signature/seal/preservation adapter / project-owned; executable-disabled in active profile |
| Target path / work package | `adapters/qtsp/` / `WP-70` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-012`, `CTR-013`, `CTR-041` |

## Purpose and boundary

`ADP-QTSP` is the future provider-neutral boundary for remote qualified
signatures, qualified seals and conditional external qualified preservation.
Active `V1-A SYNTHETIC_SIGNING_ONLY` exposes no external-QES/preservation route
and contains only contract schema/models plus negative `CTR-012`/`CTR-041`
no-route fixtures. There is no adapter process, image, endpoint, provider
credential, egress, queue or state. A future V1-B translates the
approved CSC/ETSI and preservation profiles plus transaction-bound user
authorisation to the provider explicitly selected by the user from at least two
independently accepted external providers. It never holds the qualified private key and
does not self-assert QTSP, rQSCD, signature, seal or preservation status.
Natural-person QES and legal-entity seal credentials, keys, mandates and legal
effects remain distinct in every request, result and evidence record.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-QTSP-001` | Active invocation is no-route rejection; before future V1-B activation, at least two exact-pinned provider profiles independently pass equal admission, trust, contract and conformance gates. | `WAL-011`, `WAL-021`, `WAL-035`, `SRV-032`, `ACC-009`, `ACC-037`, `ACC-060`, `ACC-061` |
| `CAP-ADP-QTSP-002` | Neutral discovery and explicit user choice precede provider-specific enrollment, credential listing and lifecycle operations; no provider is privileged or preselected, and natural-person versus legal-entity roles remain distinct. | `WAL-011`, `WAL-021`, `WAL-035`, `ACC-009`, `ACC-037`, `ACC-060` |
| `CAP-ADP-QTSP-003` | DTBS/R, evaluated SAD/SAM authorization, entity/capacity context and permitted count remain bound to one typed signature or seal transaction; optional legacy/project AER is evidence-only; when its typed `CAP-050` branch is enabled, this is the prepare-stage producer. | `WAL-012`, `WAL-027`, `WAL-035`, `SRV-018`, `ACC-010`, `ACC-011`, `ACC-037`, `ACC-060` |
| `CAP-ADP-QTSP-004` | A signature, seal or preservation response becomes an idempotent, independently verifiable result and evidence reference; enabled QES/qseal transparency finalizes the exact result hash before success. | `WAL-012`, `WAL-027`, `WAL-035`, `SRV-018`, `SRV-032`, `ACC-010`, `ACC-011`, `ACC-037`, `ACC-060`, `ACC-061` |
| `CAP-ADP-QTSP-005` | Suspension/revocation, preservation renewal/export and provider routing cannot weaken sole-control, qualification, retention or validation guarantees. | `WAL-011`, `WAL-021`, `WAL-035`, `SRV-032`, `ACC-009`, `ACC-037`, `ACC-060`, `ACC-061` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-QTSP-001` | Future provider catalog/profile router | Absent in active; after promotion resolves exact profile only after explicit user choice, without silent/default routing or switching. |
| `ELM-ADP-QTSP-002` | Future credential lifecycle client | Absent in active; after promotion handles enrolment, listing, suspension and revocation. |
| `ELM-ADP-QTSP-003` | Future signature/seal transaction broker | Absent in active; after promotion binds credential, DTBS/R, capacity, authorization and idempotent provider call. |
| `ELM-ADP-QTSP-004` | Future result/preservation normaliser | Absent in active; after promotion produces validation input, renewal/export state and evidence refs. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-012` | future/disabled `APP-AND/APP-IOS → ADP-QTSP ↔ EXT-QTSP` | `001`–`005` | Active invocation rejects before call/state; future invalid/replayed authorization, mismatch, timeout or malformed receipt fails closed. |
| `CTR-013` | future conditional typed QES/qseal flow → transparency service | `003`, `004` | No active identity-event route; future use requires matching `CAP-050` and cannot substitute publication for validation. |
| `CTR-011` | future wallet validation of an adapter result | `004` | No active adapter result exists; future Wallet success is withheld unless independent validation succeeds. |
| `CTR-015` | future optional second channel | `004` | No active QES transaction or second-channel route. |
| `CTR-041` | future/disabled `SVC-VAL/OPS-EVIDENCE ↔ ADP-QTSP ↔ EXT-QTSP` | `001`, `004`, `005` | Active invocation rejects before call/state; after promotion only this adapter may hold provider credentials and failed qualification/renewal/export blocks success. |

## State, data and trust

The active profile stores no adapter data. After promotion, the adapter handles typed credential/key references, DTBS/R hashes, nonces,
audience, represented-entity/capacity context, authorisation and provider
receipt—not wallet credentials or document content unless the selected contract
strictly requires it. Provider identity, qualified-service status, algorithms,
TSA, preservation policy and evidence profile are exact-pinned.

## Security, privacy and failure handling

Unknown provider capability, wrong/expired/replayed authorisation, DTBS/R
mismatch, status uncertainty, timeout or malformed receipt fail closed. A retry
is bound to the same provider, transaction and hash and cannot create a second
signature, switch providers or downgrade QES to synthetic/lower-assurance
signing or to a separately governed future device-AdES path.

## Deployment and operations

No `ADP-QTSP` deployment unit exists in active V1-A. There is no process/image,
endpoint, provider credential, external egress, queue or adapter state. After
promotion, provider connectors have isolated credentials, rate/circuit limits
and explicit regional routing; only the adapter's restricted-egress worker may
call the qualified preservation provider. `SVC-VAL` and `OPS-EVIDENCE` retain
no direct provider credential/egress. Sandbox and production identities,
endpoints, evidence and status are never interchangeable.

## Verification and traceability

Active tests validate schemas/models and prove immediate no-route rejection and
absence of every runtime resource. Future contract/simulator tests cover enrollment, signature, seal, preservation,
cancellation, replay, wrong audience/hash/entity/capacity, credential-role
substitution, provider timeout, duplicate callback, revoked credential, failed
renewal/export and independent final validation. Evidence distinguishes
simulator success from production sole-control or qualified-service enforcement.

Primary coverage: `WAL-011`, `WAL-012`, `WAL-021`, `WAL-027`, `WAL-035`,
`SRV-032`, `ACC-009`, `ACC-010`, `ACC-037`, `ACC-060`, `ACC-061`, `J-06`,
`J-25`, `J-26`, `CTR-012`, `CTR-013` and `CTR-041`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: resolve `Q-11`, `Q-18` and `Q-20`, admit at least two external
  QTSP/provider profiles under equal criteria, and prove neutral user choice,
  sole control, rQSCD status and evidence retention before V1-B production use.
- Simulator or CSC interoperability success must never be represented as proof
  that a signature, service or device is qualified.

## Upstream references

- [Android rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core)
- [iOS CSC client](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift)
- [JVM CSC client](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt)
- [QTSP test service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
