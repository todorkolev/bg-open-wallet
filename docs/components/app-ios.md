# APP-IOS — iOS Wallet

[← Components](README.md) · [Architecture](../architecture/README.md) · [Journeys](../architecture/journeys.md)

| Field | Value |
|---|---|
| Kind / ownership | iOS application / project-owned |
| Target path / work package | `apps/ios-wallet/` / `WP-21` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-04`, `Q-06`, `Q-11`, `Q-13`, `Q-15`, `Q-20`, `Q-23`, `Q-26`, `Q-27` |
| Upstream candidates | [Upstream adoption map](../upstream/README.md#candidate-component-adoption-map) |

## Purpose and boundary

`APP-IOS` е iOS Wallet Unit client със същите externally observable wallet
capabilities като Android, но със самостоятелна Apple platform assurance,
Secure Enclave/Keychain и lifecycle evidence граница.

- **Owns:** iOS UX, approved secure-key calls, encrypted local stores, protocol
  client state, consent/WYSIWYS и user-initiated external hand-offs.
- **Does not own:** issuer/source truth, RP registration, QTSP signing,
  public status, central history или certification decisions.
- **Invariant:** platform convenience APIs не се приемат автоматично като
  certified WSCA/WSCD; всяка assurance claim е profile- и evidence-bound.

```mermaid
flowchart LR
    User[User] --> IOS[APP-IOS]
    IOS -->|CTR-001| WP[SVC-WP]
    IOS -->|CTR-025| WUS[SVC-WUS]
    IOS -->|CTR-002/026| Issuers[SVC-PID / SVC-ATTEST]
    IOS -->|CTR-008| Verifier[APP/SVC-VERIFIER]
    IOS -->|CTR-012| QTSP[ADP-QTSP]
    IOS -->|CTR-017/023| Rights[Reporting and RP rights boundaries]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-IOS-001` | install, activation or recovery | unit remains gated until key, account and activation prerequisites succeed | `WAL-001`, `WAL-002`, `WAL-010`, `WAL-017`, `WAL-022`, `WAL-023`, `SRV-023` | `ACC-001`, `ACC-008`, `ACC-016`, `ACC-021`, `ACC-022`, `ACC-038`, `ACC-043`, `ACC-056` |
| `CAP-APP-IOS-002` | PID/EAA issuance offer or local credential-deletion request | validated credential and disclosure policy are stored, or the credential is removed locally, under the correct profile without implying issuer revocation | `WAL-003`, `WAL-017`, `WAL-025`, `WAL-034`, `SRV-021`, `SRV-026` | `ACC-002`, `ACC-016`, `ACC-024`, `ACC-039`, `ACC-046`, `ACC-053`, `ACC-059` |
| `CAP-APP-IOS-003` | native, browser, combined, intermediary, proximity, W2W, ZKP or representation request | trust, status, separated actors/purposes, minimisation, policy and consent gates precede disclosure | `WAL-004`–`WAL-008`, `WAL-016`, `WAL-018`, `WAL-025`, `WAL-026`, `WAL-029`–`WAL-031`, `WAL-033` | `ACC-003`–`ACC-007`, `ACC-017`, `ACC-025`, `ACC-027`, `ACC-030`, `ACC-036`, `ACC-048`, `ACC-049`, `ACC-051` |
| `CAP-APP-IOS-004` | qualified signature or conditional seal request | typed credential/role, WYSIWYS, transaction-bound authorization and validation gate the result | `WAL-011`, `WAL-012`, `WAL-015`, `WAL-021`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-031`, `ACC-034`, `ACC-037`, `ACC-060` |
| `CAP-APP-IOS-005` | operation, local credential deletion or rights action | protected local history records the operation/deletion and truthful TS7/TS8/support hand-off state | `WAL-009`, `WAL-019`, `WAL-020`, `WAL-024`, `WAL-028`, `WAL-034` | `ACC-018`, `ACC-023`, `ACC-028`, `ACC-045`, `ACC-046` |
| `CAP-APP-IOS-006` | startup/update and critical UX | privacy-safe telemetry, accessible bilingual UX and safe schema migration | `WAL-013`, `WAL-014`, `WAL-016`, `SUP-001`, `OPS-001` | `ACC-013`, `ACC-014`, `ACC-029`, `ACC-030`, `ACC-042`, `ACC-043` |
| `CAP-APP-IOS-007` | approved TS12 SCA Attestation presentation request | category/type metadata, disclosure policy, request signature/encryption and transaction schema validate; exact payload is rendered, two independent factor categories are applied and a holder-bound OID4VP/KB-JWT response is returned | `WAL-032`, `SRV-031` | `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-IOS-001` | Wallet shell and navigation | lifecycle-safe SwiftUI UX, accessibility and locales | iOS process; payload-free telemetry |
| `ELM-APP-IOS-002` | Secure key facade | Keychain/Secure Enclave/approved WSCD calls | exact Q-04/Q-23 assurance profile `OPEN` |
| `ELM-APP-IOS-003` | Credential and protocol engine | issuance, presentation, status and policy evaluation | encrypted device-local store |
| `ELM-APP-IOS-004` | Consent/signature/seal surface | RP consent, typed signer/entity/capacity, WYSIWYS and authorization evidence | transient render state |
| `ELM-APP-IOS-005` | Local history and rights module | history, export/delete and external hand-offs | encrypted, integrity-protected local store |
| `ELM-APP-IOS-006` | Update and policy verifier | signed release, blocked version and migration gates | signed metadata cache |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001`, `CTR-025` | bidirectional | `SVC-WP`, `SVC-WUS` | `001` | activation/lifecycle fails closed |
| `CTR-002`, `CTR-026`, `CTR-031`, `CTR-039` | bidirectional/read | `SVC-PID`, `SVC-ATTEST`, external attestation issuers, `SVC-CATALOG` | `002` | invalid issuer/status/schema/catalogue or activation blocks use |
| `CTR-006`–`CTR-011` | bidirectional/local-read | RP request plus signed registry, CA, trust, status and validation artefacts | `003` | stale/unknown/revoked/policy mismatch is shown accurately and blocked/risk-gated; no per-use CA/registry lookup |
| `CTR-012`, `CTR-015` | bidirectional | qualified signature/seal and notification boundaries | `004` | no false signature/seal success or credential-role substitution |
| `CTR-033` | bidirectional | `ADP-SCA`, `SVC-VERIFIER` and authorised payment RP boundary | `007` | wrong category/type/schema/disclosure/signature/encryption, altered payload, duplicate `jti`, wrong binding or factor-category evidence is rejected |
| `CTR-016`, `CTR-017`, `CTR-023` | outbound/user hand-off | support, DPA and RP boundaries | `005` | initiation is not delivery or completed action |

## State, data and trust

Canonical lifecycle semantics remain in [Journeys](../architecture/journeys.md).

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| wallet private keys | D4 | approved Secure Enclave/WSCD boundary | key lifecycle profile | user-controlled device boundary |
| credentials and policies | D3/D4 | encrypted local store | issuer/user lifecycle | application encryption plus device key |
| local transaction history | D3 | encrypted local store | pending approved retention profile | user export/delete controls |
| trust/status/policy cache | D1–D2 | local cache | profile freshness | signed artefact verification |

## Security, privacy and failure handling

- Credential, consent, disclosure and identity-derived analytics are forbidden.
- Jailbreak/device compromise, backup restore, screen capture, extension/share
  boundaries, replay and rollback require iOS-specific negative evidence.
- W2W, migration, browser/combined/ZKP/payment/representation profiles and
  optional second-channel notice remain gated. Legacy/project AER remains
  optional evidence-only and cannot become a signing or validity dependency.
- `OPEN`: exact iOS assurance and compensating controls under Q-23; generic
  Android evidence cannot be reused as iOS evidence.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| signed iOS application | user device and approved OS intents | per-device; profile-limited offline operation | critical-flow targets `OPEN` | no central key backup; transactional local schema upgrade |

## Verification and traceability

All `WAL-001`–`WAL-035` apply unless an accepted profile explicitly narrows a
platform capability. Cross-cutting evidence covers `GOV-003`, `DAT-001`,
`SEC-001`, `SUP-001`, `OPS-001` and `ACC-013`, `ACC-014`, `ACC-026`,
`ACC-029`, `ACC-035`, `ACC-038`, `ACC-041`–`ACC-043`, `ACC-046`,
`ACC-048`–`ACC-051`, `ACC-053`, `ACC-056`. New end-to-end views are
`J-14`, `J-15`, `J-17`, `J-23`, `J-24` and `J-25`.

## Decisions, risks and deviations

- `OPEN`: Apple platform assurance matrix, background execution/status limits,
  backup behavior and supported device/OS floor.
- No dossier text closes Q-04/Q-23 or permits Q-26/Q-27-gated features.
- Platform-specific deviations require their own ADR and independent evidence.
