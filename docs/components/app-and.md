# APP-AND — Android Wallet

[← Components](README.md) · [Architecture](../architecture/README.md) · [Journeys](../architecture/journeys.md)

| Field | Value |
|---|---|
| Kind / ownership | Android application / project-owned |
| Target path / work package | `apps/android-wallet/` / `WP-20` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-04`, `Q-06`, `Q-11`, `Q-13`, `Q-14`, `Q-15`, `Q-20`, `Q-23`, `Q-26`, `Q-27`, `Q-29` |
| Upstream candidates | [Upstream adoption map](../upstream/README.md#candidate-component-adoption-map) |

## Purpose and boundary

`APP-AND` е Android Wallet Unit client: държи user-controlled wallet keys и
credentials, показва wallet disclosure authorization и WYSIWYS, изпълнява issuance/presentation/QES
protocolите и пази local history.

- **Owns:** Android UX, device-bound key calls, encrypted local stores, local
  policy enforcement, protocol client state и user-initiated hand-offs.
- **Does not own:** civil-identity proofing, issuer truth, RP registration,
  qualified-signature creation, public status, central history или authority
  decisions.
- **Invariant:** private keys и credential payload не напускат позволената
  device/WSCD boundary; backend reachability никога не замества disclosure authorization,
  verifier trust или status validation.

```mermaid
flowchart LR
    User[User] --> AND[APP-AND]
    AND -->|CTR-043| Device[Android OS / WSCA / WSCD]
    AND -->|CTR-001| WP[SVC-WP]
    AND -->|CTR-025| WUS[SVC-WUS]
    AND -->|CTR-002| PID[SVC-PID]
    AND -->|CTR-026| ATT[SVC-ATTEST]
    AND -->|CTR-008| RP[APP/SVC-VERIFIER]
    AND -->|CTR-012| QTSP[ADP-QTSP]
    AND -->|CTR-017/023/042| Rights[Reporting and controller-scoped rights boundaries]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-AND-001` | install, activation or recovery | unit stays locally gated until `CTR-001` confirms approved key/activation prerequisites and successful idempotent enrollment of an independent recovery method; duplicate, cancelled or abandoned bootstrap remains non-operational; the app never persists/logs/exports factor secrets, and a factor available only in this unit/device cannot count as independent | `WAL-001`, `WAL-002`, `WAL-010`, `WAL-017`, `WAL-022`, `WAL-023`, `SRV-023` | `ACC-001`, `ACC-008`, `ACC-016`, `ACC-021`, `ACC-022`, `ACC-038`, `ACC-043`, `ACC-055`, `ACC-056` |
| `CAP-APP-AND-002` | PID/EAA issuance offer or local credential-deletion request | validated credential is stored or removed locally under the correct issuer/status/policy profile without implying issuer revocation | `WAL-003`, `WAL-017`, `WAL-025`, `WAL-034`, `SRV-021`, `SRV-026` | `ACC-002`, `ACC-016`, `ACC-024`, `ACC-039`, `ACC-046`, `ACC-053`, `ACC-059` |
| `CAP-APP-AND-003` | native, browser, combined, intermediary, proximity, W2W, ZKP or representation request | trusted request, separated actors/purposes, minimisation and fresh wallet disclosure authorization precede disclosure; no stable protocol metadata or presentation-triggered control-plane/status/telemetry call is emitted | `WAL-004`–`WAL-008`, `WAL-016`, `WAL-018`, `WAL-025`, `WAL-026`, `WAL-029`–`WAL-031`, `WAL-033`, `DAT-002` | `ACC-003`–`ACC-007`, `ACC-017`, `ACC-025`, `ACC-027`, `ACC-030`, `ACC-036`, `ACC-048`, `ACC-049`, `ACC-051`, `ACC-063`, `ACC-064`, `ACC-067` |
| `CAP-APP-AND-004` | qualified signature or conditional seal request | typed credential/role, transaction-bound authorization, WYSIWYS and final validation gate the result | `WAL-011`, `WAL-012`, `WAL-015`, `WAL-021`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-031`, `ACC-034`, `ACC-037`, `ACC-060` |
| `CAP-APP-AND-005` | completed/failed operation, local credential deletion, selected-scope export or controller-scoped rights action | protected local history records truthful state; export requires fresh authorization and authenticated encryption without plaintext temp; deletion/rights preserve separate hand-off, partial, retained and completed receipts | `WAL-009`, `WAL-019`, `WAL-020`, `WAL-024`, `WAL-028`, `WAL-034`, `WAL-036`, `DAT-001` | `ACC-018`, `ACC-023`, `ACC-028`, `ACC-042`, `ACC-045`, `ACC-046`, `ACC-066`, `ACC-068` |
| `CAP-APP-AND-006` | startup/update, scheduled privacy refresh and critical UX | signed use-independent cache refresh, privacy-safe telemetry, explicit backup exclusion, bilingual accessible UX, freshness explanation and safe upgrade | `WAL-013`, `WAL-014`, `WAL-016`, `WAL-036`, `SUP-001`, `OPS-001` | `ACC-013`, `ACC-014`, `ACC-029`, `ACC-030`, `ACC-038`, `ACC-042`, `ACC-043`, `ACC-066` |
| `CAP-APP-AND-007` | approved TS12 SCA Attestation presentation request | category/type metadata, disclosure policy, request signature/encryption and transaction schema validate; exact payload is rendered, two independent factor categories are applied and a holder-bound OID4VP/KB-JWT response is returned | `WAL-032`, `SRV-031` | `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-AND-001` | Wallet shell and navigation | lifecycle-safe UX, accessibility and locale routing | Android process; no business payload telemetry |
| `ELM-APP-AND-002` | Secure key facade | Android Keystore/StrongBox/WSCD calls and key non-export policy | hardware/profile dependent; exact Q-04/Q-23 evidence `OPEN` |
| `ELM-APP-AND-003` | Credential and protocol engine | issuance, presentation, status and disclosure-policy processing | encrypted device-local store |
| `ELM-APP-AND-004` | Disclosure-authorization/signature/seal surface | wallet disclosure authorization, typed signer/entity/capacity, WYSIWYS and authorization evidence; GDPR consent appears only for an independently approved RP basis | transient render state; secrets excluded from logs |
| `ELM-APP-AND-005` | Local history and rights module | transaction records, fresh-authorized encrypted export, forensic delete, TS7/TS8/support and `CTR-042` controller receipts | encrypted, integrity-protected device-local store; no plaintext export temp |
| `ELM-APP-AND-006` | Update, cache and policy verifier | release manifest, minimum version, schema migration and scheduled/bucketed signed trust/status/registry refresh gates | signed metadata cache; no private-key export or use-triggered refresh |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-001`, `CTR-025` | bidirectional | `SVC-WP`, `SVC-WUS` | `001` | missing/ambiguous recovery-enrollment confirmation, duplicate/cancel/abandon or activation failure leaves the unit non-operational; no factor secret or invented unit state |
| `CTR-043` | local/platform boundary | `EXT-DEVICE` Android OS/WSCA/WSCD/keystore | `001`, `006` | unsupported API/profile, stale/invalid evidence, wrong app/key binding, failed user control or test/software fallback leaves the sensitive operation unavailable; private key never crosses |
| `CTR-002`, `CTR-026`, `CTR-031`, `CTR-039` | bidirectional/read | `SVC-PID`, `SVC-ATTEST`, external attestation issuers, `SVC-CATALOG` | `002` | invalid issuer/status/schema/catalogue or activation blocks use |
| `CTR-006`–`CTR-011` | bidirectional/local-read | RP request plus signed registry, CA, trust, status and validation artefacts | `003` | unknown, stale, revoked or policy mismatch blocks/risk-gates accurately; all control artefacts are prefetched independently and there is no per-use CA/registry/trust/status lookup or telemetry |
| `CTR-012`, `CTR-015` | bidirectional | `ADP-QTSP`, notification boundary | `004` | no signature/seal success before typed authorization and final validation |
| `CTR-033` | bidirectional | `ADP-SCA`, `SVC-VERIFIER` and authorised payment RP boundary | `007` | wrong category/type/schema/disclosure/signature/encryption, altered payload, duplicate `jti`, wrong binding or factor-category evidence is rejected |
| `CTR-016`, `CTR-017`, `CTR-023`, `CTR-042` | outbound/user hand-off or controller-scoped request | support, DPA, RP and accountable-controller boundaries | `005` | one-time minimum-scope request; hand-off/acceptance/partial/retained/processor-pending/completed remain distinct and no central rights payload is created |

## State, data and trust

Unit, PID/attestation and transaction states follow the canonical lifecycle
diagrams in [Journeys](../architecture/journeys.md); this page does not create a
second state machine.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| wallet private keys | D4 | approved WSCD/keystore | key lifecycle profile | user-controlled device boundary |
| credentials and disclosure policies | D3/D4 | encrypted local store | issuer/user lifecycle | app encryption plus device key |
| local transaction history | D3 | encrypted local store | pending approved retention profile | user controls export and deletion |
| trust/status/policy cache | D1–D2 | local cache | profile-specific freshness | signed artefact verification |
| encrypted export and local deletion receipts | D2–D3 | user-selected destination plus bounded local receipt index | expiry/controller profile | fresh user authorization; no plaintext temp, private key or returned-rights payload in receipt index |

## Security, privacy and failure handling

- No credential, disclosure-authorization contents, presentation-pair or identity-derived analytics.
- Production manifest and data-extraction/backup rules exclude wallet databases,
  keys, history, protocol state, caches and export working material from Android
  Auto Backup, cloud/device transfer and default sync. Restore/extraction tests
  must show absence; explicit user migration remains separately Q-27-gated.
- Export uses a fresh user-presence/authentication gate, selected scope, fresh
  salt/nonce and approved authenticated encryption. Cancel, share failure and
  expiry leave no plaintext file; deletion covers Room/SQLCipher database,
  WAL/SHM/journal, cache, thumbnails, clipboard and share-provider remnants.
- Presentation and local-history actions do not schedule or accelerate
  status/trust/registry refresh or health telemetry. Direct issuer/status fetch
  in the presentation path is forbidden in every profile; a future profile may
  only select a different use-independent scheduled/batched signed-cache refresh.
- Rooted/compromised-device, overlay, screen-capture, replay, downgrade and
  rollback behavior require platform-specific threat-model evidence.
- W2W, migration, browser/combined/ZKP/payment/representation profiles and
  optional second-channel notice remain disabled until their applicable
  decision/profile gates close. Legacy/project AER remains optional
  evidence-only and cannot become a signing or validity dependency.
- `OPEN`: exact Android WSCD certification/attestation matrix and compensating
  controls must be fixed by Q-04/Q-23 review.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| signed Android application | user device and OS intents | per-device; offline-capable where profile allows | crash-free/critical-flow targets `OPEN` | no automatic/cloud/device-transfer backup of wallet data; transactional schema upgrade; explicit encrypted export only |

## Verification and traceability

All `WAL-001`–`WAL-036` scenarios are applicable unless an accepted profile
explicitly narrows a platform capability. Cross-cutting gates are `GOV-003`,
`DAT-001`, `SEC-001`, `SUP-001` and `OPS-001`; evidence is recorded through
their mapped `ACC-013`, `ACC-014`, `ACC-026`, `ACC-029`, `ACC-035`,
`ACC-038`, `ACC-041`–`ACC-043`, `ACC-046`, `ACC-048`–`ACC-051`,
`ACC-053`, `ACC-055` and `ACC-056` results. New end-to-end views are `J-14`, `J-15`,
`J-17`, `J-23`, `J-24`, `J-25` and `J-27`; rights/deletion uses `CTR-042`,
while device/key evidence uses `CTR-043`.
Physical-device evidence includes Android backup extraction/device-transfer,
packet capture proving no presentation-triggered phone-home, colluding-verifier
transcript comparison, export cancel/wrong-key/tamper and post-delete filesystem
inspection covering database auxiliaries and share/cache remnants.

## Decisions, risks and deviations

- `OPEN`: Android-specific platform matrix, exact biometric/user-authentication
  profiles, background status behavior and offline limits.
- No dossier statement closes `Q-04`, `Q-23`, `Q-26`, `Q-27` or `Q-29`.
- Any upstream divergence requires an explicit ADR/deviation and new evidence.
