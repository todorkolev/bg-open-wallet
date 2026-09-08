# APP-VERIFIER — Reference Verifier / RP Application

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | target reference relying-party application / project-owned candidate |
| Target path / work package | `apps/verifier/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-03`, `Q-10`, `Q-14`, `Q-15`, `Q-21`, `Q-26` |
| Primary contracts | planned `CTR-027`, `CTR-028`, `CTR-042`, `CTR-043`; existing `CTR-008` |

## Purpose and boundary

`APP-VERIFIER` is the target reference RP-facing application used to implement,
demonstrate and test remote/proximity presentations, intended-use policy and
accessible alternative paths. It is not a universal RP product or an authority
registry. Production deployment remains conditional on a reviewed controller,
retention, RP-registration, security and operations profile.

- **Owns:** RP operator/user UX, request composition within approved policy,
  session correlation, display of verifier results and invocation of the exact
  RP-controlled reader/backend signing credential assigned to the instance.
- **Does not own:** RP registration, certificate issuance/status or CA keys,
  generic cryptographic validation, wallet disclosure authorization, trust/status truth or user
  identity master data.
- **Invariant:** it cannot request attributes outside the approved registration
  and cannot turn a warning/unknown validation result into success. A reader or
  RP-instance private key remains non-exportable in the approved RP-controlled
  secure boundary; the application holds at most its certificate/reference and
  invokes a bounded signing operation.

```mermaid
flowchart LR
    Operator[RP operator] --> VAPP[APP-VERIFIER]
    VAPP --> SDK[Embedded PKG-RP-SDK]
    SDK -->|CTR-027| VER[SVC-VERIFIER]
    VAPP -->|CTR-008| Wallet[APP-AND / APP-IOS]
    VAPP -->|CTR-043| Reader[Reader OS / secure keystore]
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS]
    VER -->|CTR-011| ValidationSvc[SVC-VAL]
    VAPP -->|CTR-028 approved cached/online branch| Assurance
    VER --> RPREG[SVC-RPREG]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-VERIFIER-001` | direct native online/proximity use case; FULL synthetic browser/combined/named-intermediary | active request contains only registered actor, purpose and attributes, fresh transaction metadata and exact RP/reader signing binding. In SYNTHETIC_E2E_V1, disabled channels have no entry point/bridge/route/state and reject before request/disclosure; FULL intermediary requires zero-persistence tests before feature acceptance; real intermediary authority requires promotion. FULL DEC-030: browser/combined/intermediary request preview with separate registered actors and no intermediary persistence. | `SRV-007`, `SRV-022`, `WAL-005`, `WAL-006`, `WAL-008`, `WAL-029`, `WAL-030`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-063`, `ACC-064` |
| `CAP-APP-VERIFIER-002` | wallet response | machine-readable validation/policy result is rendered with allowlisted claims only and has RP-purpose retention/deletion disposition without cross-session/RP identifier | `SRV-010`, `SRV-011`, `SRV-022`, `DAT-001` | `ACC-005`–`ACC-007`, `ACC-013`, `ACC-030`, `ACC-032`, `ACC-042`, `ACC-047` |
| `CAP-APP-VERIFIER-003` | offline/proximity session | exact QR/BLE reader role creates a fresh P-256 `EReaderKey` and session state, but signs detached ES256 ReaderAuthenticationBytes with the separate non-exportable RP ReaderAuth key matching its pre-issued maximum-30-day access leaf; it accepts one terminal DeviceResponse/status20 and only `eu.europa.ec.av.1/age_over_18=true`, while cache/time validation makes zero network calls | `WAL-004`, `WAL-016`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-006`, `ACC-007`, `ACC-013`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-064` |
| `CAP-APP-VERIFIER-004` | user declines wallet route | `synthetic-assisted-web-v1` accessible simulator handles both RP fixtures with a one-time run reference, no wallet/credential/identity graph and only a test result | `WAL-014`, `WAL-026` | `ACC-025`, `ACC-029` |
| `CAP-APP-VERIFIER-005` | conformance run for an approved profile | deterministic positive/negative fixture result is exported without production personal data; an unapproved W2W profile yields only disabled/gate evidence, not a simulated feature-success result | `SEC-001`, `DAT-001` | `ACC-024`, `ACC-027`, `ACC-035`, `ACC-042` |
| `CAP-APP-VERIFIER-006` | FULL AgeAtLeast18V1 response; representation remains disabled in both profiles | executable-disabled in SYNTHETIC_E2E_V1: no prover/verifier/mandate route/parameter/state exists and invocation rejects before request/disclosure; in FULL proof bindings, and after real promotion mandate bindings, and represented context are validated separately. FULL: AgeAtLeast18V1 minimal result plus explicit crypto/holder/status/non-production findings; representation remains disabled. | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-VERIFIER-001` | RP operator UI | use-case selection and request preview | browser/mobile reference UI |
| `ELM-APP-VERIFIER-002` | Presentation client | QR/deep-link/proximity orchestration and bounded invocation of the RP-controlled reader/backend signer | per-session random state; no private-key export, cross-session handle or offline interaction event |
| `ELM-APP-VERIFIER-003` | Result renderer and lifecycle | validation/policy/freshness explanation plus controller-scoped retention/deletion action | allowlisted RP result; no reusable credential copy, raw response or intermediary persistence |
| `ELM-APP-VERIFIER-004` | Test fixture mode | synthetic interoperability and negative scenarios | isolated synthetic data only |
| `ELM-APP-VERIFIER-005` | Synthetic alternative-access route | accessible explicit-decline route returning `TEST_ONLY_ALTERNATIVE_COMPLETED` | `.test` one-time fixture state only; no production-equivalence claim |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional through embedded client | `PKG-RP-SDK` → `SVC-VERIFIER` | `001`, `002`, `005`, `006` | the app cannot bypass SDK session/request/result guards; schema/policy/replay mismatch fails closed |
| `CTR-008` | bidirectional | `APP-AND`, `APP-IOS` | `001`, `003` | online `request_uri` GETs before first accepted response/expiry replay the byte-identical 300-second JAR without regenerating key/nonce/state/time; later GET is fixed 410/GONE without session/presentation data and non-GET rejects. Proximity absent/invalid ReaderAuth, wrong transcript/RP/certificate/profile, extra request/element, DeviceMAC, transport downgrade or non-status20 completion rejects; sent/ambiguous single-use credential is not retried |
| `CTR-005`, `CTR-006` | indirect/read active | `SVC-RPREG`, `ADP-RP-ACCESS-CA` artefacts | `001` | suspended/cancelled/invalid RP/access-certificate state prevents request |
| `CTR-007` | future/disabled | registration-certificate schema/no-route fixture | `001` negative gate only | invocation rejects before adapter call/state; absence does not block active registry/access-certificate validation |
| `CTR-028` | direct/read for local proximity; indirect through `SVC-VERIFIER` for online sessions | signed trust/status artefacts only | `002`, `003`, `006` | exact unsigned embedded validation policy is release-manifest-digest-bound; validation is local or a transient authenticated `CTR-011` call/result, never a signed projection/reusable cache; unknown/stale/error/policy conflict is never coerced |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `001`, `003`, `006` | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. |
| `CTR-042` | controller-scoped lifecycle | RP/controller endpoint and its stores/processors | `002` | access/export/expiry/deletion is exact-RP scoped; partial/retained/processor/backup state remains explicit without cross-RP subject search |
| `CTR-043` | bidirectional/local or RP-controlled signer call | `EXT-DEVICE` reader OS, secure keystore or approved RP signer | `001`, `003` | missing, revoked, stale, wrong-instance, non-approved or exportable key/certificate blocks request signing; no test-key fallback |

The RP controls reader-instance key custody and certificate use. The selected
Android verifier-core snapshot does not implement ReaderAuth; the active fork/
adapter therefore signs with a non-exportable Android Keystore P-256 key and
never passes null/unset ReaderAuth. On iOS the app rejects unless
`readerAuthResults.isValidated == true`. A configured
certificate is not proof of registration or validity: status and RP bindings are
resolved actively through `CTR-005`/`CTR-006`; `CTR-007` remains future-disabled.
The active access CA owns its issuance/status semantics, not
the RP private key or application session. If signing is delegated to a backend
HSM, that RP-controlled deployment uses its approved key-management boundary;
the reference client receives only the signed result and certificate/reference.
For online sessions `PKG-RP-SDK` is an embedded in-process boundary and every
`CTR-027` call passes through its guards. For device-local proximity, the app
owns the local session and consumes only pinned `CTR-028` trust/status
artefacts (validation results, where used, arrive separately over `CTR-011`)
under the approved offline freshness/risk profile; this creates no
mandatory backend interaction or hidden online-freshness claim.
Neither online nor proximity mode propagates caller/edge request IDs or joins
IP/UA/TLS/path/time/size with the result. Online raw response remains only in the
one-time `SVC-VERIFIER` boundary; local proximity erases response/session bytes
after the approved result is committed. In `SYNTHETIC_E2E_V1`, combined/intermediary mode is disabled.
`SYNTHETIC_FULL_V1` executes DEC-030 routing with no intermediary persistence on success, retry, crash or
terminal failure.

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| selected synthetic presentation request/session | D2–D3 | app request guard or device-local session store | request ≤5 minutes; local response/session bytes delete after parse or committed result and absolutely within 15 minutes; no backup | opaque per-session correlation; no cross-session identifier; remote raw response/key stay only in `SVC-VERIFIER` |
| selected synthetic minimised result | D3 | one-time RP delivery boundary | delete after committed one-time delivery and absolutely within 15 minutes; no backup | RP-purpose allowlist; only digest and typed outcome may enter bounded evidence |
| disclosed result | D3 | RP business boundary | RP-declared policy | RP controller; field minimisation |
| reader/RP-instance certificate and signing key | certificate/reference D2; private key D4 | certificate/reference in the signed RP registry/access-certificate projection; key in RP-controlled reader secure keystore or approved backend HSM | registration/certificate and rotation policy | RP instance custodian; issuing CA controls certificate lifecycle, never the private key |
| synthetic fixture | synthetic | isolated test store | testkit policy | no production connector |

## Security, privacy and failure handling

- Prevent over-requesting, replay, response substitution, QR/deep-link abuse,
  downgrade and result/log payload leakage.
- Enforce non-export, exact RP/reader instance and audience binding, certificate
  freshness/status, rotation and revocation. Production profiles reject demo,
  shared, software-exportable or wrong-instance signing keys.
- Reference UI must clearly distinguish demo/test results from production trust.
- Colluding-RP/verifier tests compare repeat presentations of the same synthetic
  wallet and reject stable protocol metadata after excluding explicitly
  disclosed values/RP pseudonym. Network captures prove proximity and local
  result handling make no status/telemetry request.
- Controller deletion/expiry covers session/result, caches, queues/dead letters
  and backups; restore applies deletion markers before serving.
- `SRV-022` controls the verifier-system boundary. `DEC-010`/`DEC-014`/
  `DEC-015` fix the synthetic RP projection, no-storage/15-minute transient
  data and LOW-risk offline profile; real controller/retention and additional
  real-authority profiles remain promotion work; FULL scoped browser/combined/intermediary and AgeAtLeast18V1 use DEC-030.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| reference client plus optional BFF and reader integration | exact synthetic RP surface; production exposure `OPEN — PROMOTION ONLY` | horizontal for remote flows; device-local proximity mode | active 5/15-minute, trust/status and reader rules са exact в machine profile/`ACC-047`; production SLO и production reader-key/status targets `OPEN — PROMOTION ONLY` | no credential archive or private-key backup in the app; key recovery follows the RP secure-boundary policy |

## Verification and traceability

Controlled coverage includes `SRV-022`, `CTR-027`, `CTR-028`,
`ACC-003`–`ACC-007`, `ACC-020`,
`ACC-024`, `ACC-025`, `ACC-027`, `ACC-029`, `ACC-030`, `ACC-032`,
`ACC-035`, `ACC-036`, `ACC-041`, `ACC-042`, `ACC-047`–`ACC-049`,
`ACC-051` and `ACC-053`. End-to-end views are `J-03`, `J-04`, `J-15`, `J-16`,
`J-23`, `J-24` and `J-27`; rights/deletion uses `CTR-042`, while reader
key/device evidence uses `CTR-043`.

Tests additionally cover wrong/revoked/expired reader certificate, wrong RP or
reader-instance binding, key non-export, rotation, signer outage and proof that a
CA key or demo signing key is never loaded by the application.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: online request TTL is 5 minutes; encrypted raw
  response and its one-time decryption key remain only in `SVC-VERIFIER` and are
  deleted after parse and within 15 minutes; local proximity bytes follow the
  same absolute bound. The minimised result is deleted after committed one-time
  delivery and within 15 minutes; storage backup is prohibited and replay state
  is retained only for the exact 24-hour replay window.
- G1 fixes the exact reusable/reference allocation, SDK boundary and
  manifest-bound synthetic access-certificate/reader key contract under
  `DEC-010`/`DEC-015`; real controller/retention, CA and reader hardware
  admission remain G4–G6 evidence.
- `SYNTHETIC_E2E_V1` keeps W2W disabled. FULL DEC-026 assigns Holder/Verifier Wallet roles to the wallet apps on two KVM peers, not to this RP reader.
- `ACC-017` belongs to that explicit wallet-role suite; the generic conformance capability does not confer Wallet Unit identity on APP-VERIFIER.
  Real/independent cross-wallet authentication and interoperability remain promotion-gated.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
