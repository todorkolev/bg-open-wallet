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
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS / SVC-VAL]
    VAPP -->|CTR-028 approved cached/online branch| Assurance
    VER --> RPREG[SVC-RPREG]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-VERIFIER-001` | approved native/browser/combined/intermediary use case | request contains only separated registered actors, purposes and attributes, fresh transaction metadata and exact registered RP/reader signing binding; intermediary branch stays disabled without zero-persistence proof | `SRV-007`, `SRV-022`, `WAL-005`, `WAL-006`, `WAL-008`, `WAL-029`, `WAL-030`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-063`, `ACC-064` |
| `CAP-APP-VERIFIER-002` | wallet response | machine-readable validation/policy result is rendered with allowlisted claims only and has RP-purpose retention/deletion disposition without cross-session/RP identifier | `SRV-010`, `SRV-011`, `SRV-022`, `DAT-001` | `ACC-005`–`ACC-007`, `ACC-013`, `ACC-030`, `ACC-032`, `ACC-042`, `ACC-047` |
| `CAP-APP-VERIFIER-003` | offline/proximity session | approved reader signing operation and pinned cached artefacts are used; freshness/risk is shown without wallet/verifier phone-home or interaction telemetry | `WAL-004`, `WAL-016`, `DAT-001`, `DAT-002` | `ACC-006`, `ACC-007`, `ACC-013`, `ACC-036`, `ACC-042`, `ACC-064` |
| `CAP-APP-VERIFIER-004` | user declines/fails wallet route | approved accessible alternative path remains available | `WAL-014`, `WAL-026` | `ACC-025`, `ACC-029` |
| `CAP-APP-VERIFIER-005` | conformance run for an approved profile | deterministic positive/negative fixture result is exported without production personal data; an unapproved W2W profile yields only disabled/gate evidence, not a simulated feature-success result | `SEC-001`, `DAT-001` | `ACC-024`, `ACC-027`, `ACC-035`, `ACC-042` |
| `CAP-APP-VERIFIER-006` | ZKP or representation response | approved proof/mandate bindings and represented context are validated and displayed separately | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-VERIFIER-001` | RP operator UI | use-case selection and request preview | browser/mobile reference UI |
| `ELM-APP-VERIFIER-002` | Presentation client | QR/deep-link/proximity orchestration and bounded invocation of the RP-controlled reader/backend signer | per-session random state; no private-key export, cross-session handle or offline interaction event |
| `ELM-APP-VERIFIER-003` | Result renderer and lifecycle | validation/policy/freshness explanation plus controller-scoped retention/deletion action | allowlisted RP result; no reusable credential copy, raw response or intermediary persistence |
| `ELM-APP-VERIFIER-004` | Test fixture mode | synthetic interoperability and negative scenarios | isolated synthetic data only |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional through embedded client | `PKG-RP-SDK` → `SVC-VERIFIER` | `001`, `002`, `005`, `006` | the app cannot bypass SDK session/request/result guards; schema/policy/replay mismatch fails closed |
| `CTR-008` | bidirectional | `APP-AND`, `APP-IOS` | `001`, `003` | invalid/downgraded session is rejected |
| `CTR-005`–`CTR-007` | indirect/read | `SVC-RPREG`, certificate adapters | `001` | suspended/cancelled/invalid RP state prevents request |
| `CTR-028` | direct/read for local proximity; indirect through `SVC-VERIFIER` for online sessions | trust/status/validation projections | `002`, `003`, `006` | only exact-version approved cached artefacts may serve an offline decision; unknown/stale/error/policy conflict is never coerced to valid or online-fresh |
| `CTR-031` | direct/read or approved cache | `SVC-CATALOG` | `001`, `003`, `006` | unknown/stale/conflicting schema or rulebook blocks/risk-gates the exact profile |
| `CTR-042` | controller-scoped lifecycle | RP/controller endpoint and its stores/processors | `002` | access/export/expiry/deletion is exact-RP scoped; partial/retained/processor/backup state remains explicit without cross-RP subject search |
| `CTR-043` | bidirectional/local or RP-controlled signer call | `EXT-DEVICE` reader OS, secure keystore or approved RP signer | `001`, `003` | missing, revoked, stale, wrong-instance, non-approved or exportable key/certificate blocks request signing; no test-key fallback |

The RP controls reader-instance key custody and certificate use. A configured
certificate is not proof of registration or validity: status and RP bindings are
resolved through `CTR-005`–`CTR-007`. The CA owns issuance/status semantics, not
the RP private key or application session. If signing is delegated to a backend
HSM, that RP-controlled deployment uses its approved key-management boundary;
the reference client receives only the signed result and certificate/reference.
For online sessions `PKG-RP-SDK` is an embedded in-process boundary and every
`CTR-027` call passes through its guards. For device-local proximity, the app
owns the local session and consumes only pinned `CTR-028` trust/status/validation
artefacts under the approved offline freshness/risk profile; this creates no
mandatory backend interaction or hidden online-freshness claim.
Neither online nor proximity mode propagates caller/edge request IDs or joins
IP/UA/TLS/path/time/size with the result. Online raw response remains only in the
one-time `SVC-VERIFIER` boundary; local proximity erases response/session bytes
after the approved result is committed. Combined/intermediary mode is disabled
until routing retains nothing at the intermediary on success, retry, crash or
terminal failure.

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| presentation session | D2–D3 | app/backend session store | use-case profile `OPEN` | opaque correlation; short TTL |
| disclosed result | D3 | RP business boundary | RP-declared policy | RP controller; field minimisation |
| reader/RP-instance certificate and signing key | certificate/reference D2; private key D4 | certificate in signed configuration; key in RP-controlled reader secure keystore or approved backend HSM | registration/certificate and rotation policy | RP instance custodian; issuing CA controls certificate lifecycle, never the private key |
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
- `SRV-022` controls the verifier-system boundary; controller/retention and
  profile-specific feature decomposition remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| reference client plus optional BFF and reader integration | target RP surface; production exposure `OPEN` | horizontal for remote flows; device-local proximity mode | production and reader-key/status targets `OPEN` | no credential archive or private-key backup in the app; key recovery follows the RP secure-boundary policy |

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

- `OPEN`: reference-only versus reusable product scope, RP controller/retention
  profile, offline device support, exact SDK boundary, Q-10 RP certificate/key
  binding and the reader device/key profile required to make its `CTR-043`
  branch ready.
- W2W verifier-wallet behavior remains disabled until Q-26 is decided.
- `ACC-017` is not allocated to the generic conformance capability; a future
  APP-side W2W capability requires its own approved profile, contract and dossier update.
