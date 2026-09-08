# SVC-VERIFIER — Verifier Backend

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | target verifier orchestration service / project-owned candidate |
| Target path / work package | `services/verifier/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-03`, `Q-10`, `Q-14`, `Q-15`, `Q-21`, `Q-26` |
| Primary contracts | planned `CTR-027`, `CTR-028`, `CTR-042`; consumes `CTR-005`–`CTR-011` |

## Purpose and boundary

`SVC-VERIFIER` orchestrates RP presentation sessions and combines request
policy, RP registration/certificate checks, trust, status and cryptographic
validation into a machine-readable verifier decision.

It is the target reference backend, not merely a disposable pilot fixture.
Production deployment remains conditional on a reviewed controller/processor,
retention, RP policy, availability and validation-decision profile.

- **Owns:** RP/tenant-scoped short-lived presentation session, one-time response
  processing, orchestration and explicit policy/result model.
- **Does not own:** RP registration, trust/status truth, generic validation
  algorithms, wallet disclosure authorization or the RP's downstream business decision.
- **Invariant:** each underlying result remains distinguishable; `unknown`,
  `stale`, `warning` or dependency failure is never collapsed into `valid`.
  Session/holder/device/correlation metadata is not stable across RP/tenant or
  transactions, and an intermediary retains nothing after forward/failure.

```mermaid
flowchart LR
    APP[APP-VERIFIER / approved RP] --> SDK[Embedded PKG-RP-SDK]
    SDK -->|CTR-027| VER[SVC-VERIFIER]
    VER -->|CTR-008| Wallet[Wallet apps]
    VER -->|active CTR-005/006| RPREG[SVC-RPREG]
    VER -. future/disabled CTR-007; no active route .-> RPREG
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS]
    VER -->|CTR-011| ValidationSvc[SVC-VAL]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-VERIFIER-001` | registered active same-device OpenID4VP; FULL DEC-030 browser/combined/intermediary/payment use case | active exact `vp_token`/`direct_post.jwt`, DCQL-AKI and a 300-second JAR-by-`request_uri` use the registered access-certificate leaf and fresh ECDH-ES response key/CEK. Duplicate pre-terminal GETs are idempotent and byte-identical until first accepted response or expiry; every later GET is fixed 410/GONE. In SYNTHETIC_E2E_V1, browser/combined/intermediary/payment branches expose no runtime entry point/route/state and reject before request, external call or wallet authorization; FULL: scoped browser/combined/intermediary and TS12 sessions under DEC-030; E2E no-route rules stay E2E-only. | `SRV-007`, `SRV-022`, `SRV-031`, `WAL-005`–`WAL-008`, `WAL-029`, `WAL-030`, `WAL-032`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-027`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-050`, `ACC-063`, `ACC-064`, `ACC-067` |
| `CAP-SVC-VERIFIER-002` | online wallet response or local `RP-SYN-AGE-CHECK` proximity transcript/result | encrypted raw response is consumed once and erased; online holder/SD-JWT/request bindings or proximity four-key/ReaderAuth/DeviceSignature/inner-status0/outer-status20 bindings validate. Only allowlisted minimised result survives; PoA returns solely `age_over_18=true` | `SRV-022`, `SRV-031`, `WAL-004`, `WAL-032`, `DAT-001`, `DAT-002` | `ACC-003`, `ACC-005`, `ACC-013`, `ACC-036`, `ACC-042`, `ACC-047`, `ACC-050`, `ACC-063`, `ACC-064` |
| `CAP-SVC-VERIFIER-003` | release-bound local schema/policy plus signed trust/status artefacts and transient validation report | typed aggregate decision preserves exact policy/version/freshness; policy is unsigned compiled/embedded release input with release-manifest digest binding, trust/status are use-independent signed artefacts and any `CTR-011` report is authenticated/request-bound and never reusable cache/projection | `SRV-009`–`SRV-011`, `SRV-022`, `SRV-025`, `DAT-002` | `ACC-006`, `ACC-007`, `ACC-030`, `ACC-032`, `ACC-047`, `ACC-053`, `ACC-064` |
| `CAP-SVC-VERIFIER-004` | SYNTHETIC_E2E_V1 W2W gate; FULL DEC-026 local verifier-wallet profile | E2E W2W placeholder has no runtime. FULL DEC-026 execution belongs to two local KVM wallet peers with synthetic ReaderAuth, signed unit status, local history and restart-safe quotas; this server never substitutes for a genuine Verifier Wallet Unit or collects local W2W payload/history. Real cross-wallet authentication/conformance remains promotion-gated | `WAL-018` | `ACC-017` |
| `CAP-SVC-VERIFIER-005` | conformance request | synthetic positive/negative report with no production personal fixture | `SEC-001`, `DAT-001` | `ACC-035`, `ACC-042` |
| `CAP-SVC-VERIFIER-006` | FULL AgeAtLeast18V1 response; representation remains disabled in both profiles | executable-disabled in SYNTHETIC_E2E_V1: no proof/mandate verifier, parameters, route or state exists and invocation rejects before request/disclosure; FULL validates proof issuer/scope/request binding; represented context remains real-promotion-only. FULL: exact AgeAtLeast18V1 request/profile/circuit binding and SVC-VAL JVM adapter findings, no partial business acceptance; representation remains disabled. | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-VERIFIER-001` | Session API | request creation, fresh nonce/state and callback binding | RP/tenant-scoped short-lived store; no cross-session identifier |
| `ELM-SVC-VERIFIER-002` | Policy evaluator | RP registration/intended-use/attribute policy. FULL: exact proof-definition/state/deployment eligibility and actor-separated browser/combined/SCA policy. | exact unsigned compiled/embedded policy bytes in verified release, digest-bound by signed release manifest; no policy signer/cache service |
| `ELM-SVC-VERIFIER-003` | Assurance orchestrator | signed trust/status artefacts plus local validation or transient authenticated `CTR-011` result. FULL: request/profile/circuit binding and transient SVC-VAL proof findings; unresolved holder/status cannot become business acceptance. | no reusable validation report/projection, credential-URI egress, per-use status fetch or silent fallback |
| `ELM-SVC-VERIFIER-004` | One-time response and decision worker | envelope-decrypts/consumes raw response, builds typed allowlisted result and erases payload/key | isolated encrypted disposable no-backup store plus minimised result store per RP policy |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional | `PKG-RP-SDK` embedded in `APP-VERIFIER` or an approved RP | all | direct app bypass is unsupported; invalid client/session/policy/schema/replay/linkability or persistence canary fails closed; raw response is one-time/short-TTL/no-backup |
| `CTR-008` | bidirectional | wallet apps | `001`, `002` | online non-GET, URI/TTL/content-type/JAR header/x5c/key/SPKI/leaf/client-id/RP-policy mismatch, stale/revoked certificate, DCQL/AKI/HAIP encryption/CEK mismatch, replay, image fetch or downgrade rejects. Every pre-terminal duplicate GET returns the exact same JAR bytes without new key/nonce/state/time; first accepted response or expiry atomically terminalizes fetch and every later GET returns fixed 410/GONE without session/presentation information. Proximity rejects wallet/reader/RP-readerAuth/credential key-purpose reuse, wrong BLE roles, ReaderAuth/DeviceSignature, inner/outer status/sender, second round trip or separate reader termination |
| `CTR-005`, `CTR-006` | read/active | `SVC-RPREG` and `ADP-RP-ACCESS-CA` artefacts | `001`, `003` | unregistered/suspended/cancelled/invalid access certificate blocks |
| `CTR-007` | future/disabled | registration-certificate schema/no-route fixture | `001`, `003` negative gate only | invocation rejects before adapter call/state; absence does not block active registry/access-certificate validation |
| `CTR-028` | signed-artefact read/orchestration | `SVC-TRUST`, `SVC-STATUS` | `003` | timeout/unknown/stale remains explicit non-success; there is no SVC-VAL projection or report cache and presentation-triggered dependency fetch is prohibited |
| `CTR-011` | transient authenticated request/result | `SVC-VAL` | `002`, `003` | exact request binding and typed result are required; result is not reusable across artefacts/sessions and is never claimed as signed projection/online-fresh cache |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `001`, `003`, `006` | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. |
| `CTR-033` | SYNTHETIC_FULL_V1 synthetic TS12; SYNTHETIC_E2E_V1 disabled | `ADP-SCA`, `PKG-RP-SDK`, wallet apps and authorised payment RP | `001`–`003` FULL; E2E negative gate | E2E invocation rejects before call/session/state. FULL DEC-030 synthetic-ts12-sca-v1 uses separate internal ASPSP/payment-RP actors, four pinned schemas and original signed type-separated PSP status; invalid category/type/schema/policy/signature/encryption, altered payload, duplicate jti, wrong holder/request/factor binding or stale/unknown status fails closed. SCA authentication is separate from simulated PSP/payment outcome; real authority remains promotion-gated. |
| `CTR-042` | controller-scoped lifecycle | authorised RP/controller requester and verifier stores/processors | `001`–`003` | session/result access, expiry or deletion is scoped to the exact RP controller; processor/backups/retained state is explicit and cannot create cross-RP subject lookup |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| session nonce/correlation and request-bound evaluated policy inputs | D2–D3 | short-lived RP/tenant session store | request TTL 5 минути; no backup/archive/snapshot | opaque random value plus exact signed RP-registry projection reference and unsigned embedded release-policy digest; no signed validation-policy snapshot |
| encrypted raw wallet response and decryption key reference | D3/D4 boundary | isolated tenant-scoped disposable store / `OPS-KEYS` | one-time parse and delete; hard maximum 15 минути; no backup/archive/snapshot | envelope key destroyed after parse; no payload in main DB/event/evidence |
| minimised typed result | D2–D3 | isolated tenant-scoped delivery store | one-time delivery and delete after committed delivery; hard maximum 15 минути; no backup/archive/snapshot | RP/workload identity; no reusable subject/session key |
| evidence | D1–D2 | `OPS-EVIDENCE` | only digest and typed outcome, 180 дни; no report/payload | evidence-scoped opaque reference |

## Security, privacy and failure handling

- Prevent request/response substitution, replay, downgrade, confused deputy,
  over-requesting, status-oracle abuse and payload-rich telemetry.
- No shared cross-RP subject identifier or central presentation graph.
- Request IDs are server-generated hop-local diagnostics and never become
  session/business IDs or propagate to RP/edge/status/evidence. Edge IP/UA/TLS,
  path/query, exact time and size are not joined to result/session records.
- Combined/intermediary is disabled in `SYNTHETIC_E2E_V1`; FULL DEC-030 requires encrypted end-to-end routing and
  zero-persistence are proved for success, partial, retry, crash, queue,
  dead-letter and terminal-failure paths. No raw response, disclosed value,
  derived result, disclosure-authorization content or reusable handle remains at the intermediary.
- Privacy acceptance compares transcripts/results from the same synthetic
  wallet across colluding RP/tenants and verifies no stable protocol metadata
  after excluding explicitly disclosed values/RP pseudonym.
- The online identity use case deliberately reveals the selected PID values and
  records the resulting credential/value residual; it makes no blanket
  unlinkability claim. The age-check use case permits only the boolean and
  shared signer/coarsened-batch cohort residual; each attempt uses a distinct
  single-use credential/device key/status index and no holder handle.
- Local proximity keeps four key purposes separate: wallet session ECDH,
  reader session ECDH, RP ReaderAuth signing and credential DeviceAuth. Wallet
  owns QR/BLE peripheral engagement and sends final `SessionData status=20`
  containing encrypted `DeviceResponse status=0`; the reader sends no separate
  termination. Credential `CONSUMING` is committed before first response byte,
  and every post-byte error/timeout/disconnect, ambiguous outcome or crash
  recovery is terminally consumed.
- Expiry or controller-authorized deletion covers main/disposable stores,
  indexes, queues/dead letters and processor copies. Backup reconciliation and
  key destruction precede restored traffic; a retained result returns the exact
  approved reason/scope/expiry rather than a false completed disposition.
- `SRV-022` controls the verifier-system boundary. The active overlay fixes
  same-device OpenID4VP redirect, the low/elevated offline thresholds,
  fail-closed typed validation and the 5/15-minute one-time storage profile.
  In `SYNTHETIC_E2E_V1`, ZKP/intermediary/W2W are disabled; FULL adds scoped DEC-030 browser/proof/SCA and DEC-026 local wallet-peer execution.
  Representation remains disabled in both profiles; real-authority profile and
  controller-specific retention changes require promotion and cannot silently change synthetic runtime.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| session API, one-time response worker and assurance orchestrator | RP-facing protected API/callback | stateless scale plus tenant-scoped short-lived/disposable stores | request TTL 5 минути; raw/result hard TTL 15 минути; dependency failure stays typed non-success | raw and result stores have no backup/archive/snapshot; no credential/report archive |

## Verification and traceability

Controlled coverage includes `SRV-022`, `CTR-027`, `CTR-028`, `CTR-031`,
`ACC-003`–`ACC-007`, `ACC-017`, `ACC-020`, `ACC-027`,
`ACC-030`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`, `ACC-041`,
`ACC-042`, `ACC-047`–`ACC-049`, `ACC-051`, `ACC-053`. End-to-end views
are `J-03`, `J-15`, `J-16`, `J-23` and `J-24`; active profile child controls
are fixed by the machine profile and their contract materialisation is normal
G1 work. `J-27`/`CTR-042` govern future controller-scoped production result lifecycle. Evidence
includes cross-tenant access, raw-payload/key destruction,
cluster-loss, crash/retry/dead-letter persistence canaries, colluding-RP
transcript comparison and proof of no credential-URI/status egress.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: exact same-device OpenID4VP/HAIP encryption
  and request profile, exact ISO proximity roles/statuses/four-key separation,
  signed local projections, low/elevated offline thresholds, typed validation
  outcomes and exact one-time 5/15-minute no-backup retention.
- `OPEN` only for promotion: production RP/controller/processor allocation,
  use-case retention, availability/topology and real-data authority.
- Q-26 blocks only W2W enablement and W2W acceptance; it does not block the
  active same-device synthetic verifier slice.
- No current `CTR-*` is allocated to `CAP-SVC-VERIFIER-004`; generic
  presentation or conformance paths cannot be reported as W2W support.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
