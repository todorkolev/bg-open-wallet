# SVC-PREG — Provider Registry

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | FULL synthetic / future production ecosystem provider registry / project-owned candidate; executable-disabled in E2E profile |
| Target path / work package | `services/provider-registry/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-02`, `Q-09`, `Q-11`, `Q-12`, `Q-22`, `DEC-030`, `DEC-022` |
| Candidate contracts | `CTR-010` provider status, `CTR-030` notification, `CTR-031` catalogue input, `CTR-040` registry/admin/discovery |

## Purpose and boundary

`DEC-030` enables the FULL synthetic branch described below; E2E remains
unchanged. Every future real-provider branch still requires promotion.

`SVC-PREG` is the FULL synthetic administrative registry and future real-authority candidate for approved
ecosystem providers and their service endpoints/roles. In E2E
`SYNTHETIC_E2E_V1` it is executable-disabled: only contract schema/models and
a negative no-route fixture exist. There is no `SVC-PREG` process, image,
endpoint, credential, egress, registry/discovery state, queue or projection.
The rows below admit SYNTHETIC_FULL_V1 generated records under DEC-030; only real national authority requires separate promotion.

- **Owns:** FULL synthetic provider onboarding/lifecycle; real national records only after
  the competent actor and scope are approved, including the authoritative
  provider-lifecycle input to its dedicated `CTR-010` namespace.
- **Does not own:** RP registration, Commission trust publication, qualified
  status, certificates, catalogue schemas or supervisory decisions.
- **Invariant:** SYNTHETIC_E2E_V1 invocation rejects before call/state; in FULL and any real promotion a local provider record is never presented as an EU trust-list,
  qualification or certification verdict.
- **TS2 projection invariant:** `SYNTHETIC_FULL_V1` dispatches exactly WRP registrar, Wallet
  Provider/solution, PID Provider and RP Access-CA records through `CTR-030` to the internal synthetic receiver.
  PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied.
  QTSP, QEAA and non-qualified-EAA records, even in a broader registry, use separate trust/supervision routes and never enter `CTR-030`; in `SYNTHETIC_FULL_V1` only the selected non-qualified synthetic demo issuer is admitted for local discovery, while QTSP/QEAA records stay confined to negative fixtures or a separately promoted scope with no positive discovery route.

```mermaid
flowchart LR
    Gate[SYNTHETIC_E2E_V1 negative no-route fixture] -. rejects .-> PREG[SVC-PREG FULL synthetic]
    Admin[APP-OPERATOR authorised synthetic registrar] -->|FULL CTR-040; E2E disabled| PREG
    TS11[SVC-CATALOG exact synthetic snapshot] -->|FULL CTR-031; E2E disabled| PREG
    PREG -->|FULL CTR-040 discovery projection; E2E disabled| CAT[SVC-CATALOG]
    PREG -->|FULL CTR-010 provider status; E2E disabled| STATUS[SVC-STATUS]
    PREG -->|FULL CTR-030; E2E disabled| PNOTIF[ADP-PROVIDER-NOTIF]
    Providers[Internal synthetic provider clients] -->|FULL CTR-040; E2E disabled| PREG
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-PREG-001` | FULL synthetic / real promotion approved provider application | after real-authority promotion, versioned provider, role, endpoint and authority record; E2E invocation is no-route rejection; FULL: versioned synthetic provider application, role and endpoint record under four-eyes, without qualification claim | `SRV-024` | `ACC-033`, `ACC-040`, `ACC-041`, `ACC-052` |
| `CAP-SVC-PREG-002` | FULL synthetic / real promotion authorised role/status change | after real-authority promotion, auditable lifecycle and typed provider-status update without qualification claim; no E2E status namespace; FULL: authorized synthetic lifecycle and typed provider-status update; stale/conflicting version rejects | `SRV-010`, `SRV-024` | `ACC-032`, `ACC-033`, `ACC-052` |
| `CAP-SVC-PREG-003` | FULL synthetic / real promotion approved record/version | after real-authority promotion, constrained discovery/catalogue projection; no E2E projection/cache; FULL: least-data versioned provider discovery projection consumed by SVC-CATALOG; withdrawn/role mismatch blocks use | `SRV-015`, `SRV-024`, `SRV-025` | `ACC-032`, `ACC-042`, `ACC-052`, `ACC-053` |
| `CAP-SVC-PREG-004` | FULL synthetic / real promotion authority-approved provider package | after real-authority promotion, versioned notification request and receipt reference; no E2E queue/state; FULL: recipient/version-bound package to synthetic TS2 receiver; submitted/accepted/published states remain separate | `SRV-024` | `ACC-052` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-PREG-001` | FULL synthetic registrar workflow | application, evidence review and four-eyes lifecycle actions | absent in E2E; future protected admin plane; FULL: active ELM-SVC-PREG-001 registrar reached by APP-OPERATOR, separate MAKER/CHECKER approvals |
| `ELM-SVC-PREG-002` | FULL synthetic provider registry store | versioned role/endpoint/authority metadata | absent in E2E; future relational store; FULL: isolated synthetic registry DB, no wallet/person/credential fields |
| `ELM-SVC-PREG-003` | FULL synthetic discovery projection | least-data machine-readable provider view | absent in E2E; future signed/read-optimized projection; FULL: authenticated least-data versioned provider projection |
| `ELM-SVC-PREG-004` | FULL synthetic notification coordinator | creates recipient/version-specific provider events | absent in E2E; future dispatch references only; FULL: bounded synthetic TS2 dispatch/reconciliation state |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-010` | FULL synthetic / SYNTHETIC_E2E_V1 disabled | `SVC-STATUS` | `002` | E2E invocation rejects before call/state; FULL owner/profile mismatch cannot mutate lifecycle state |
| `CTR-030` | FULL synthetic / SYNTHETIC_E2E_V1 disabled | `ADP-PROVIDER-NOTIF` | `004` | E2E invocation rejects before queue/state; FULL delivery failure stays distinct from lifecycle state |
| `CTR-031` | FULL active-synthetic / E2E disabled | `SVC-CATALOG` | `001`, `003` | E2E invocation rejects before resolver/cache/state; FULL stale/conflicting snapshot blocks activation |
| `CTR-040` | FULL active-synthetic / E2E disabled | authorised providers/admins/consumers | `001`–`003` | E2E invocation rejects before endpoint/state; FULL unauthorised/conflicting/stale/withdrawn record fails closed |
| `CTR-035` | FULL synthetic / SYNTHETIC_E2E_V1 disabled | `OPS-IAM` | `001`, `002` | no E2E registrar identity/session; FULL unauthorized action is denied |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| FULL synthetic provider registration/evidence refs | D2–D3 | isolated registry DB/evidence links; absent in SYNTHETIC_E2E_V1 | teardown/max30d, purge ≤24h, no backup; real retention promotion-gated | OPS-IAM registrar scope with distinct MAKER/CHECKER approval |
| FULL synthetic provider discovery view | D1–D2 | authenticated versioned projection; absent in SYNTHETIC_E2E_V1 | current lifecycle/freshness through teardown/max30d, purge ≤24h/no backup | SVC-PREG semantic owner, workload mTLS; no qualification signature |
| FULL synthetic provider-status update/version | D2 | dedicated CTR-010 namespace/outbox; absent in SYNTHETIC_E2E_V1 | provider lifecycle through teardown/max30d, purge ≤24h/no backup | SVC-PREG semantic owner; distinct provider-status profile/key |
| FULL synthetic dispatch reference | D2 | bounded outbox/receipt record; absent in SYNTHETIC_E2E_V1 | payload ≤24h, metadata ≤teardown/max30d, purge ≤24h/no backup | workload identity and separate registrar approval |

## Security, privacy and failure handling

- Prevent role/authority conflation, endpoint takeover, stale discovery and
  forged provider status.
- E2E negative tests prove absence of route, process/image, endpoint,
  credential, egress, queue and durable state; a schema fixture is never a
  provider record or successful lifecycle result.
- Evidence references do not expose restricted assessment material publicly.
- `SRV-024` controls provider registration and notification separation. The
  competent registrar, actor-specific profiles and retention remain
  `OPEN — PROMOTION ONLY`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| all `SVC-PREG` runtime units | executable-absent in E2E profile: no process/image/endpoint/credential/egress/queue/state | no E2E replica | negative no-route gate only | no E2E store or backup; future topology `OPEN — PROMOTION ONLY` |

## Verification and traceability

E2E verification is limited to schema/model validation and deterministic
no-route/absence tests. FULL controlled coverage includes `SRV-010`, `SRV-024`, `CTR-010`, `CTR-030`,
`CTR-031`, `CTR-040`, cross-cutting
`GOV-002`, `GOV-003`, `DAT-001`, `SEC-001`, `SRV-013`, `SRV-015` and
`ACC-032`, `ACC-033`, `ACC-035`, `ACC-040`–`ACC-043`, `ACC-052`, `ACC-053`.
The end-to-end provider/catalogue flow is `J-18`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: real competent registrar, national provider-type authority/lifecycle,
  discovery exposure, retention, provider-status namespace/profile and accepted
  `CTR-031`/`CTR-040` artifacts.
- No record may imply qualified/certified/trusted status beyond its evidence.

## SYNTHETIC_FULL_V1 provider lifecycle

`DEC-030` enables SVC-PREG for J-18: APP-OPERATOR provider registrar invokes
ELM-SVC-PREG-001 through `CTR-040` under OPS-IAM REGISTRAR scope and separate
MAKER/CHECKER approvals. The registry owns synthetic provider lifecycle,
not RP registration, catalogue schema, qualification or Commission approval.
Allowed TS2 types are WRP registrar, Wallet Provider/solution, PID Provider
and RP Access-CA; PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied.
Only the selected non-qualified synthetic demo issuer is admitted as a namespaced
registry record for local discovery; QTSP/QEAA records stay confined to negative
fixtures or a separately promoted scope, have no FULL positive discovery route
and never enter the TS2 route.

FULL deploys isolated registrar/API/store/projection/outbox identities.
`CTR-030` reaches only ADP-PROVIDER-NOTIF and the synthetic TS2 receiver;
`CTR-031` pins catalogue/schema versions and `CTR-040` serves constrained
provider projections. `CTR-010` publishes only provider-owned synthetic
status; no owner namespace reuse is allowed. Application, approval,
submission, receipt and simulated publication are different states.

Records/queue/receipts contain generated provider metadata and no wallet
subject, credential or presentation data. Retention ends at teardown
(maximum 30 days), payload at 24 hours, purge within 24 hours; no backup.
Workload mTLS protects the exact versioned discovery projection; there is
no external-authority signature or qualification inference. Four-eyes,
stale/conflicting versions, withdrawn discovery, ETag races and no-real-TS2
egress have positive/negative tests and human demo/smoke. Real registrar,
retention, source credentials and public production exposure remain
`OPEN — PROMOTION ONLY`.
