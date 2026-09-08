# APP-OPERATOR — Operator Portal

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | web application / project-owned |
| Target path / work package | `apps/operator-portal/` / `WP-80` |
| Specification status | `DRAFT` |
| Governing decisions | `DEC-030`, `DEC-010`, `DEC-014`; real authority `Q-01`, `Q-16` |
| Primary contracts | `CTR-005`, `CTR-034`, `CTR-035`, `CTR-037`, `CTR-038`, `CTR-040` |

## Purpose and boundary

`APP-OPERATOR` е operator portal само за `SYNTHETIC_FULL_V1`, authenticated през
Keycloak/`OPS-IAM`. Пет изолирани модула показват и изпращат purpose-scoped
действия към собствените им accountable services. Няма shared business data,
central query/aggregation layer, superadmin роля или console.

Portal-ът притежава bilingual accessible UX и краткотрайни module sessions.
`SVC-INCIDENT`, `SVC-RPREG`, `SVC-PREG`, `OPS-OBS`, `OPS-EVIDENCE` и
`OPS-IAM` пазят policy, authoritative state, audit и decision ownership.
Portal authentication не разрешава самостоятелно lifecycle/key operation.

```mermaid
flowchart LR
    User[Operator] --> IAM[OPS-IAM / Keycloak]
    IAM --> OPS[APP-OPERATOR]
    OPS -->|CTR-034 incident| INC[SVC-INCIDENT]
    OPS -->|CTR-037/038 audit read| AUD[OPS-OBS / OPS-EVIDENCE]
    OPS -->|CTR-005 registrar| RP[SVC-RPREG]
    OPS -->|CTR-040 registrar| PREG[SVC-PREG]
    OPS -->|CTR-035 approval| APPROVE[OPS-IAM]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-OPERATOR-001` | synthetic incident assessment/measure request | incident reviewer shows finding, named decision and four-eyes approval separately; no inferred regulatory decision or dispatch | `INC-001`, `INC-002`, `SRV-028`, `GOV-002`, `WAL-014` | `ACC-019`, `ACC-029`, `ACC-033`, `ACC-057` |
| `CAP-APP-OPERATOR-002` | `AUDITOR` read request | module-scoped minimised audit view, denied mutations and no business-payload/global-subject query | `GOV-002`, `GOV-003`, `SRV-013`, `DAT-001`, `WAL-014` | `ACC-029`, `ACC-033`, `ACC-040`, `ACC-042` |
| `CAP-APP-OPERATOR-003` | RP registrar lifecycle command | distinct MAKER/CHECKER JWS reaches SVC-RPREG admin lifecycle; committed SUSPENDED is reflected in projection and verifier admission denies with RP_REVOKED | `SRV-007`, `SRV-008`, `SRV-022`, `GOV-002`, `WAL-014` | `ACC-005`, `ACC-020`, `ACC-029`, `ACC-033` |
| `CAP-APP-OPERATOR-004` | provider application/status action | four-eyes command reaches ELM-SVC-PREG-001; registry, synthetic TS2 receipt and catalogue visibility remain distinct | `SRV-024`, `SRV-025`, `GOV-002`, `WAL-014` | `ACC-029`, `ACC-033`, `ACC-052`, `ACC-053` |
| `CAP-APP-OPERATOR-005` | privileged-operation approval request | J-22 displays exact change/purpose/expiry; second principal approves, backend enforces and returns authoritative action/audit reference | `SRV-013`, `SRV-030`, `GOV-002`, `WAL-014` | `ACC-029`, `ACC-033`, `ACC-040` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-OPERATOR-001` | Incident reviewer | case-scoped four-eyes UX for J-20 | isolated module/BFF/session; no case replica |
| `ELM-APP-OPERATOR-002` | Audit viewer | AUDITOR-only least-data read and module-scoped filters | isolated read module/BFF/session; no copied audit store |
| `ELM-APP-OPERATOR-003` | RP registrar | typed lifecycle command and distinct MAKER/CHECKER approvals | isolated module/BFF/session; SVC-RPREG owns records |
| `ELM-APP-OPERATOR-004` | Provider registrar | application/review/lifecycle to ELM-SVC-PREG-001 | isolated module/BFF/session; SVC-PREG owns records |
| `ELM-APP-OPERATOR-005` | Privileged approval | exact-change second-person approval and truthful pending/failure view | isolated module/BFF/session; OPS-IAM owns approvals |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-005` | bidirectional | `SVC-RPREG` | `003` | `/v1/admin/lifecycle` receives exact MAKER/CHECKER JWS; replay, stale version, self-approval or wrong scope rejects. `/v1/admission` is verifier service-side admission over current projection, without holder/presentation lookup; SUSPENDED/CANCELLED yields RP_REVOKED. |
| `CTR-034` | bidirectional | `SVC-INCIDENT` | `001` | authority/approval missing leaves pending; no deadline reset from a UI receipt |
| `CTR-035` | authenticate/authorize/approve | `OPS-IAM` | all | per-module audience/scope and fresh phishing-resistant MFA; unknown/expired/conflicting role fails closed |
| `CTR-037`, `CTR-038` | protected read | `OPS-OBS`, `OPS-EVIDENCE` | `002` | AUDITOR has no mutation permission; backend redacts restricted fields and denies cross-domain queries |
| `CTR-040` | bidirectional | `SVC-PREG` | `004` | stale version, role conflict, rejected package or ambiguous outcome never becomes provider approval |

## State, data and trust

Each module has its own origin/session namespace, BFF authorization audience
and isolated store permissions. Only Keycloak authentication is common; no
business object, session credential, query result or data key is shared
between modules. Session TTL is at most 15 minutes; transient view data is
purged at logout/expiry/teardown. No localStorage, analytics, browser cache,
backup or cross-module subject/incident/provider join is permitted. Secrets,
credential/document contents and wallet-holder authentication are absent.

## Security, privacy and failure handling

`REGISTRAR` grants registrar scope, never a universal approval role. RP and
provider changes require distinct named MAKER and CHECKER principals and
separate keys; the same person cannot approve their own request. Service-side
policy verifies the exact command, digest, role, audience, expiry and replay
state before mutation; the BFF cannot create signatures on their behalf.
Missing IAM, stale approval or backend timeout fails closed and the portal
shows pending/failed separately from committed. CSRF, strict origin/CSP,
anti-enumeration and least-privilege controls apply per module. There is no
shared admin data warehouse, Trust Mark or store console.

## Deployment and operations

One project path contains five isolated UI/BFF modules; deployment can use
separate instances/identities under that ownership. All are restricted
synthetic `.test` surfaces behind Keycloak, with deny-by-default egress and
no universal console credential. Health reports only module availability;
IAM/service outage cannot bypass approval. Sessions have no backup; domain
retention is owned by source services. Production RACI/hosting remains OPEN.

## Verification and traceability

J-20/J-22, RP suspension/admission and J-18 each have human demo plus smoke.
Tests include module/cookie/audience/data separation, same-person approval,
JWS replay/substitution, SUSPENDED→RP_REVOKED, AUDITOR write denial,
provider-versus-Commission result separation and axe on all five modules.
`DEC-030` UI evidence applies; no DSSE chain/qualification lock/MobSF/index
is required for these UI tasks. Backend operational signatures remain.

## Decisions, risks and deviations

- `DEC-030` selects the FULL-only portal and five-role IAM catalogue.
- `OPEN — PROMOTION ONLY`: real registrar/incident authority, staffing,
  federation, production hosting and real-data/legal retention.
- Shared navigation must not become shared business data or a superadmin.
