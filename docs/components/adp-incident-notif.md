# ADP-INCIDENT-NOTIF — Regulatory Incident Notification Adapter

[← Component catalog](README.md) · [Authority integration](../integrations/ext-ciras-spoc.md) · [RP integration](../integrations/ext-rp.md)

| Field | Value |
|---|---|
| Kind / ownership | regulatory-notification adapter / project-owned |
| Target path / work package | `adapters/incident-notifications/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-022`; orchestration input `CTR-034` |

## Purpose and boundary

`ADP-INCIDENT-NOTIF` exercises delivery of approved, deadline-aware incident
packages. `SYNTHETIC_E2E_V1` selects the
`synthetic-institutional-handoffs-v1` incident sink at
`https://incident.bg-open-wallet.test`; it performs no CIRAS/Commission, national
SPOC, user or RP dispatch and makes no authority, action or receipt claim. Those
real channels are promotion-only. The adapter never determines severity,
affected scope, suspension, withdrawal or revocation.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-INCIDENT-NOTIF-001` | Every selected synthetic recipient resolves only to the run-scoped `.test` sink; after promotion, every real recipient must resolve to its verified authoritative or approved alternate channel. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-002` | The approved package is schema-validated, classified, signed and encrypted for its recipient. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-003` | Per-recipient `QUEUED/HANDED_OFF/RECEIVED/FAILED_RETRYABLE/FAILED_FINAL/EXPIRED/DELETED`, retry and deadline states are independently tracked without treating synthetic `RECEIVED` as regulatory receipt. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-004` | Corrected and supplemental notices remain linked to the original approved package. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-005` | Dispatch evidence and deadline-risk escalation are immutable and cannot trigger lifecycle decisions. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-INCIDENT-NOTIF-001` | Recipient/channel resolver | Resolves only the run-scoped `.test` endpoint in the selected profile; authoritative endpoints, keys and alternates require promotion. |
| `ELM-ADP-INCIDENT-NOTIF-002` | Package protector | Validates, signs, encrypts and versions recipient-specific packages. |
| `ELM-ADP-INCIDENT-NOTIF-003` | Deadline-aware dispatcher | Tracks queue, retry, acknowledgement, correction and escalation. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-022` | `SVC-INCIDENT/SVC-WP → ADP-INCIDENT-NOTIF ↔ synthetic incident .test sink`; real authority/user/RP channels promotion-only | `001`–`005` | All seven synthetic states remain distinct; `.test` `RECEIVED` never becomes regulatory delivery, human receipt, lifecycle action or compliance evidence. |
| `CTR-034` | `SVC-INCIDENT` orchestration → approved `CTR-022` package | upstream dependency | The adapter consumes an authority-approved package; it never assesses severity or infers suspension/revocation. |
| `CTR-038` | adapter → `OPS-EVIDENCE` | `002`–`005` | Evidence failure is visible and cannot be replaced by a claimed successful dispatch. |

## State, data and trust

Only generated protected incident facts, affected-scope estimates, contacts,
deadlines and recipient/channel states are processed in the selected profile;
credential payloads and real identities are excluded. The run-scoped opaque
destination and package payload expire within 24 hours, metadata within 30 days,
and neither is backed up. Future real packages require a named decision
authority, schema/approval record and independently verified endpoint/key. An RP
package is never sent through the presentation-session channel or inferred from
RP activity.

## Security, privacy and failure handling

Unknown recipient, missing approval, schema error, expired key, rejected upload,
timeout and missed-deadline risk are explicit. Retries are idempotent per
recipient/package version. In the selected profile, sink outage remains a typed
failure and cannot call an official alternate. Only a promoted profile may use
an approved alternate route, and neither branch invents successful delivery.

## Deployment and operations

Runs in a restricted incident domain with dual approval and tamper-evident audit.
The selected `.test` sink has no external/human delivery or backup; production
break-glass and alternate official channels remain promotion-only. Clocks and
deadline calculations are monitored and independently reconciled.

## Verification and traceability

Exercises cover 24h/72h deadlines, partial recipient failure, corrected notices,
key rollover, CIRAS or RP-channel outage, duplicate dispatch, wrong-RP routing,
evidence integrity and proof that the adapter cannot trigger a lifecycle
decision.
Selected-profile tests additionally pin the `.test` endpoint, run-scoped
destination, all seven states, 24-hour payload and 30-day metadata limits and
prove zero real dispatch/action/receipt claim, stable graph and backup.

Primary coverage: `SRV-028`, `INC-001`–`INC-007`, `ACC-057`, `J-20`,
`CTR-022` and `CTR-034`.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: `synthetic-institutional-handoffs-v1` incident
  `.test` sink with exact states/retention and no external/human delivery,
  authority, action, regulatory-receipt or compliance claim.
- `OPEN — PROMOTION ONLY`: CIRAS/Commission/national SPOC, user and registered-RP
  routes, national authority, RACI, keys, schemas, real 24h/72h clock rules and
  approved alternates.
- A queued or attempted notice must never be represented as accepted, delivered
  or compliant notification evidence.

## Upstream references

- [ARF and incident-related ecosystem context](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
- [EUDI testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)

There is no direct upstream regulatory-dispatch service.
