# ADP-INCIDENT-NOTIF — Regulatory Incident Notification Adapter

[← Component catalog](README.md) · [Authority integration](../integrations/ext-ciras-spoc.md) · [RP integration](../integrations/ext-rp.md)

| Field | Value |
|---|---|
| Kind / ownership | regulatory-notification adapter / project-owned |
| Target path / work package | `adapters/incident-notifications/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-022`; orchestration input `CTR-034` |

## Purpose and boundary

`ADP-INCIDENT-NOTIF` dispatches approved, deadline-aware incident packages to
CIRAS/Commission, national SPOC, affected users and registered RPs. It does not
determine severity, affected scope, suspension, withdrawal or revocation.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-INCIDENT-NOTIF-001` | Every approved recipient resolves to a verified authoritative or alternate channel. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-002` | The approved package is schema-validated, classified, signed and encrypted for its recipient. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-003` | Per-recipient queue, retry, deadline and acknowledgement states are independently tracked. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-004` | Corrected and supplemental notices remain linked to the original approved package. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |
| `CAP-ADP-INCIDENT-NOTIF-005` | Dispatch evidence and deadline-risk escalation are immutable and cannot trigger lifecycle decisions. | `SRV-028`, `INC-001`–`INC-007`, `ACC-057` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-INCIDENT-NOTIF-001` | Recipient/channel resolver | Resolves authoritative endpoints, keys and alternate official routes. |
| `ELM-ADP-INCIDENT-NOTIF-002` | Package protector | Validates, signs, encrypts and versions recipient-specific packages. |
| `ELM-ADP-INCIDENT-NOTIF-003` | Deadline-aware dispatcher | Tracks queue, retry, acknowledgement, correction and escalation. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-022` | `SVC-INCIDENT/SVC-WP → ADP-INCIDENT-NOTIF ↔ EXT-CIRAS-SPOC/EXT-NOTIFY/EXT-RP` | `001`–`005` | Rejected, queued, delivered, failed and expired are distinct recipient-specific states. |
| `CTR-034` | `SVC-INCIDENT` orchestration → approved `CTR-022` package | upstream dependency | The adapter consumes an authority-approved package; it never assesses severity or infers suspension/revocation. |
| `CTR-038` | adapter → `OPS-EVIDENCE` | `002`–`005` | Evidence failure is visible and cannot be replaced by a claimed successful dispatch. |

## State, data and trust

Protected incident facts, affected-scope estimates, contacts, deadlines and
recipient/channel status are processed. Credential payloads are excluded.
Packages are bound to named decision authority, schema version and approval
record; each recipient has an independently verified endpoint and key. An RP
package is bound to the registered RP identity/version and incident scope; it is
not sent through the presentation-session channel or inferred from RP activity.

## Security, privacy and failure handling

Unknown recipient, missing approval, schema error, expired key, rejected upload,
timeout and missed-deadline risk are explicit. Retries are idempotent per
recipient/package version. Outage escalates to the approved alternate official
route without inventing a successful delivery state.

## Deployment and operations

Runs in a restricted incident domain with break-glass access, dual approval,
tamper-evident audit and exercised alternate channels. Clocks and deadline
calculations are monitored and independently reconciled.

## Verification and traceability

Exercises cover 24h/72h deadlines, partial recipient failure, corrected notices,
key rollover, CIRAS or RP-channel outage, duplicate dispatch, wrong-RP routing,
evidence integrity and proof that the adapter cannot trigger a lifecycle
decision.

Primary coverage: `SRV-028`, `INC-001`–`INC-007`, `ACC-057`, `J-20`,
`CTR-022` and `CTR-034`.

## Decisions, risks and deviations

- `OPEN`: pin the CIRAS/Commission/national SPOC and registered-RP routes,
  national authority, RACI, keys, schemas, 24h/72h clock rules and approved
  alternates.
- A queued or attempted notice must never be represented as accepted, delivered
  or compliant notification evidence.

## Upstream references

- [ARF and incident-related ecosystem context](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
- [EUDI testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)

There is no direct upstream regulatory-dispatch service.
