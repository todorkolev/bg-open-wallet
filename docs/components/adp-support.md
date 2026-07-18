# ADP-SUPPORT — Support and Security Reporting Adapter

[← Component catalog](README.md) · [External support system](../integrations/ext-support.md)

| Field | Value |
|---|---|
| Kind / ownership | support/reporting adapter / project-owned |
| Target path / work package | `adapters/support-reporting/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-016` |

## Purpose and boundary

`ADP-SUPPORT` is the inbound boundary for technical support, vulnerability and
security-incident reports. It forwards minimised cases to the approved external
case system. DPA reporting and TS7 erasure hand-off remain separate wallet
features and are never routed through general support by default.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-SUPPORT-001` | An accessible, consent-aware report is categorised without collecting credential payload by default. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-002` | Payload and attachments pass allowlist, malware, redaction and secret checks. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-003` | Case acceptance, reference, status and secure follow-up remain synchronised and evidenced. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-004` | Vulnerability reports follow a protected embargo/coordinated-disclosure route. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-005` | Abuse protection limits submissions without profiling reporters or blocking accessibility. | `WAL-024`, `ACC-023` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-SUPPORT-001` | Public intake gateway | Enforces accessibility, consent, rate and payload policy. |
| `ELM-ADP-SUPPORT-002` | Content safety pipeline | Scans, redacts and quarantines attachments/secrets. |
| `ELM-ADP-SUPPORT-003` | Case-system connector | Creates and synchronises accepted cases and secure follow-up. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-016` | `APP-AND/APP-IOS/APP-SELFCARE → ADP-SUPPORT ↔ EXT-SUPPORT` | `001`–`005` | Invalid/malicious payload, rejection, outage or lost sync is explicit; queued is not accepted. |
| `CTR-034` | potential regulated incident → `SVC-INCIDENT` | `001`, `003`, `004` | The support adapter does not bypass incident assessment or call regulatory dispatch directly. |
| `CTR-037`, `CTR-038` | `OPS-OBS`, `OPS-EVIDENCE` | all | Only allowlisted audit and protected evidence references leave the boundary. |

## State, data and trust

Case metadata, contact/consent and deliberately supplied attachments are
processed. Wallet private keys, recovery secrets, full credential payloads and
unrelated presentation history are rejected/redacted. The external case system
is a processor/institutional boundary with approved retention and access roles.

## Security, privacy and failure handling

Invalid/oversized/malicious attachment, provider rejection, duplicate request,
outage and lost-status synchronisation are explicit. The user receives a local
reference only after case acceptance; queued is not represented as accepted.

## Deployment and operations

Public intake is isolated from internal support and production services. Malware
scanning, encryption, least privilege, retention deletion and break-glass access
are monitored and tested.

## Verification and traceability

Tests cover accessibility, injection/malware, secret/credential redaction,
consent, duplicate/idempotent submission, outage, status sync, retention and
correct routing of DPA/erasure/incident cases.

Primary coverage: `WAL-024`, `ACC-023`, `J-13`, `CTR-016` and the incident
handoff governed by `SRV-028`/`CTR-034`.

## Decisions, risks and deviations

- `OPEN`: select the institutional support owner/provider, response targets,
  retention, vulnerability embargo and secure follow-up profile.
- DPA complaint/report and TS7 data-erasure paths remain separate controlled
  wallet hand-offs and must not be silently converted into support cases.

## Upstream references

No direct upstream support adapter is available. Wallet UI repositories inform
only the client entry-point pattern, not the production case boundary.
