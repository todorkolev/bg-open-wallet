# ADP-SUPPORT — Support and Security Reporting Adapter

[← Component catalog](README.md) · [External support system](../integrations/ext-support.md)

| Field | Value |
|---|---|
| Kind / ownership | support/reporting adapter / project-owned |
| Target path / work package | `adapters/support-reporting/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-016`, `CTR-042` |

## Purpose and boundary

`ADP-SUPPORT` is the inbound boundary for technical support, vulnerability and
security-incident reports. It forwards minimised cases to the approved external
case system. DPA reporting and TS7 erasure hand-off remain separate wallet
features and are never routed through general support by default.

Submission is a deliberate user action with local preview and field/attachment
selection. The adapter never silently attaches device diagnostics, logs,
credential data or presentation history. A notice and user authorization to
send selected material do not by themselves determine the controller's lawful
basis. External processing uses a case-scoped one-time handle, not a wallet or
activity identifier.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-SUPPORT-001` | An accessible report is deliberately selected and locally previewed with controller/purpose/basis notice, without automatic diagnostics or credential payload collection. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-002` | Explicitly selected fields and attachments pass allowlist, malware, redaction, metadata-stripping and secret checks. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-003` | Case acceptance, one-time reference, minimum status and secure follow-up remain synchronised and evidenced without a reusable wallet/activity key. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-004` | Vulnerability reports follow a protected embargo/coordinated-disclosure route. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-005` | Abuse protection limits submissions without profiling reporters, cross-case fingerprinting or blocking accessibility. | `WAL-024`, `ACC-023` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-SUPPORT-001` | Public intake gateway | Enforces accessibility, explicit selection/preview, purpose notice, rate and payload policy without automatic diagnostics. |
| `ELM-ADP-SUPPORT-002` | Content safety pipeline | Scans, strips metadata, redacts and quarantines deliberately supplied attachments/secrets. |
| `ELM-ADP-SUPPORT-003` | Case-system connector | Creates and synchronises accepted cases and secure follow-up through case-scoped one-time handles. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-016` | `APP-AND/APP-IOS/APP-SELFCARE → ADP-SUPPORT ↔ EXT-SUPPORT` | `001`–`005` | Invalid/malicious payload, rejection, outage or lost sync is explicit; queued is not accepted. |
| `CTR-034` | potential regulated incident → `SVC-INCIDENT` | `001`, `003`, `004` | The support adapter does not bypass incident assessment or call regulatory dispatch directly. |
| `CTR-037`, `CTR-038` | `OPS-OBS`, `OPS-EVIDENCE` | all | Only allowlisted audit and protected evidence references leave the boundary. |
| `CTR-042` | data subject/authorized client ↔ adapter/provider | `001`–`003`, `005` | adapter, external processor, attachment, queue, backup and legal-retention dispositions remain explicit; general support never becomes a rights router |

## State, data and trust

Purpose-scoped case metadata, contact authority, case-specific reply channel and
deliberately supplied attachments are processed. Wallet private keys, recovery
secrets, full credential payloads, device fingerprints, automatic logs and
unrelated presentation history are rejected/redacted. Attachment metadata is
removed before hand-off. The external case system is a processor/institutional
boundary with approved retention, deletion/backup duties and access roles; its
case handle cannot be joined to wallet account or presentation identifiers.

## Security, privacy and failure handling

Invalid/oversized/malicious attachment, provider rejection, duplicate request,
outage and lost-status synchronisation are explicit. The user receives a local
reference only after case acceptance; queued is not represented as accepted.
Rate limiting uses short-lived, coarse, purpose-local signals and cannot become
a cross-case reporter profile. Observability retains no attachment, report text,
IP/user-agent/TLS fingerprint, exact timestamp or stable case/user key unless a
documented incident exception explicitly requires a bounded item.

## Deployment and operations

Public intake is isolated from internal support and production services. Malware
scanning, encryption, least privilege, retention deletion, processor receipts
and break-glass access are monitored and tested. Queues and temporary files are
retention-bounded and excluded from uncontrolled backups; deletion markers and
destroyed-key state are applied before restored data is made available.

## Verification and traceability

Tests cover accessibility, injection/malware, secret/credential redaction,
explicit selection/local preview, metadata stripping, duplicate/idempotent
submission, outage, status sync, retention and correct routing of
DPA/erasure/incident cases. Adversarial tests cover no automatic diagnostics,
provider/edge graph reconstruction, case-handle rotation, processor deletion,
queue/temp cleanup and old-backup non-resurrection.

Primary coverage: `WAL-024`, `ACC-023`, `J-13`, `J-27`, `CTR-016`, `CTR-042` and the incident
handoff governed by `SRV-028`/`CTR-034`.

## Decisions, risks and deviations

- `OPEN`: select the institutional support owner/provider, response targets,
  retention, vulnerability embargo and secure follow-up profile.
- DPA complaint/report and TS7 data-erasure paths remain separate controlled
  wallet hand-offs and must not be silently converted into support cases.

## Upstream references

No direct upstream support adapter is available. Wallet UI repositories inform
only the client entry-point pattern, not the production case boundary.
