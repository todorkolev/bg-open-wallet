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
security-incident reports. In `SYNTHETIC_E2E_V1` it forwards minimised generated
cases only to the `synthetic-institutional-handoffs-v1` support sink at
`https://support.bg-open-wallet.test`; external or human delivery is prohibited.
A real case system is promotion-only. DPA reporting and TS7 erasure hand-off
remain separate wallet features and are never routed through general support by
default.

Submission is a deliberate user action with local preview and field/attachment
selection. The adapter never silently attaches device diagnostics, logs,
credential data or presentation history. A notice and user authorization to
send selected material do not by themselves determine the controller's lawful
basis. Every branch uses a case-scoped one-time handle, not a wallet or activity
identifier. In the synthetic branch `RECEIVED` means only that the `.test` sink
accepted the hand-off protocol; it proves no human receipt, support action or
external processing.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-SUPPORT-001` | An accessible report is deliberately selected and locally previewed with controller/purpose/basis notice, without automatic diagnostics or credential payload collection. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-002` | Explicitly selected fields and attachments pass allowlist, malware, redaction, metadata-stripping and secret checks. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-003` | One-time reference and `QUEUED/HANDED_OFF/RECEIVED/FAILED_RETRYABLE/FAILED_FINAL/EXPIRED/DELETED` state remain synchronised and evidenced without a reusable wallet/activity key or false human/action claim. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-004` | Vulnerability reports follow a protected embargo/coordinated-disclosure route. | `WAL-024`, `ACC-023` |
| `CAP-ADP-SUPPORT-005` | Abuse protection limits submissions without profiling reporters, cross-case fingerprinting or blocking accessibility. | `WAL-024`, `ACC-023` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-SUPPORT-001` | Public intake gateway | Enforces accessibility, explicit selection/preview, purpose notice, rate and payload policy without automatic diagnostics. |
| `ELM-ADP-SUPPORT-002` | Content safety pipeline | Scans, strips metadata, redacts and quarantines deliberately supplied attachments/secrets. |
| `ELM-ADP-SUPPORT-003` | Case-system connector | Uses the selected `.test` sink, or only after promotion an approved real case system, through case-scoped one-time handles. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-016` | `APP-AND/APP-IOS/APP-SELFCARE → ADP-SUPPORT ↔ synthetic support .test sink`; `EXT-SUPPORT` promotion-only | `001`–`005` | Invalid/malicious/non-synthetic payload, rejection, outage or lost sync is explicit; `QUEUED`/`HANDED_OFF` is not `RECEIVED`, and `.test` receipt is not human acceptance or action. |
| `CTR-034` | potential regulated incident → `SVC-INCIDENT` | `001`, `003`, `004` | The support adapter does not bypass incident assessment or call regulatory dispatch directly. |
| `CTR-037`, `CTR-038` | `OPS-OBS`, `OPS-EVIDENCE` | all | Only allowlisted audit and protected evidence references leave the boundary. |
| `CTR-042` | data subject/authorized client ↔ adapter/provider | `001`–`003`, `005` | adapter, external processor, attachment, queue, backup and legal-retention dispositions remain explicit; general support never becomes a rights router |

## State, data and trust

Purpose-scoped case metadata, contact authority, case-specific reply channel and
deliberately supplied attachments are processed. Wallet private keys, recovery
secrets, full credential payloads, device fingerprints, automatic logs and
unrelated presentation history are rejected/redacted. Attachment metadata is
removed before hand-off. The selected `.test` payload expires within 24 hours,
metadata within 30 days, has no backup and cannot create a stable identity or
activity graph. A future external case system is a processor/institutional
boundary with separately approved retention, deletion/backup duties and access
roles; its case handle likewise cannot be joined to wallet or presentation IDs.

## Security, privacy and failure handling

Invalid/oversized/malicious attachment, provider rejection, duplicate request,
outage and lost-status synchronisation are explicit. The user receives a local
reference only after the selected sink returns its exact receipt state; queued
is not represented as received, and synthetic receipt is never represented as
human review, support action or real-provider acceptance.
Rate limiting uses short-lived, coarse, purpose-local signals and cannot become
a cross-case reporter profile. Observability retains no attachment, report text,
IP/user-agent/TLS fingerprint, exact timestamp or stable case/user key unless a
documented incident exception explicitly requires a bounded item.

## Deployment and operations

Public intake is isolated from internal support and production services. The
selected `.test` sink has a run-scoped opaque 128-bit address, no external/human
delivery and no backup. Malware scanning, encryption, least privilege, retention
deletion and receipt-state handling are monitored and tested. Future processor
and break-glass controls remain promotion-only. Queues and temporary files are
retention-bounded and excluded from uncontrolled backups.

## Verification and traceability

Tests cover accessibility, injection/malware, secret/credential redaction,
explicit selection/local preview, metadata stripping, duplicate/idempotent
submission, outage, status sync, retention and correct routing of
DPA/erasure/incident cases. Adversarial tests cover no automatic diagnostics,
provider/edge graph reconstruction, case-handle rotation, processor deletion,
queue/temp cleanup and old-backup non-resurrection.
The selected-profile suite pins the `.test` endpoint, all seven hand-off states,
24-hour payload and 30-day metadata limits, and proves zero external delivery,
human receipt/action claim, stable graph and backup.

Primary coverage: `WAL-024`, `ACC-023`, `J-13`, `J-27`, `CTR-016`, `CTR-042` and the incident
handoff governed by `SRV-028`/`CTR-034`.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: `synthetic-institutional-handoffs-v1` support
  `.test` sink, run-scoped address, exact states, payload ≤24 hours, metadata
  ≤30 days, no backup/external/human delivery and no receipt/action claim.
- `OPEN — PROMOTION ONLY`: institutional support owner/provider, response
  targets, real retention, vulnerability embargo and secure follow-up profile.
- DPA complaint/report and TS7 data-erasure paths remain separate controlled
  wallet hand-offs and must not be silently converted into support cases.

## Upstream references

No direct upstream support adapter is available. Wallet UI repositories inform
only the client entry-point pattern, not the production case boundary.
