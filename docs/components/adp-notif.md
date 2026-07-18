# ADP-NOTIF — User Notification Adapter

[← Component catalog](README.md) · [External provider](../integrations/ext-notify.md)

| Field | Value |
|---|---|
| Kind / ownership | user-notification adapter / project-owned |
| Target path / work package | `adapters/notifications/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-015` |

## Purpose and boundary

`ADP-NOTIF` sends payload-minimised user notifications over a channel independent
of a revoked Wallet Unit. Its mandatory scope is Wallet Unit revocation; any QES
second channel is separately enabled and consented. It does not make lifecycle
or signing decisions.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-NOTIF-001` | A verified destination, consent source and channel preference are enrolled and revocable. | `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031` |
| `CAP-ADP-NOTIF-002` | An approved locale/template version renders only allowlisted fields. | `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031` |
| `CAP-ADP-NOTIF-003` | Enqueue, provider hand-off, receipt, retry, expiry and suppression remain explicit states. | `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031` |
| `CAP-ADP-NOTIF-004` | Destination rotation/removal and provider health cannot silently suppress mandatory notice. | `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031` |
| `CAP-ADP-NOTIF-005` | Content remains bilingual/accessibility-aware without exposing wallet or credential payloads. | `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-NOTIF-001` | Destination and consent registry | Stores bounded channel tokens/preferences and their authority. |
| `ELM-ADP-NOTIF-002` | Template renderer | Enforces approved version, locale, accessibility and field allowlist. |
| `ELM-ADP-NOTIF-003` | Delivery orchestrator | Tracks provider hand-off, retry, receipt, expiry and suppression. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-015` | `SVC-WP/APP-* → ADP-NOTIF ↔ EXT-NOTIFY` | `001`–`005` | Invalid destination/consent, rejected payload, timeout, bounce or expiry remains explicit and retry-bounded. |
| `CTR-037` | adapter → `OPS-OBS` | `003`, `004` | Metrics carry only opaque references and allowlisted delivery state. |

`SVC-WP` produces a mandatory revocation message only after the governed state
change. A QES message is optional and follows final validation. Regulatory
incidents use `ADP-INCIDENT-NOTIF`, never this generic route.

## State, data and trust

Only destination token/address, consent/source, template ID, locale, opaque case
reference and delivery state are processed. Credential, PID, disclosure and
document payloads are prohibited. Provider receipts are evidence of hand-off or
delivery status, not evidence that the user understood the message.

## Security, privacy and failure handling

Invalid destination/consent, provider rejection, timeout, bounce and expiry are
explicit states. Mandatory notices retry through the approved independent
channel/escalation policy; they never fall back to adding sensitive payload.

## Deployment and operations

Provider credentials and templates use controlled rotation and four-eyes review.
Queues are encrypted, retention-bounded and region-constrained. Delivery metrics
contain no user or wallet identifiers beyond controlled opaque references.

## Verification and traceability

Tests cover revoked-unit independence, consent withdrawal, template injection,
PII allowlist, retry/idempotency, bounce/expiry, locale and provider failover.

Primary coverage: `WAL-015`, `SRV-017`, `ACC-019`, `ACC-031`, `J-07` and
`CTR-015`.

## Decisions, risks and deviations

- `OPEN`: approve provider, independent channel, destination-verification,
  retention, escalation and optional-QES notice policy.
- A provider receipt records its stated hand-off/delivery state; it does not
  prove that the user received, read or understood the content.

## Upstream references

No direct upstream production notification implementation is available. Wallet
lifecycle semantics are informed by the local [ARF snapshot](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework).
