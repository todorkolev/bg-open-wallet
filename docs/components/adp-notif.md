# ADP-NOTIF — User Notification Adapter

[← Component catalog](README.md) · [External provider](../integrations/ext-notify.md)

| Field | Value |
|---|---|
| Kind / ownership | user-notification adapter / project-owned |
| Target path / work package | `adapters/notifications/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-015`, `CTR-042` |

## Purpose and boundary

`ADP-NOTIF` sends payload-minimised user notifications over a channel independent
of a revoked Wallet Unit. Its mandatory scope is Wallet Unit revocation; any QES
second channel is separately enabled and consented. It does not make lifecycle
or signing decisions. Optional-channel consent cannot suppress the mandatory
revocation notice; that notice uses its separately approved contact authority,
deadline and independent-channel policy.

The provider receives only the destination, generic approved template/minimum
variables and a provider-scoped one-time dispatch handle. It does not receive a
stable wallet/user/RP identifier, credential or presentation state, lifecycle
origin service, or a reusable activity key. Channel authorization and an
optional user choice are recorded separately from the controller's lawful basis.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-NOTIF-001` | A verified destination, message-class authority/lawful-basis reference, optional channel choice and preference are separately enrolled, versioned and independently revocable where applicable. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-002` | An approved locale/template version renders only allowlisted generic fields for the exact mandatory-unit or optional-QES message class. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-003` | Enqueue, provider hand-off, receipt, retry, expiry and suppression remain explicit under a one-time provider-scoped handle; mandatory-unit deadline risk is visible without a stable activity key. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-004` | Destination rotation/removal, optional-channel withdrawal, controller-scoped deletion and provider health cannot silently suppress the mandatory notice or its escalation. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-005` | Content remains bilingual/accessibility-aware without exposing wallet or credential payloads. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-NOTIF-001` | Destination and authority registry | Stores purpose-separated bounded channel tokens/preferences plus the distinct mandatory basis/authority or optional channel-choice source. |
| `ELM-ADP-NOTIF-002` | Template renderer | Enforces approved version, locale, accessibility and field allowlist. |
| `ELM-ADP-NOTIF-003` | Delivery orchestrator | Tracks provider hand-off, retry, receipt, expiry and suppression through rotating one-time dispatch handles. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-015` | `SVC-WP/APP-AND/APP-IOS → ADP-NOTIF ↔ EXT-NOTIFY` | `001`–`005` | Invalid destination/authority or optional consent, rejected payload, timeout, bounce or expiry remains explicit and retry-bounded. |
| `CTR-037` | adapter → `OPS-OBS` | `003`, `004` | Metrics carry only opaque references and allowlisted delivery state. |
| `CTR-042` | data subject/authorized client ↔ adapter/provider | `001`, `003`, `004` | Destination, preference, queue, receipt, retry and provider deletion dispositions remain separate; legal retention or an in-flight mandatory notice is explicit and cannot be reported as deleted. |

`SVC-WP` produces a mandatory revocation message only after the governed state
change. A QES message is optional and follows final validation. Regulatory
incidents use `ADP-INCIDENT-NOTIF`, never this generic route.

## State, data and trust

Only a purpose-scoped destination token/address, message class, authority/basis
or optional-choice source, template ID, locale, rotating dispatch handle and
minimum delivery state are processed in separate mandatory/optional namespaces.
Credential, PID, RP, disclosure, wallet-unit identity and document payloads are
prohibited. Provider receipts are
evidence of hand-off or delivery status, not evidence that the user understood
the message.

## Security, privacy and failure handling

Invalid destination/authority or optional consent, provider rejection, timeout,
bounce and expiry are explicit states. Optional-QES consent withdrawal suppresses
only that message class. Mandatory notices retry through the approved independent
channel/escalation policy and remain deadline-visible; they never fall back to
adding sensitive payload or claim delivery after an unresolved destination.
Provider, adapter and edge logs may retain only allowlisted coarse delivery
state; IP/user-agent/TLS data, exact lifecycle-origin timestamps and dispatch
handles cannot be joined into a wallet/activity graph. Processor erasure and
backup disposition are tracked before `CTR-042` can complete.

## Deployment and operations

Provider credentials and templates use controlled rotation and four-eyes review.
Queues are encrypted, retention-bounded, region-constrained and excluded from
uncontrolled snapshots. Deletion markers and destroyed-key state are applied
before restored queues serve traffic. Delivery metrics contain no stable user,
wallet, RP or activity identifiers.

## Verification and traceability

Tests cover revoked-unit independence, optional-channel withdrawal,
authority/lawful-basis separation, template injection, PII allowlist,
retry/idempotency, bounce/expiry, locale and provider failover. Adversarial tests
also cover a colluding provider's inability to reconstruct wallet/RP activity,
one-time-handle rotation, processor deletion, in-flight queue disposition and
old-backup non-resurrection.

Primary coverage: `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044`,
`J-07`, `J-27`, `CTR-015` and `CTR-042`.

## Decisions, risks and deviations

- `OPEN`: approve provider, independent channel, destination-verification,
  retention, escalation and optional-QES notice policy.
- A provider receipt records its stated hand-off/delivery state; it does not
  prove that the user received, read or understood the content.

## Upstream references

No direct upstream production notification implementation is available. Wallet
lifecycle semantics are informed by the local [ARF snapshot](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework).
